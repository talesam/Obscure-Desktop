//! Connection state machine exposed to the UI as a GObject, plus the tokio
//! actor that owns the Xray process while connected.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use gettextrs::gettext;
use gtk::glib;
use gtk::prelude::*;
use gtk::subclass::prelude::*;
use gtk::{gio, glib::clone};
use obscure_core::access::{AccessEvent, parse_access_line};
use obscure_core::config::{
    ConfigOptions, PROBE_TAGS, build, is_doh_address, listens_on, tunnel_interface, with_api,
};
use obscure_core::core_manager::{Adoption, CoreManager, Progress};
use obscure_core::latency::{free_ports, tcp_ping_all};
use obscure_core::links::Server;
use obscure_core::probe::{TARGETS, TUNNEL_TARGETS, local_addresses, wait_for_answer};
use obscure_core::profile::{
    ApplyMode, LoadProblem, Profiles, RoutePreset, RouteRule, ServerEntry,
};
use obscure_core::stats::{RateMeter, StatsClient, TrafficSample, format_bytes, format_rate};
use obscure_core::subscription::{Fetched, fetch};
use obscure_core::supervisor::{CoreEvent, RestartPolicy, RunningCore, Supervisor, write_config};
use obscure_core::sysproxy::SysProxy;
use obscure_core::tun::{CapStatus, capabilities, grant, wait_until_routed};
use obscure_core::{Error, paths};
use tokio::time::MissedTickBehavior;

use crate::humanize::error_message;
use crate::list_model;
use crate::runtime::runtime;
use crate::server_object::{LATENCY_FAILED, LATENCY_TESTING, LATENCY_UNKNOWN, ServerObject};
use crate::subscription_object::SubscriptionObject;

const MAX_LOG_LINES: usize = 500;
const MAX_ACCESS_EVENTS: usize = 1000;

/// How many servers "Test all" tries at a time, and Automatic, which must
/// reach a live server soon even behind many that are off.
const TESTS_AT_ONCE: usize = 8;
const AUTOMATIC_TESTS_AT_ONCE: usize = 64;

/// How long Automatic waits for a faster server after the first answer.
const AUTOMATIC_GRACE: Duration = Duration::from_millis(500);

/// How many of the fastest servers Automatic asks for an answer.
const AUTOMATIC_CANDIDATES: usize = 3;

/// The notification about a system proxy that could not be turned off.
pub const STUCK_PROXY_NOTE: &str = "stuck-proxy";

/// The failure to save the settings, and its notification.
const FAILED_SAVE: &str = "failed-save";

/// The notification on whether there is a connection.
const STATE_NOTE: &str = "connection-state";

/// Leaves room for a slow first handshake with the server.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(15);
/// The same while there is another server to try.
const CANDIDATE_TIMEOUT: Duration = Duration::from_secs(5);
const ROUTE_TIMEOUT: Duration = Duration::from_secs(20);

/// Boxed access event so it can travel through a GLib signal.
#[derive(Clone, Debug, glib::Boxed)]
#[boxed_type(name = "ObscureAccessEventBox")]
pub struct AccessEventBox(pub AccessEvent);

/// Messages from the tokio side to the UI.
#[derive(Debug)]
enum UiEvent {
    Progress(Progress),
    Log(String),
    Connected {
        used: Arc<Candidate>,
        /// `false` after a restart the user did not hear of.
        notify: bool,
        /// `false` when the desktop refused the system proxy.
        proxy_applied: bool,
    },
    /// The core is starting, or being asked whether the server answers.
    Starting {
        /// The first candidate; the ones before did not answer.
        first: bool,
    },
    AwaitingPermission,
    /// The core died and is being restarted.
    Restarting {
        /// The desktop goes without us until then.
        direct: bool,
    },
    Traffic(TrafficSample),
    /// The session ends and the desktop did not take its settings back.
    ProxyStuck,
    /// The desktop has the settings it should have.
    ProxySettled,
    Disconnected,
    Failed(Error),
}

/// A server to connect to.
#[derive(Debug, Clone)]
struct Candidate {
    id: String,
    server: Server,
}

/// Everything the actor needs to (re)build the Xray configuration.
#[derive(Debug, Clone)]
struct SessionParams {
    /// Tried in this order.
    candidates: Vec<Arc<Candidate>>,
    local_port: u16,
    route_preset: RoutePreset,
    listed_domains: Vec<String>,
    apply_mode: ApplyMode,
    dns: String,
    custom_rules: Vec<RouteRule>,
    config_override: Option<String>,
}

/// A connection asked for by the start of the program, maybe before the
/// network is up. Dropped once it is up or the person takes over.
pub struct Login {
    policy: RestartPolicy,
    next_try: Option<glib::JoinHandle<()>>,
    monitor: gio::NetworkMonitor,
    /// `None` once a network has come: to follow every change could go on
    /// forever.
    watch: Option<glib::SignalHandlerId>,
    network_up: bool,
}

impl Login {
    fn stop_waiting(&mut self) {
        if let Some(next_try) = self.next_try.take() {
            next_try.abort();
        }
    }

    fn stop_watching(&mut self) {
        if let Some(watch) = self.watch.take() {
            self.monitor.disconnect(watch);
        }
    }
}

impl Drop for Login {
    fn drop(&mut self) {
        self.stop_waiting();
        self.stop_watching();
    }
}

/// What the user last asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Wish {
    #[default]
    Disconnected,
    Connected,
    /// Connected with the current choices, once the running session, which has
    /// older ones, has ended.
    Reconnected,
    /// Connected from the start, choice of the fastest server included, once
    /// the session being ended is gone.
    ConnectedAnew,
}

/// Commands from the UI to the actor.
#[derive(Debug)]
pub enum Cmd {
    Stop,
}

mod imp {
    use super::*;

    #[derive(glib::Properties)]
    #[properties(wrapper_type = super::ConnectionManager)]
    pub struct ConnectionManager {
        /// Connected and usable.
        #[property(get, set)]
        pub connected: Cell<bool>,
        /// Connecting, disconnecting or downloading the core.
        #[property(get, set)]
        pub busy: Cell<bool>,
        /// One-line human status shown under the server name.
        #[property(get, set)]
        pub status_text: RefCell<String>,
        /// 0.0–1.0 download progress; `progress_visible` gates the bar.
        #[property(get, set)]
        pub progress: Cell<f64>,
        #[property(get, set)]
        pub progress_visible: Cell<bool>,
        /// Name of the selected server ("" when none).
        #[property(get, set)]
        pub selected_name: RefCell<String>,
        #[property(get, set)]
        pub has_servers: Cell<bool>,
        /// Port of the local proxy (mirrors `Profiles::local_port`).
        #[property(get, set)]
        pub local_port: Cell<u32>,
        /// `local_only`, `system_proxy` or `tunnel` (mirrors ApplyMode).
        #[property(get, set)]
        pub apply_mode: RefCell<String>,
        /// "↑ 1.2 kB/s · ↓ 3.4 MB/s · 12 MB" while connected and shown, else "".
        #[property(get, set)]
        pub traffic_text: RefCell<String>,
        /// `all`, `smart` or `only_listed` (mirrors RoutePreset).
        #[property(get, set)]
        pub route_preset: RefCell<String>,
        /// Connect to the fastest server instead of the selected one.
        #[property(get, set)]
        pub auto_select: Cell<bool>,
        /// A latency test is running.
        #[property(get, set)]
        pub testing: Cell<bool>,
        #[property(get, set)]
        pub has_subscriptions: Cell<bool>,
        /// A custom configuration replaces the selected server.
        #[property(get, set)]
        pub custom_config: Cell<bool>,
        /// Flag emoji of the selected server ("" when unknown).
        #[property(get, set)]
        pub selected_flag: RefCell<String>,

        pub profiles: RefCell<Profiles>,
        pub servers: gio::ListStore,
        pub subscriptions: gio::ListStore,
        pub log: RefCell<VecDeque<String>>,
        pub access: RefCell<VecDeque<AccessEvent>>,
        pub cmd_tx: RefCell<Option<tokio::sync::mpsc::Sender<Cmd>>>,
        /// `wanted`: the person asked for a connection, up or not.
        #[property(name = "wanted", type = bool, get = |m: &Self| m.wish.get() != Wish::Disconnected)]
        pub wish: Cell<Wish>,
        pub last_error: RefCell<Option<String>>,
        /// The last change is only in memory; the user knows.
        pub save_failed: Cell<bool>,
        /// Incremented per connection attempt; events from an older session
        /// are ignored so a slow shutdown cannot clobber the new one.
        pub session: Cell<u64>,
        /// The session looks for a server by itself: until one answers, the
        /// selected one is not the one in use.
        pub choosing: Cell<bool>,
        pub login: RefCell<Option<Login>>,
        /// A window is on the screen to show the traffic.
        pub shown: tokio::sync::watch::Sender<bool>,
        /// The running latency test.
        pub latency_test: RefCell<Option<tokio::task::AbortHandle>>,
        /// Shown once by the first window, with the id of the failure (e.g.
        /// unreadable profiles file).
        pub startup_warning: RefCell<Option<(&'static str, String)>>,
    }

    impl Default for ConnectionManager {
        fn default() -> Self {
            Self {
                connected: Cell::new(false),
                busy: Cell::new(false),
                status_text: RefCell::new(String::new()),
                progress: Cell::new(0.0),
                progress_visible: Cell::new(false),
                selected_name: RefCell::new(String::new()),
                has_servers: Cell::new(false),
                local_port: Cell::new(u32::from(obscure_core::DEFAULT_LOCAL_PORT)),
                apply_mode: RefCell::new("system_proxy".into()),
                traffic_text: RefCell::new(String::new()),
                route_preset: RefCell::new("smart".into()),
                auto_select: Cell::new(false),
                testing: Cell::new(false),
                has_subscriptions: Cell::new(false),
                custom_config: Cell::new(false),
                selected_flag: RefCell::new(String::new()),
                profiles: RefCell::new(Profiles::default()),
                servers: gio::ListStore::new::<ServerObject>(),
                subscriptions: gio::ListStore::new::<SubscriptionObject>(),
                log: RefCell::new(VecDeque::new()),
                access: RefCell::new(VecDeque::new()),
                cmd_tx: RefCell::new(None),
                wish: Cell::new(Wish::default()),
                last_error: RefCell::new(None),
                save_failed: Cell::new(false),
                session: Cell::new(0),
                choosing: Cell::new(false),
                login: RefCell::new(None),
                shown: tokio::sync::watch::Sender::new(false),
                latency_test: RefCell::new(None),
                startup_warning: RefCell::new(None),
            }
        }
    }

    #[glib::object_subclass]
    impl ObjectSubclass for ConnectionManager {
        const NAME: &'static str = "ObscureConnectionManager";
        type Type = super::ConnectionManager;
    }

    #[glib::derived_properties]
    impl ObjectImpl for ConnectionManager {
        fn signals() -> &'static [glib::subclass::Signal] {
            use std::sync::OnceLock;
            static SIGNALS: OnceLock<Vec<glib::subclass::Signal>> = OnceLock::new();
            SIGNALS.get_or_init(|| {
                vec![
                    // `last_error` has a new message for the user, about (id).
                    glib::subclass::Signal::builder("failed")
                        .param_types([String::static_type()])
                        .build(),
                    // The failure with this id is over.
                    glib::subclass::Signal::builder("settled")
                        .param_types([String::static_type()])
                        .build(),
                    // Emitted for every new log line (String).
                    glib::subclass::Signal::builder("log-line")
                        .param_types([String::static_type()])
                        .build(),
                    // One parsed access-log record.
                    glib::subclass::Signal::builder("access-event")
                        .param_types([AccessEventBox::static_type()])
                        .build(),
                    // Something worth a desktop notification: (id, title, body, important).
                    glib::subclass::Signal::builder("notification")
                        .param_types([
                            String::static_type(),
                            String::static_type(),
                            String::static_type(),
                            bool::static_type(),
                        ])
                        .build(),
                ]
            })
        }
    }
}

glib::wrapper! {
    pub struct ConnectionManager(ObjectSubclass<imp::ConnectionManager>);
}

impl Default for ConnectionManager {
    fn default() -> Self {
        Self::new()
    }
}

impl ConnectionManager {
    pub fn new() -> Self {
        let obj: Self = glib::Object::new();
        obj.load_profiles();
        obj.set_status_text(gettext("Disconnected"));
        obj
    }

    // -- profiles -----------------------------------------------------------

    fn load_profiles(&self) {
        let (profiles, problem) = Profiles::load_or_recover(&paths::profiles_file());
        self.imp()
            .startup_warning
            .replace(problem.map(|p| ("unreadable-profiles", load_problem_message(p))));
        *self.imp().profiles.borrow_mut() = profiles;
        self.sync_from_profiles();
        self.resolve_countries();
    }

    /// A message for the user that arose before any window existed.
    pub fn take_startup_warning(&self) -> Option<(&'static str, String)> {
        self.imp().startup_warning.take()
    }

    fn save_profiles(&self) {
        let saved = self.imp().profiles.borrow().save(&paths::profiles_file());
        // The file holds everything, so the next save that works makes up for
        // the failed ones.
        let failed_before = self.imp().save_failed.replace(saved.is_err());
        if let Err(e) = saved {
            tracing::error!("cannot save profiles: {e}");
            if !failed_before {
                self.report_failure(
                    FAILED_SAVE,
                    &gettext("Could not read or write Obscure's files."),
                    gettext("Changes not saved. They will be lost when you quit."),
                );
            }
        } else if failed_before {
            self.emit_by_name::<()>("settled", &[&FAILED_SAVE]);
        }
    }

    /// Tells the user, also when the window is hidden. The notification replaces
    /// the last one with this `id`.
    fn report_failure(&self, id: &str, title: &str, message: String) {
        self.imp().last_error.replace(Some(message.clone()));
        self.emit_by_name::<()>("failed", &[&id]);
        self.emit_by_name::<()>("notification", &[&id, &title, &message, &true]);
    }

    /// Brings the list models and derived properties up to date with `profiles`.
    fn sync_from_profiles(&self) {
        let imp = self.imp();
        let profiles = imp.profiles.borrow();
        let selected = profiles.selected.as_deref();
        let mut shown: HashMap<String, ServerObject> = imp
            .servers
            .iter::<ServerObject>()
            .flatten()
            .map(|o| (o.id(), o))
            .collect();
        let servers: Vec<glib::Object> = profiles
            .servers
            .iter()
            .map(|entry| {
                let object = shown
                    .remove(&entry.id)
                    .unwrap_or_else(|| ServerObject::new(&entry.id));
                let group = entry
                    .group
                    .as_deref()
                    .and_then(|g| profiles.subscription(g));
                object.update(
                    entry,
                    selected == Some(&entry.id),
                    group.map(|g| g.name.as_str()),
                );
                object.upcast()
            })
            .collect();
        list_model::sync(&imp.servers, &servers);

        let mut shown: HashMap<String, SubscriptionObject> = imp
            .subscriptions
            .iter::<SubscriptionObject>()
            .flatten()
            .map(|o| (o.id(), o))
            .collect();
        let subscriptions: Vec<glib::Object> = profiles
            .subscriptions
            .iter()
            .map(|sub| {
                let object = shown
                    .remove(&sub.id)
                    .unwrap_or_else(|| SubscriptionObject::new(&sub.id));
                object.update(sub, profiles.servers_in_group(&sub.id));
                object.upcast()
            })
            .collect();
        list_model::sync(&imp.subscriptions, &subscriptions);
        self.set_has_subscriptions(!subscriptions.is_empty());

        self.set_custom_config(profiles.config_override.is_some());
        self.set_has_servers(!profiles.servers.is_empty());
        self.set_selected_name(
            profiles
                .selected_entry()
                .map(|e| e.server.name.clone())
                .unwrap_or_default(),
        );
        self.set_selected_flag(
            profiles
                .selected_entry()
                .and_then(|e| e.country.as_deref())
                .and_then(obscure_core::geoip::flag_emoji)
                .unwrap_or_default(),
        );
        self.set_apply_mode(mode_to_str(profiles.apply_mode));
        self.set_route_preset(preset_to_str(profiles.route_preset));
        self.set_auto_select(profiles.auto_select);
        self.set_local_port(u32::from(profiles.local_port));
    }

    pub fn subscriptions(&self) -> &gio::ListStore {
        &self.imp().subscriptions
    }

    /// Read-only access to the stored profiles (settings, servers).
    pub fn profiles(&self) -> Profiles {
        self.imp().profiles.borrow().clone()
    }

    pub fn server_entry(&self, id: &str) -> Option<obscure_core::profile::ServerEntry> {
        self.imp().profiles.borrow().get(id).cloned()
    }

    pub fn rename_server(&self, id: &str, name: &str) -> bool {
        let ok = self.imp().profiles.borrow_mut().rename(id, name);
        if ok {
            self.save_profiles();
            self.sync_from_profiles();
        }
        ok
    }

    pub fn set_route_preset_from_ui(&self, preset: &str) {
        let Some(preset) = str_to_preset(preset) else {
            return;
        };
        let changed = {
            let mut p = self.imp().profiles.borrow_mut();
            let changed = p.route_preset != preset;
            p.route_preset = preset;
            changed
        };
        if changed {
            self.save_profiles();
            self.set_route_preset(preset_to_str(preset));
            self.reconnect();
        }
    }

    /// The configuration Obscure would generate right now (for the JSON editor).
    pub fn generated_config_json(&self) -> Option<String> {
        let p = self.imp().profiles.borrow();
        let entry = p.selected_entry()?;
        let mut opts = ConfigOptions::new(&entry.server);
        opts.local_port = p.local_port;
        opts.route_preset = p.route_preset;
        opts.listed_domains = &p.listed_domains;
        opts.dns = &p.dns;
        opts.tunnel = p.apply_mode == ApplyMode::Tunnel;
        opts.custom_rules = &p.custom_rules;
        serde_json::to_string_pretty(&build(&opts)).ok()
    }

    pub fn set_custom_rules(&self, rules: Vec<RouteRule>) {
        let changed = {
            let mut p = self.imp().profiles.borrow_mut();
            let changed = p.custom_rules != rules;
            p.custom_rules = rules;
            changed
        };
        if changed {
            self.save_profiles();
            self.reconnect();
        }
    }

    /// Returns the configuration in force until now.
    pub fn set_config_override(&self, json: Option<String>) -> Option<String> {
        let custom = json.is_some();
        let (previous, changed) = {
            let mut p = self.imp().profiles.borrow_mut();
            let changed = p.config_override != json;
            (std::mem::replace(&mut p.config_override, json), changed)
        };
        if changed {
            self.save_profiles();
            self.set_custom_config(custom);
            self.reconnect();
        }
        previous
    }

    /// Updates connection settings from Preferences. Reconnects if needed.
    /// Returns `false` when `dns` is no DNS over HTTPS address: the previous
    /// one stays.
    pub fn update_settings(&self, local_port: u16, dns: &str) -> bool {
        let dns = match dns.trim() {
            "" => obscure_core::profile::DEFAULT_DNS,
            dns => dns,
        };
        let accepted = is_doh_address(dns);
        let changed = {
            let mut p = self.imp().profiles.borrow_mut();
            let new_dns = accepted && p.dns != dns;
            if new_dns {
                p.dns = dns.to_owned();
            }
            std::mem::replace(&mut p.local_port, local_port) != local_port || new_dns
        };
        if changed {
            self.save_profiles();
            self.set_local_port(u32::from(local_port));
            self.reconnect();
        }
        accepted
    }

    // -- subscriptions -------------------------------------------------------

    /// Fetches `url` and adds it as a subscription. `done` receives the
    /// number of servers or the error.
    pub fn add_subscription_url(
        &self,
        url: String,
        done: impl FnOnce(Result<usize, Error>) + 'static,
    ) {
        glib::spawn_future_local(clone!(
            #[weak(rename_to = this)]
            self,
            async move {
                let fetched = fetch_subscription(url.clone()).await;
                done(this.apply_fetched(fetched, |profiles, fetched| {
                    profiles.add_subscription(&url, fetched);
                }));
            }
        ));
    }

    /// Re-downloads one subscription.
    pub fn update_subscription(
        &self,
        id: String,
        done: impl FnOnce(Result<usize, Error>) + 'static,
    ) {
        let Some(url) = self
            .imp()
            .profiles
            .borrow()
            .subscription(&id)
            .map(|s| s.url.clone())
        else {
            return;
        };
        self.set_subscription_updating(&id, true);
        glib::spawn_future_local(clone!(
            #[weak(rename_to = this)]
            self,
            async move {
                let fetched = fetch_subscription(url).await;
                let result = this.apply_fetched(fetched, |profiles, fetched| {
                    profiles.update_subscription(&id, fetched);
                });
                this.set_subscription_updating(&id, false);
                done(result);
            }
        ));
    }

    /// Stores a download with `apply` and brings everything that depends on
    /// the servers up to date. Returns how many it holds.
    fn apply_fetched(
        &self,
        fetched: Result<Fetched, Error>,
        apply: impl FnOnce(&mut Profiles, &Fetched),
    ) -> Result<usize, Error> {
        let fetched = fetched?;
        let used = self.selected_server();
        apply(&mut self.imp().profiles.borrow_mut(), &fetched);
        self.save_profiles();
        self.sync_from_profiles();
        self.resolve_countries();
        if self.selected_server() != used {
            self.reconnect();
        }
        Ok(fetched.servers.len())
    }

    /// The selected server, whatever its name.
    fn selected_server(&self) -> Option<Server> {
        let profiles = self.imp().profiles.borrow();
        profiles.selected_entry().map(|e| unnamed(&e.server))
    }

    fn set_subscription_updating(&self, id: &str, updating: bool) {
        let store = &self.imp().subscriptions;
        for i in 0..store.n_items() {
            if let Some(obj) = store.item(i).and_downcast::<SubscriptionObject>()
                && obj.id() == id
            {
                obj.set_updating(updating);
            }
        }
    }

    pub fn remove_subscription(&self, id: &str) {
        let selected_before = self.imp().profiles.borrow().selected.clone();
        if self.imp().profiles.borrow_mut().remove_subscription(id) {
            self.save_profiles();
            self.sync_from_profiles();
            if self.uses_selected() && self.imp().profiles.borrow().selected != selected_before {
                self.disconnect();
            }
        }
    }

    /// Updates every subscription whose interval has elapsed (startup).
    pub fn refresh_due_subscriptions(&self) {
        let due: Vec<String> = self
            .imp()
            .profiles
            .borrow()
            .subscriptions
            .iter()
            .filter(|s| s.needs_update())
            .map(|s| s.id.clone())
            .collect();
        for id in due {
            tracing::info!("subscription {id} is due for update");
            self.update_subscription(id, |r| {
                if let Err(e) = r {
                    tracing::warn!("automatic subscription update failed: {e}");
                }
            });
        }
    }

    // -- latency --------------------------------------------------------------

    /// TCP-pings every server; each result lands in the list model as it
    /// arrives.
    pub fn test_all_latency(&self) {
        self.test_latency(TESTS_AT_ONCE, None, |_| {});
    }

    /// Replaces a test already running. `done` gets the ids of the servers
    /// that answered, the fastest first, unless the test is stopped.
    fn test_latency(
        &self,
        at_once: usize,
        stop_after: Option<Duration>,
        done: impl FnOnce(Vec<String>) + 'static,
    ) {
        self.stop_latency_test();
        let objects: Vec<ServerObject> = self.servers().iter().flatten().collect();
        let servers: Vec<Server> = self
            .imp()
            .profiles
            .borrow()
            .servers
            .iter()
            .map(|e| e.server.clone())
            .collect();
        for object in &objects {
            object.set_latency_ms(LATENCY_TESTING);
        }
        self.set_testing(true);
        let (tx, rx) = async_channel::unbounded();
        let task = runtime().spawn(async move {
            let timeout = Duration::from_secs(4);
            tcp_ping_all(&servers, at_once, timeout, stop_after, |i, result| {
                let _ = tx.send_blocking((i, result.ok()));
            })
            .await
        });
        let id = task.id();
        self.imp().latency_test.replace(Some(task.abort_handle()));
        glib::spawn_future_local(clone!(
            #[weak(rename_to = this)]
            self,
            async move {
                while let Ok((i, ms)) = rx.recv().await {
                    let ms = ms.map_or(LATENCY_FAILED, |ms| i32::try_from(ms).unwrap_or(i32::MAX));
                    objects[i].set_latency_ms(ms);
                }
                let answered = task.await.unwrap_or_default();
                let current = this.imp().latency_test.borrow().as_ref().map(|t| t.id());
                if current != Some(id) {
                    return;
                }
                this.stop_latency_test();
                done(answered.into_iter().map(|i| objects[i].id()).collect());
            }
        ));
    }

    /// Servers without a result go back to showing none.
    fn stop_latency_test(&self) {
        if let Some(test) = self.imp().latency_test.take() {
            test.abort();
        }
        for object in self.servers().iter::<ServerObject>().flatten() {
            if object.latency_ms() == LATENCY_TESTING {
                object.set_latency_ms(LATENCY_UNKNOWN);
            }
        }
        self.set_testing(false);
    }

    pub fn set_auto_select_from_ui(&self, auto: bool) {
        let changed = {
            let mut p = self.imp().profiles.borrow_mut();
            let changed = p.auto_select != auto;
            p.auto_select = auto;
            changed
        };
        if changed {
            self.save_profiles();
            self.set_auto_select(auto);
        }
    }

    pub fn servers(&self) -> &gio::ListStore {
        &self.imp().servers
    }

    /// Adds servers; returns how many were new.
    pub fn add_servers(&self, servers: Vec<Server>) -> usize {
        let added = self.imp().profiles.borrow_mut().add_servers(servers);
        self.save_profiles();
        self.sync_from_profiles();
        self.resolve_countries();
        added
    }

    /// Looks up the country of every server that does not have one yet,
    /// offline, using the geoip.dat shipped with Xray. Runs in the
    /// background; the list refreshes when done.
    pub fn resolve_countries(&self) {
        let pending: Vec<(String, String, u16)> = self
            .imp()
            .profiles
            .borrow()
            .servers
            .iter()
            .filter(|e| e.country.is_none())
            .map(|e| (e.id.clone(), e.server.address.clone(), e.server.port))
            .collect();
        if pending.is_empty() {
            return;
        }
        let geoip_path = paths::core_dir().join("geoip.dat");
        if !geoip_path.exists() {
            return;
        }
        let task = runtime().spawn(async move {
            let db = match geoip_db(&geoip_path).await {
                Some(db) => db,
                None => return Vec::new(),
            };
            let mut out = Vec::new();
            for (id, host, port) in pending {
                let ip = match host.parse::<std::net::IpAddr>() {
                    Ok(ip) => Some(ip),
                    Err(_) => tokio::time::timeout(
                        Duration::from_secs(5),
                        tokio::net::lookup_host((host.as_str(), port)),
                    )
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .and_then(|mut addrs| addrs.next())
                    .map(|a| a.ip()),
                };
                let country = ip.and_then(|ip| db.lookup(ip).map(str::to_owned));
                out.push((id, country));
            }
            out
        });
        glib::spawn_future_local(clone!(
            #[weak(rename_to = this)]
            self,
            async move {
                let Ok(results) = task.await else { return };
                let mut changed = false;
                {
                    let mut p = this.imp().profiles.borrow_mut();
                    for (id, country) in results {
                        if country.is_some() && p.set_country(&id, country) {
                            changed = true;
                        }
                    }
                }
                if changed {
                    this.save_profiles();
                    this.sync_from_profiles();
                }
            }
        ));
    }

    pub fn remove_server(&self, id: &str) {
        let was_selected = self.imp().profiles.borrow().selected.as_deref() == Some(id);
        self.imp().profiles.borrow_mut().remove(id);
        self.save_profiles();
        self.sync_from_profiles();
        if was_selected && self.uses_selected() {
            self.disconnect();
        }
    }

    /// The person picks a server, which ends the choice of Automatic.
    pub fn select_server(&self, id: &str) {
        let marked = !self.select(id);
        if marked && !(self.choosing() && self.imp().profiles.borrow().get(id).is_some()) {
            return;
        }
        self.imp().login.take();
        self.imp().choosing.set(false);
        if self.busy() && !self.session_active() {
            // Chosen by hand while Automatic was still looking.
            self.stop_latency_test();
            self.connect_selected();
        } else {
            self.end_and(Wish::Reconnected);
        }
    }

    /// Returns `false` when `id` no longer exists or was selected already.
    fn select(&self, id: &str) -> bool {
        {
            let mut p = self.imp().profiles.borrow_mut();
            if p.get(id).is_none() || p.selected.as_deref() == Some(id) {
                return false;
            }
            p.selected = Some(id.to_owned());
        }
        self.save_profiles();
        self.sync_from_profiles();
        true
    }

    pub fn set_apply_mode_from_ui(&self, mode: &str) {
        let Some(mode) = str_to_mode(mode) else {
            return;
        };
        let changed = {
            let mut p = self.imp().profiles.borrow_mut();
            let changed = p.apply_mode != mode;
            p.apply_mode = mode;
            changed
        };
        if changed {
            self.save_profiles();
            self.set_apply_mode(mode_to_str(mode));
            self.reconnect();
        }
    }

    pub fn log_lines(&self) -> Vec<String> {
        self.imp().log.borrow().iter().cloned().collect()
    }

    pub fn last_error(&self) -> Option<String> {
        self.imp().last_error.borrow().clone()
    }

    pub fn access_events(&self) -> Vec<AccessEvent> {
        self.imp().access.borrow().iter().cloned().collect()
    }

    fn push_log(&self, line: String) {
        if let Some(ev) = parse_access_line(&line) {
            if PROBE_TAGS.contains(&ev.inbound.as_str()) {
                return;
            }
            {
                let mut access = self.imp().access.borrow_mut();
                if access.len() >= MAX_ACCESS_EVENTS {
                    access.pop_front();
                }
                access.push_back(ev.clone());
            }
            self.emit_by_name::<()>("access-event", &[&AccessEventBox(ev)]);
            // Access lines live in "Live connections"; keeping them here too
            // would push Xray's errors out of the 500-line log in minutes.
            return;
        }
        {
            let mut log = self.imp().log.borrow_mut();
            if log.len() >= MAX_LOG_LINES {
                log.pop_front();
            }
            log.push_back(line.clone());
        }
        self.emit_by_name::<()>("log-line", &[&line]);
    }

    pub fn clear_log(&self) {
        self.imp().log.borrow_mut().clear();
    }

    pub fn clear_access_events(&self) {
        self.imp().access.borrow_mut().clear();
    }

    /// Tells whether a window is on the screen: nobody needs the traffic
    /// otherwise.
    pub fn set_shown(&self, shown: bool) {
        self.imp().shown.send_if_modified(|was| {
            let changed = *was != shown;
            *was = shown;
            changed
        });
        if !shown {
            self.set_traffic_text(String::new());
        }
    }

    // -- connection ---------------------------------------------------------

    /// Restores a system proxy left behind by a previous session. Returns
    /// `true` if something was restored.
    pub fn recover_from_crash(&self) -> bool {
        // A core left running by a killed app would keep the port (and, in
        // tunnel mode, the routes) while nothing controls it.
        runtime().block_on(core_supervisor().stop_orphan());
        let sysproxy = SysProxy::new(paths::state_file());
        let mut restored = false;
        if sysproxy.is_dirty() {
            tracing::warn!("previous session left the system proxy applied; restoring");
            match runtime().block_on(sysproxy.restore()) {
                Ok(()) => restored = true,
                Err(e) => {
                    tracing::error!("restore failed: {e}");
                    self.imp()
                        .startup_warning
                        .borrow_mut()
                        .get_or_insert_with(|| (STUCK_PROXY_NOTE, stuck_proxy_message()));
                }
            }
        }
        let (mode, port) = {
            let p = self.imp().profiles.borrow();
            (p.apply_mode, p.local_port)
        };
        // In the other modes a proxy on our port is the user's own setting.
        if mode == ApplyMode::SystemProxy {
            match runtime().block_on(sysproxy.release_stray(port)) {
                Ok(released) => restored |= released,
                Err(e) => tracing::error!("cannot turn off the leftover system proxy: {e}"),
            }
        }
        restored
    }

    pub fn toggle(&self) {
        if self.wanted() {
            self.disconnect();
        } else {
            self.connect();
        }
    }

    /// Starts the session over with the current choices. Without a session
    /// there is nothing to do: the next one reads them when it starts.
    fn reconnect(&self) {
        let next = if self.choosing() {
            Wish::ConnectedAnew
        } else {
            Wish::Reconnected
        };
        self.end_and(next);
    }

    /// Ends the session, if there is one, for the `next`.
    fn end_and(&self, next: Wish) {
        if self.wanted() && self.stop_session() {
            self.set_wish(next);
        }
    }

    fn set_wish(&self, wish: Wish) {
        self.imp().wish.set(wish);
        self.notify_wanted();
    }

    /// `true` while a session is running or starting (not during the
    /// fastest-server test, which reads the settings only when it ends).
    fn session_active(&self) -> bool {
        self.imp().cmd_tx.borrow().is_some()
    }

    /// `true` when Automatic is still to find the server to connect to.
    fn choosing(&self) -> bool {
        match self.imp().wish.get() {
            Wish::Disconnected | Wish::Reconnected => false,
            Wish::Connected => self.imp().choosing.get() || !self.session_active(),
            Wish::ConnectedAnew => true,
        }
    }

    /// `true` while the selected server is the one of the session, or the
    /// one the login is to try again.
    fn uses_selected(&self) -> bool {
        if self.session_active() {
            !self.imp().choosing.get()
        } else {
            self.imp().login.borrow().is_some() && !self.imp().profiles.borrow().auto_select
        }
    }

    /// Asks the session to end; `false` when there is none.
    fn stop_session(&self) -> bool {
        let Some(tx) = self.imp().cmd_tx.borrow().clone() else {
            return false;
        };
        self.set_busy(true);
        self.set_status_text(gettext("Disconnecting…"));
        runtime().spawn(async move {
            let _ = tx.send(Cmd::Stop).await;
        });
        true
    }

    pub fn connect(&self) {
        if self.wanted() {
            return;
        }
        self.imp().login.take();
        if self.session_active() {
            self.set_wish(Wish::ConnectedAnew);
        } else {
            self.start();
        }
    }

    /// Connects as soon as the program starts, with patience for a network
    /// that is not up yet.
    pub fn connect_at_login(&self) {
        let monitor = gio::NetworkMonitor::default();
        let watch = monitor.connect_network_changed(clone!(
            #[weak(rename_to = this)]
            self,
            move |_, up| this.network_changed(up)
        ));
        self.imp().login.replace(Some(Login {
            policy: RestartPolicy::default(),
            next_try: None,
            network_up: monitor.is_network_available(),
            monitor,
            watch: Some(watch),
        }));
        self.start();
    }

    /// Starts the connection of the login over when the network comes.
    fn network_changed(&self, up: bool) {
        // The tunnel of a session is a network too, and so is told its end.
        if self.session_active() && self.imp().profiles.borrow().apply_mode == ApplyMode::Tunnel {
            return;
        }
        if let Some(login) = self.imp().login.borrow_mut().as_mut() {
            let was_up = std::mem::replace(&mut login.network_up, up);
            if !up || was_up || login.watch.is_none() {
                return;
            }
            login.stop_watching();
            login.stop_waiting();
            login.policy.reset();
        } else {
            return;
        }
        if self.session_active() {
            self.end_and(Wish::ConnectedAnew);
        } else {
            self.stop_latency_test();
            self.start();
        }
    }

    /// Tries the connection of the login again in a while. Returns `false`
    /// when `failure` is not for want of a network or it was tried enough.
    fn retry_login(&self, failure: &Error) -> bool {
        let offline = matches!(
            failure,
            Error::NoAnswer | Error::Http(_) | Error::GeoMissing { .. }
        );
        let mut slot = self.imp().login.borrow_mut();
        let Some(login) = slot.as_mut() else {
            return false;
        };
        let delay = login.policy.next_delay().filter(|_| offline);
        let Some(delay) = delay else {
            // Only a network still to come can change the outcome.
            if login.network_up || !offline {
                *slot = None;
            }
            return false;
        };
        login.next_try = Some(glib::spawn_future_local(clone!(
            #[weak(rename_to = this)]
            self,
            async move {
                glib::timeout_future(delay).await;
                this.start();
            }
        )));
        true
    }

    fn start(&self) {
        self.set_wish(Wish::Connected);
        if self.imp().profiles.borrow().auto_select
            && self.imp().profiles.borrow().servers.len() > 1
        {
            // Pick the fastest server first, then connect to it.
            self.set_busy(true);
            self.set_status_text(gettext("Finding the fastest server…"));
            self.test_latency(
                AUTOMATIC_TESTS_AT_ONCE,
                Some(AUTOMATIC_GRACE),
                clone!(
                    #[weak(rename_to = this)]
                    self,
                    move |mut fastest| {
                        fastest.truncate(AUTOMATIC_CANDIDATES);
                        this.open_session(&fastest);
                    }
                ),
            );
            return;
        }
        self.connect_selected();
    }

    fn connect_selected(&self) {
        self.open_session(&[]);
    }

    /// Connects to the first of `fastest` that answers, or to the selected
    /// server when none of them is left.
    fn open_session(&self, fastest: &[String]) {
        let params = {
            let p = self.imp().profiles.borrow();
            let candidate = |entry: &ServerEntry| {
                Arc::new(Candidate {
                    id: entry.id.clone(),
                    server: entry.server.clone(),
                })
            };
            let mut candidates: Vec<_> = fastest
                .iter()
                .filter_map(|id| p.get(id).map(candidate))
                .collect();
            self.imp().choosing.set(!candidates.is_empty());
            if candidates.is_empty() {
                candidates.extend(p.selected_entry().map(candidate));
            }
            (!candidates.is_empty()).then(|| SessionParams {
                candidates,
                local_port: p.local_port,
                route_preset: p.route_preset,
                listed_domains: p.listed_domains.clone(),
                apply_mode: p.apply_mode,
                dns: p.dns.clone(),
                custom_rules: p.custom_rules.clone(),
                config_override: p.config_override.clone(),
            })
        };
        let Some(params) = params else {
            self.imp().login.take();
            self.set_wish(Wish::Disconnected);
            self.set_busy(false);
            self.set_status_text(gettext("Choose a server to connect"));
            return;
        };

        self.set_wish(Wish::Connected);
        self.set_busy(true);
        *self.imp().last_error.borrow_mut() = None;
        self.set_status_text(gettext("Connecting…"));

        let (ui_tx, ui_rx) = async_channel::unbounded::<UiEvent>();
        let (cmd_tx, cmd_rx) = tokio::sync::mpsc::channel::<Cmd>(4);
        *self.imp().cmd_tx.borrow_mut() = Some(cmd_tx);
        let session = self.imp().session.get() + 1;
        self.imp().session.set(session);

        let user_agent = obscure_core::user_agent(obscure_core::APP_VERSION);
        let shown = self.imp().shown.subscribe();
        runtime().spawn(actor(params, user_agent, ui_tx, cmd_rx, shown));

        glib::spawn_future_local(clone!(
            #[weak(rename_to = this)]
            self,
            async move {
                while let Ok(ev) = ui_rx.recv().await {
                    if this.imp().session.get() != session {
                        // A newer session took over; only keep its log lines.
                        if let UiEvent::Log(line) = ev {
                            this.push_log(format!("[previous session] {line}"));
                        }
                        continue;
                    }
                    this.handle_event(ev);
                }
                // The actor is gone. Normally its last event already settled
                // the state; if it panicked, don't leave the UI "connecting".
                if this.imp().session.get() == session && this.session_active() {
                    this.push_log("connection engine stopped unexpectedly".into());
                    runtime().spawn(async {
                        let _ = SysProxy::new(paths::state_file()).restore().await;
                    });
                    this.finish_session(gettext("Disconnected"));
                }
            }
        ));
    }

    pub fn disconnect(&self) {
        self.imp().login.take();
        self.set_wish(Wish::Disconnected);
        if !self.stop_session() && self.busy() {
            // Still choosing the fastest server, or waiting for the network.
            self.stop_latency_test();
            self.set_busy(false);
            self.set_status_text(gettext("Disconnected"));
        }
    }

    /// Synchronous disconnect for application shutdown.
    pub fn shutdown(&self) {
        let tx = self.imp().cmd_tx.borrow_mut().take();
        if let Some(tx) = tx {
            runtime().block_on(async move {
                let _ = tx.send(Cmd::Stop).await;
                // Give the actor time to restore the proxy and stop Xray.
                let _ = tokio::time::timeout(Duration::from_secs(5), tx.closed()).await;
            });
        }
    }

    fn handle_event(&self, ev: UiEvent) {
        let ending = self.imp().wish.get() != Wish::Connected;
        match ev {
            UiEvent::Log(line) => self.push_log(line),
            UiEvent::Disconnected => self.finish_session(gettext("Disconnected")),
            UiEvent::Failed(err) => {
                tracing::error!("connection failed: {err}");
                self.push_log(format!("error: {err}"));
                if ending {
                    self.finish_session(gettext("Disconnected"));
                } else if self.retry_login(&err) {
                    *self.imp().cmd_tx.borrow_mut() = None;
                    self.set_progress_visible(false);
                    self.set_status_text(gettext("Connecting…"));
                } else {
                    let msg = error_message(&err);
                    self.finish_session(msg.clone());
                    self.report_failure(STATE_NOTE, &gettext("Connection failed"), msg);
                }
            }
            UiEvent::Progress(Progress::Done { version }) => {
                self.set_progress_visible(false);
                self.push_log(format!("Xray {version} installed"));
                // The country list comes with it.
                self.resolve_countries();
            }
            UiEvent::ProxyStuck => {
                // The next session takes care of it.
                if !matches!(
                    self.imp().wish.get(),
                    Wish::Reconnected | Wish::ConnectedAnew
                ) {
                    self.report_failure(
                        STUCK_PROXY_NOTE,
                        &gettext("Disconnected"),
                        stuck_proxy_message(),
                    );
                }
            }
            UiEvent::ProxySettled => self.settle_stuck_proxy(),
            // Sent before the session heard that it has to end.
            _ if ending => {}
            UiEvent::Progress(p) => match p {
                Progress::Resolving => {
                    self.set_status_text(gettext("Preparing the connection engine…"));
                }
                Progress::Downloading { received, total } => {
                    self.set_progress_visible(true);
                    let frac = total
                        .filter(|t| *t > 0)
                        .map(|t| received as f64 / t as f64)
                        .unwrap_or(0.0);
                    self.set_progress(frac);
                    let mb = received as f64 / 1_048_576.0;
                    let text = match total {
                        Some(t) => gettext("Downloading the connection engine: %a of %b MB")
                            .replace("%a", &format!("{mb:.0}"))
                            .replace("%b", &format!("{:.0}", t as f64 / 1_048_576.0)),
                        None => gettext("Downloading the connection engine: %a MB")
                            .replace("%a", &format!("{mb:.0}")),
                    };
                    self.set_status_text(text);
                }
                Progress::Verifying => self.set_status_text(gettext("Verifying the download…")),
                Progress::Extracting => {
                    self.set_status_text(gettext("Installing the connection engine…"))
                }
                // Handled above.
                Progress::Done { .. } => {}
            },
            UiEvent::Restarting { direct } => {
                self.set_connected(false);
                self.set_busy(true);
                self.set_traffic_text(String::new());
                if !direct {
                    self.set_status_text(gettext("Connecting…"));
                } else if self.status_text() != direct_traffic_message() {
                    self.set_status_text(direct_traffic_message());
                    self.emit_by_name::<()>(
                        "notification",
                        &[
                            &STATE_NOTE,
                            &gettext("Disconnected"),
                            &direct_traffic_message(),
                            &false,
                        ],
                    );
                }
            }
            // Asked for before the window went away.
            UiEvent::Traffic(_) if !*self.imp().shown.borrow() => {}
            UiEvent::Traffic(sample) => {
                self.set_traffic_text(format!(
                    "↑ {} · ↓ {} · {}",
                    format_rate(sample.up_rate),
                    format_rate(sample.down_rate),
                    format_bytes(sample.total.uplink + sample.total.downlink)
                ));
            }
            UiEvent::Starting { first: true } => self.set_status_text(gettext("Connecting…")),
            UiEvent::Starting { first: false } => {
                self.set_status_text(gettext("No answer. Trying another server…"));
            }
            UiEvent::AwaitingPermission => {
                self.set_status_text(gettext("Waiting for your permission…"));
            }
            UiEvent::Connected {
                used,
                notify,
                proxy_applied,
            } => {
                if !self.holds(&used) {
                    // Removed or changed while it was being tried.
                    self.reconnect();
                    return;
                }
                self.imp().login.take();
                self.imp().choosing.set(false);
                self.select(&used.id);
                self.set_progress_visible(false);
                self.set_busy(false);
                self.set_connected(true);
                let mode = self.imp().profiles.borrow().apply_mode;
                if proxy_applied && mode == ApplyMode::SystemProxy {
                    self.settle_stuck_proxy();
                }
                self.set_status_text(match mode {
                    _ if !proxy_applied => gettext(
                        "Could not change the system proxy. The local connection is still available.",
                    ),
                    ApplyMode::SystemProxy => gettext("Connected · system proxy active"),
                    ApplyMode::LocalOnly => gettext("Connected · local proxy only"),
                    ApplyMode::Tunnel => gettext("Connected · all traffic through the tunnel"),
                });
                if notify && proxy_applied {
                    self.emit_by_name::<()>(
                        "notification",
                        &[
                            &STATE_NOTE,
                            &gettext("Connected"),
                            &self.selected_name(),
                            &false,
                        ],
                    );
                } else if notify {
                    self.emit_by_name::<()>(
                        "notification",
                        &[
                            &STATE_NOTE,
                            &gettext("Connected"),
                            &self.status_text(),
                            &true,
                        ],
                    );
                }
            }
        }
    }

    /// Following the advice of `stuck_proxy_message` would do harm by now.
    fn settle_stuck_proxy(&self) {
        let mut warning = self.imp().startup_warning.borrow_mut();
        warning.take_if(|(id, _)| *id == STUCK_PROXY_NOTE);
        drop(warning);
        self.emit_by_name::<()>("settled", &[&STUCK_PROXY_NOTE]);
    }

    fn holds(&self, candidate: &Candidate) -> bool {
        self.imp()
            .profiles
            .borrow()
            .get(&candidate.id)
            .is_some_and(|e| unnamed(&e.server) == unnamed(&candidate.server))
    }

    /// Settles the end of a session and starts the next one if there is a wish
    /// for it.
    fn finish_session(&self, status: String) {
        *self.imp().cmd_tx.borrow_mut() = None;
        self.set_traffic_text(String::new());
        self.set_progress_visible(false);
        self.set_busy(false);
        self.set_connected(false);
        self.set_status_text(status);
        match self.imp().wish.get() {
            Wish::Disconnected => {}
            // It ended by itself.
            Wish::Connected => self.set_wish(Wish::Disconnected),
            // Same server: a settings change must not re-run the automatic
            // "fastest server" pick and switch servers.
            Wish::Reconnected => self.connect_selected(),
            Wish::ConnectedAnew => self.start(),
        }
    }
}

fn unnamed(server: &Server) -> Server {
    Server {
        name: String::new(),
        ..server.clone()
    }
}

fn mode_to_str(m: ApplyMode) -> &'static str {
    match m {
        ApplyMode::LocalOnly => "local_only",
        ApplyMode::SystemProxy => "system_proxy",
        ApplyMode::Tunnel => "tunnel",
    }
}

fn preset_to_str(p: RoutePreset) -> &'static str {
    match p {
        RoutePreset::All => "all",
        RoutePreset::Smart => "smart",
        RoutePreset::OnlyListed => "only_listed",
    }
}

fn str_to_preset(s: &str) -> Option<RoutePreset> {
    match s {
        "all" => Some(RoutePreset::All),
        "smart" => Some(RoutePreset::Smart),
        "only_listed" => Some(RoutePreset::OnlyListed),
        _ => None,
    }
}

fn str_to_mode(s: &str) -> Option<ApplyMode> {
    match s {
        "local_only" => Some(ApplyMode::LocalOnly),
        "system_proxy" => Some(ApplyMode::SystemProxy),
        "tunnel" => Some(ApplyMode::Tunnel),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// tokio side

/// The proxy settings of the desktop during a session. Only the system proxy
/// mode changes them.
struct DesktopProxy<'a> {
    settings: SysProxy,
    /// `None` in the other modes.
    port: Option<u16>,
    on: bool,
    ui: &'a async_channel::Sender<UiEvent>,
}

impl DesktopProxy<'_> {
    /// Gives back what an earlier session left, so a failed connection never
    /// leaves the desktop on a dead port and `turn_on` never saves our own
    /// values as the user's.
    async fn clear_leftovers(&mut self) {
        self.turn_off().await;
        let Some(port) = self.port else { return };
        match self.settings.release_stray(port).await {
            Ok(true) => self.log("leftover system proxy turned off".into()),
            Ok(false) => {}
            Err(e) => self.log(format!("cannot turn off the leftover system proxy: {e}")),
        }
    }

    /// Returns `false` when the desktop refuses it, which is not fatal: the
    /// local proxy works.
    async fn turn_on(&mut self) -> bool {
        let Some(port) = self.port else { return true };
        if !self.on {
            match self.settings.apply(port).await {
                Ok(()) => self.on = true,
                Err(e) => self.log(format!("system proxy not applied: {e}")),
            }
        }
        self.on
    }

    /// Gives the desktop its own settings back. Returns `false` when it
    /// refuses them.
    async fn turn_off(&mut self) -> bool {
        match self.settings.restore().await {
            Ok(()) => self.on = false,
            Err(e) => self.log(format!("restoring system proxy failed: {e}")),
        }
        !self.on
    }

    fn log(&self, line: String) {
        tracing::warn!("{line}");
        let _ = self.ui.send_blocking(UiEvent::Log(line));
    }
}

/// Runs one session and leaves the desktop as it was.
async fn actor(
    params: SessionParams,
    user_agent: String,
    ui: async_channel::Sender<UiEvent>,
    mut cmds: tokio::sync::mpsc::Receiver<Cmd>,
    mut shown: tokio::sync::watch::Receiver<bool>,
) {
    let mut proxy = DesktopProxy {
        settings: SysProxy::new(paths::state_file()),
        port: (params.apply_mode == ApplyMode::SystemProxy).then_some(params.local_port),
        on: false,
        ui: &ui,
    };
    proxy.clear_leftovers().await;
    if !proxy.settings.is_dirty() {
        let _ = ui.send_blocking(UiEvent::ProxySettled);
    }
    let outcome = run_session(&params, &user_agent, &mut proxy, &ui, &mut cmds, &mut shown).await;
    let _ = ui.send_blocking(if proxy.settings.is_dirty() {
        UiEvent::ProxyStuck
    } else {
        UiEvent::ProxySettled
    });
    let _ = ui.send_blocking(match outcome {
        Ok(()) => UiEvent::Disconnected,
        Err(e) => UiEvent::Failed(e),
    });
}

/// Connects and keeps the connection until it is told to stop, or cannot any
/// more.
///
/// The settings of the desktop change only between the parts that a stop can
/// cancel: a change dropped halfway would race with the one that undoes it.
async fn run_session(
    params: &SessionParams,
    user_agent: &str,
    proxy: &mut DesktopProxy<'_>,
    ui: &async_channel::Sender<UiEvent>,
    cmds: &mut tokio::sync::mpsc::Receiver<Cmd>,
    shown: &mut tokio::sync::watch::Receiver<bool>,
) -> obscure_core::Result<()> {
    let send = |ev: UiEvent| {
        let _ = ui.send_blocking(ev);
    };
    let manager = CoreManager::new(paths::core_dir(), user_agent);
    let supervisor = core_supervisor();
    // Dropping the future kills a half-started core (`kill_on_drop`) and the
    // polkit prompt.
    let ready = tokio::select! {
        r = setup_session(params, &manager, &supervisor, ui) => r,
        _ = cmds.recv() => return Ok(()),
    };
    // After the setup: in tunnel mode a download already running would lose its
    // connection to the route change. A failed setup needs the updates more.
    tokio::spawn(refresh_engine(manager, ui.downgrade()));
    let mut running = ready?;

    let mut policy = RestartPolicy::default();
    let mut notify = true;
    let outcome = 'session: loop {
        let proxy_applied = proxy.turn_on().await;
        send(UiEvent::Connected {
            used: running.candidate.clone(),
            notify,
            proxy_applied,
        });
        let connected_at = tokio::time::Instant::now();
        let Some(mut failure) = watch_core(&mut running, cmds, ui, shown).await else {
            break Ok(());
        };
        if connected_at.elapsed() > Duration::from_secs(60) {
            policy.reset();
        }
        // The desktop keeps the proxy for a first restart, usually over in a
        // moment. After that it has to work without us. The routes of a tunnel
        // are gone with its core.
        let mut direct = params.apply_mode == ApplyMode::Tunnel;
        let candidate = running.candidate.clone();
        running = loop {
            let Some(delay) = policy.next_delay() else {
                break 'session Err(failure);
            };
            let reason = failure.to_string();
            let reason = reason.lines().next().unwrap_or_default();
            send(UiEvent::Log(format!(
                "{reason} restarting in {delay:?} (attempt {})",
                policy.attempts()
            )));
            send(UiEvent::Restarting { direct });
            let restart = async {
                tokio::time::sleep(delay).await;
                start_core(&supervisor, params, &candidate, ANSWER_TIMEOUT, ui).await
            };
            let restarted = tokio::select! {
                r = restart => r,
                _ = cmds.recv() => break 'session Ok(()),
            };
            match restarted {
                Ok(running) => break running,
                Err(e) => failure = e,
            }
            direct |= proxy.on && proxy.turn_off().await;
        };
        notify = direct;
    };

    proxy.turn_off().await;
    running.core.stop().await;
    outcome
}

/// Passes on what the core tells until it ends, which it returns, or until
/// the session is told to stop.
async fn watch_core(
    running: &mut Running,
    cmds: &mut tokio::sync::mpsc::Receiver<Cmd>,
    ui: &async_channel::Sender<UiEvent>,
    shown: &mut tokio::sync::watch::Receiver<bool>,
) -> Option<Error> {
    let mut stats = StatsClient::new(running.api_port).ok();
    let mut meter = RateMeter::default();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = cmds.recv() => return None,
            event = running.core.next_event() => match event {
                CoreEvent::Log(line) => {
                    let _ = ui.send_blocking(UiEvent::Log(line));
                }
                // The log has its last words.
                CoreEvent::Exited(status) => {
                    return Some(Error::CoreExited { status, output: String::new() });
                }
            },
            Ok(()) = shown.changed() => {
                meter = RateMeter::default();
                tick.reset_immediately();
            }
            _ = tick.tick(), if *shown.borrow() => {
                // Bounded so a stuck stats call never delays Stop.
                if let Some(client) = stats.as_mut()
                    && let Ok(Ok(traffic)) =
                        tokio::time::timeout(Duration::from_millis(800), client.proxy_traffic()).await
                    && let Some(sample) = meter.update(traffic)
                {
                    let _ = ui.send_blocking(UiEvent::Traffic(sample));
                }
            }
        }
    }
}

/// Downloads a newer core, for the next connection to adopt, and new geo data,
/// each at most once a day. Outlives the session it was started from.
async fn refresh_engine(manager: CoreManager, ui: async_channel::WeakSender<UiEvent>) {
    let log = |line: String| {
        tracing::info!("{line}");
        if let Some(ui) = ui.upgrade() {
            let _ = ui.send_blocking(UiEvent::Log(line));
        }
    };
    if !manager.is_installed() {
        return;
    }
    match manager.prepare_upgrade().await {
        Ok(Some(version)) => log(format!("Xray {version} ready for the next connection")),
        Ok(None) => {}
        Err(e) => log(format!("core update failed: {e}")),
    }
    if manager.geo_needs_update() {
        match manager.update_geo().await {
            Ok(()) => log("geo data updated".into()),
            Err(e) => log(format!("geo update failed: {e}")),
        }
    }
}

/// A core whose server answers.
struct Running {
    candidate: Arc<Candidate>,
    core: RunningCore,
    /// Where it tells the traffic.
    api_port: u16,
}

/// What the app needs to know of the configuration it wrote.
struct SessionConfig {
    api: u16,
    /// `None` with the user's own configuration, which has no such inbounds.
    probe: Option<[u16; TARGETS.len()]>,
    tunnel_interface: String,
    /// Kept from other programs until the core listens.
    _held: Vec<tokio::net::TcpSocket>,
}

/// Writes the configuration of the session, with ports that are free now.
fn write_session_config(
    params: &SessionParams,
    server: &Server,
) -> obscure_core::Result<SessionConfig> {
    let ([api, first, second], held) = free_ports()?;
    let mut probe = None;
    let config = match &params.config_override {
        Some(raw) => {
            let config = with_api(raw, api)?;
            if !listens_on(&config, params.local_port) {
                return Err(Error::OverridePort(params.local_port));
            }
            config
        }
        None => {
            probe = Some([first, second]);
            let mut opts = ConfigOptions::new(server);
            opts.local_port = params.local_port;
            opts.route_preset = params.route_preset;
            opts.listed_domains = &params.listed_domains;
            opts.dns = &params.dns;
            opts.api_port = Some(api);
            opts.probe_ports = probe;
            opts.tunnel = params.apply_mode == ApplyMode::Tunnel;
            opts.custom_rules = &params.custom_rules;
            build(&opts)
        }
    };
    write_config(&paths::runtime_config_file(), &config)?;
    Ok(SessionConfig {
        api,
        probe,
        tunnel_interface: tunnel_interface(&config).to_owned(),
        _held: held,
    })
}

/// Installs or upgrades the core, gets tunnel permission and starts Xray.
async fn setup_session(
    params: &SessionParams,
    manager: &CoreManager,
    supervisor: &Supervisor,
    ui: &async_channel::Sender<UiEvent>,
) -> obscure_core::Result<Running> {
    let send = |ev: UiEvent| {
        let _ = ui.send_blocking(ev);
    };
    let ui_progress = ui.clone();
    manager
        .ensure_installed(move |p| {
            let _ = ui_progress.send_blocking(UiEvent::Progress(p));
        })
        .await?;

    // An upgrade is judged by this configuration; the core gets its own.
    let best = params.candidates.first().ok_or(Error::NoAnswer)?;
    write_session_config(params, &best.server)?;
    let cfg_path = paths::runtime_config_file();
    match manager.adopt_upgrade(&cfg_path).await {
        Ok(Some(Adoption::Adopted(version))) => {
            send(UiEvent::Log(format!("Xray {version} installed")));
        }
        Ok(Some(Adoption::Refused { version, output })) => send(UiEvent::Log(format!(
            "Xray {version} refused this configuration, keeping the installed one: {output}"
        ))),
        Ok(None) => {}
        Err(e) => send(UiEvent::Log(format!("core upgrade not installed: {e}"))),
    }

    // Tunnel mode: the binary needs file capabilities. Ask once through
    // polkit; a core update replaces the binary, so this is re-checked on
    // every connection.
    if params.apply_mode == ApplyMode::Tunnel {
        // Stable cores older than 26.7.11 create the interface but never set
        // routes: the tunnel would "connect" and carry nothing. Upgrade first.
        let ui_progress = ui.clone();
        let (version, replaced) = manager
            .ensure_tun_capable(&cfg_path, move |p| {
                let _ = ui_progress.send_blocking(UiEvent::Progress(p));
            })
            .await?;
        if replaced {
            send(UiEvent::Log(format!(
                "tunnel: core updated to {version} for routing support"
            )));
        }
        let xray = manager.xray_path();
        let status = capabilities(&xray);
        if status != CapStatus::Granted {
            send(UiEvent::Log(format!(
                "tunnel: capabilities {status:?}, requesting grant"
            )));
            send(UiEvent::AwaitingPermission);
            match grant(&helper_path(), &xray).await? {
                CapStatus::Granted => send(UiEvent::Log("tunnel: capabilities granted".into())),
                other => {
                    return Err(Error::Tun(format!(
                        "capabilities still {other:?} after grant"
                    )));
                }
            }
        }
    }

    let last = params.candidates.len() - 1;
    let mut failure = Error::NoAnswer;
    for (i, candidate) in params.candidates.iter().enumerate() {
        send(UiEvent::Starting { first: i == 0 });
        let timeout = if i == last {
            ANSWER_TIMEOUT
        } else {
            CANDIDATE_TIMEOUT
        };
        match start_core(supervisor, params, candidate, timeout, ui).await {
            Err(Error::NoAnswer) => {}
            // It names a cause, which no silent server after it does.
            Err(e @ Error::ConfigRejected(_)) => failure = e,
            result => return result,
        }
    }
    Err(failure)
}

/// Starts the core and makes sure the server answers through it.
async fn start_core(
    supervisor: &Supervisor,
    params: &SessionParams,
    candidate: &Arc<Candidate>,
    timeout: Duration,
    ui: &async_channel::Sender<UiEvent>,
) -> obscure_core::Result<Running> {
    let config = write_session_config(params, &candidate.server)?;
    let mut core = supervisor
        .start(&paths::runtime_config_file(), params.local_port)
        .await?;
    let Err(e) = wait_until_usable(params, &config, timeout).await else {
        return Ok(Running {
            candidate: candidate.clone(),
            core,
            api_port: config.api,
        });
    };
    let exited = core.check_exit();
    let output = drain_log(&mut core, ui);
    core.stop().await;
    Err(match exited {
        Some(status) => Error::CoreExited { status, output },
        None => e,
    })
}

async fn wait_until_usable(
    params: &SessionParams,
    config: &SessionConfig,
    timeout: Duration,
) -> obscure_core::Result<()> {
    let tunnel = params.apply_mode == ApplyMode::Tunnel;
    if tunnel {
        wait_until_routed(&config.tunnel_interface, ROUTE_TIMEOUT).await?;
    }
    match config.probe {
        Some(ports) => wait_for_answer(&local_addresses(ports), timeout).await,
        // With the tunnel up, any connection goes through it.
        None if tunnel => wait_for_answer(&TUNNEL_TARGETS, timeout)
            .await
            .map_err(|_| Error::StartTimeout("tunnel: no traffic passes".into())),
        None => Ok(()),
    }
}

/// Passes on the lines of a core that is gone or about to be, and returns them.
fn drain_log(core: &mut RunningCore, ui: &async_channel::Sender<UiEvent>) -> String {
    let mut output = Vec::new();
    while let Ok(CoreEvent::Log(line)) = core.events.try_recv() {
        let _ = ui.send_blocking(UiEvent::Log(line.clone()));
        output.push(line);
    }
    output.join("\n")
}

/// Downloads a subscription. A failed request reads as a problem with the
/// subscription: [`Error::Http`] is told as one with the engine.
async fn fetch_subscription(url: String) -> Result<Fetched, Error> {
    let task = runtime().spawn(async move {
        let user_agent = obscure_core::user_agent(obscure_core::APP_VERSION);
        fetch(&obscure_core::http_client(&user_agent), &url).await
    });
    match task.await {
        Ok(Err(Error::Http(e))) if !e.is_timeout() => Err(Error::Subscription(e.to_string())),
        Ok(result) => result,
        Err(e) => Err(Error::Subscription(e.to_string())),
    }
}

/// The geoip database is ~17 MB; load it once per process, off the UI thread.
async fn geoip_db(path: &std::path::Path) -> Option<std::sync::Arc<obscure_core::geoip::GeoIpDb>> {
    use std::sync::{Arc, OnceLock};
    use tokio::sync::Mutex;
    static DB: OnceLock<Mutex<Option<Arc<obscure_core::geoip::GeoIpDb>>>> = OnceLock::new();
    let slot = DB.get_or_init(|| Mutex::new(None));
    let mut guard = slot.lock().await;
    if let Some(db) = guard.as_ref() {
        return Some(db.clone());
    }
    let path = path.to_path_buf();
    let db = tokio::task::spawn_blocking(move || obscure_core::geoip::GeoIpDb::load(&path))
        .await
        .ok()?
        .map_err(|e| tracing::warn!("geoip: {e}"))
        .ok()?;
    let db = Arc::new(db);
    *guard = Some(db.clone());
    Some(db)
}

/// Supervisor of the connection core; records its pid so a core orphaned by
/// a killed app is stopped on the next start.
fn core_supervisor() -> Supervisor {
    Supervisor::new(paths::core_dir().join("xray"), paths::core_dir())
        .with_pid_file(paths::data_dir().join("xray.pid"))
}

/// Installed helper if present, otherwise, for development, the one from the
/// build tree. A release never runs that one as root.
fn helper_path() -> std::path::PathBuf {
    let installed = std::path::Path::new(crate::config::LIBEXECDIR).join("obscure-helper");
    if installed.exists() {
        return installed;
    }
    let build = std::path::Path::new(crate::config::BUILD_HELPER);
    if crate::config::PROFILE == "development" && build.exists() {
        return build.to_path_buf();
    }
    installed
}

fn direct_traffic_message() -> String {
    gettext("Trying to connect again. Until then, sites open without the protected connection.")
}

fn stuck_proxy_message() -> String {
    gettext(
        "The system proxy could not be turned off, so sites may not open. Turn it off in the network settings of your system.",
    )
}

fn load_problem_message(problem: LoadProblem) -> String {
    match problem {
        LoadProblem::MovedAside => gettext(
            "Your saved servers could not be read. A copy was kept next to the settings file and the list starts empty.",
        ),
        LoadProblem::PartlyRead => gettext(
            "Some saved servers or settings could not be read and were left out. A copy of the original was kept next to the settings file.",
        ),
        LoadProblem::NotSaving => gettext(
            "Not all saved servers and settings could be read and no copy could be made. Changes made now will not be saved.",
        ),
    }
}

#[cfg(test)]
mod tests;
