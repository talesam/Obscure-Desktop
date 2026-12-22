use std::cell::RefCell;
use std::rc::Rc;

use adw::prelude::*;
use adw::subclass::prelude::*;
use gettextrs::gettext;
use gtk::{gio, glib};

use crate::config::{APP_ID, PROFILE};
use crate::connection::{ConnectionManager, STUCK_PROXY_NOTE};
use crate::tray::{ObscureTray, TrayCmd};
use crate::window::ObscureWindow;
use obscure_core::APP_VERSION;

/// What the tray shows; sent as a whole so it is always consistent.
#[derive(Clone)]
struct TrayState {
    connected: bool,
    wanted: bool,
    server: String,
    status: String,
}

mod imp {
    use super::*;

    #[derive(Default)]
    pub struct ObscureApplication {
        pub manager: std::cell::OnceCell<ConnectionManager>,
        pub recovered: std::cell::Cell<bool>,
        pub tray: std::cell::RefCell<Option<ksni::Handle<ObscureTray>>>,
        pub settings: std::cell::OnceCell<gio::Settings>,
        /// Keeps the app alive while a tray icon exists.
        pub hold_guard: std::cell::RefCell<Option<gio::ApplicationHoldGuard>>,
        /// `--start-minimized`: do not show the window if a tray exists.
        pub start_minimized: std::cell::Cell<bool>,
        pub first_activation: std::cell::Cell<bool>,
        /// Window kept hidden at startup until the tray answers; a temporary
        /// hold keeps the process alive meanwhile.
        pub startup_hold: std::cell::RefCell<Option<gio::ApplicationHoldGuard>>,
        pub tray_decided: std::cell::Cell<bool>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for ObscureApplication {
        const NAME: &'static str = "ObscureApplication";
        type Type = super::ObscureApplication;
        type ParentType = adw::Application;
    }

    impl ObjectImpl for ObscureApplication {
        fn constructed(&self) {
            self.parent_constructed();
            let app = self.obj();
            app.setup_gactions();
            app.set_accels_for_action("app.quit", &["<primary>q"]);
            app.set_accels_for_action("app.preferences", &["<primary>comma"]);
            app.set_accels_for_action("app.shortcuts", &["<primary>question"]);
            app.set_accels_for_action("win.show-connections", &["<primary>l"]);
            app.set_accels_for_action("window.close", &["<primary>w"]);
        }
    }

    impl ApplicationImpl for ObscureApplication {
        fn startup(&self) {
            self.parent_startup();
            self.obj().setup_uninstalled_icons();
            self.obj().load_css();
            let manager = ConnectionManager::new();
            self.recovered.set(manager.recover_from_crash());
            self.manager.set(manager).expect("manager set once");
            self.settings
                .set(gio::Settings::new(APP_ID))
                .expect("settings set once");
            self.obj().handle_termination_signals();
            self.obj().setup_tray();
            self.obj().follow_background_policy();
            // The tray holds the app, which a window closed for good ends. One
            // that stays in the background is only hidden.
            self.obj().connect_window_removed(|app, _| {
                if app.windows().is_empty() {
                    app.quit();
                }
            });
            self.obj().setup_notifications();
            if self.recovered.get() {
                self.obj().withdraw_notification(STUCK_PROXY_NOTE);
            }
            self.obj().setup_global_shortcut();
            self.first_activation.set(true);
            self.obj().manager().refresh_due_subscriptions();
            if self
                .settings
                .get()
                .is_some_and(|s| s.boolean("connect-on-start"))
            {
                self.obj().manager().connect_at_login();
            }
        }

        fn handle_local_options(
            &self,
            options: &glib::VariantDict,
        ) -> std::ops::ControlFlow<glib::ExitCode> {
            if options.contains("version") {
                println!("obscure {APP_VERSION}");
                return std::ops::ControlFlow::Break(glib::ExitCode::SUCCESS);
            }
            if options.contains("start-minimized") {
                self.start_minimized.set(true);
            }
            self.parent_handle_local_options(options)
        }

        fn activate(&self) {
            let app = self.obj();
            let first = self.first_activation.replace(false);
            if first && self.start_minimized.get() {
                // The tray registers asynchronously; do not show the window
                // yet. `setup_tray` shows it if no tray host turns up.
                if self.tray_decided.get() && self.tray.borrow().is_none() {
                    tracing::info!("started minimized but no tray: showing the window");
                } else {
                    tracing::info!("started minimized: window stays hidden");
                    if self.startup_hold.borrow().is_none() {
                        *self.startup_hold.borrow_mut() = Some(app.hold());
                    }
                    return;
                }
            }
            let window = match app.active_window() {
                Some(window) => window,
                None => {
                    let win = ObscureWindow::new(&*app, app.manager());
                    app.apply_background_policy(&win);
                    if self.recovered.replace(false) {
                        win.toast(&gettext(
                            "The system proxy settings from a previous session were restored.",
                        ));
                    }
                    win.upcast()
                }
            };
            window.present();
        }

        /// `obscure vless://…`, a link clicked in a browser, or a second
        /// launch, whose arguments arrive here. They are taken as text: a
        /// `gio::File` rewrites a link and drops its password.
        fn command_line(&self, command_line: &gio::ApplicationCommandLine) -> glib::ExitCode {
            let links: Vec<String> = command_line
                .arguments()
                .iter()
                .skip(1)
                .map(|a| a.to_string_lossy().into_owned())
                .collect();
            if links.is_empty() {
                self.obj().activate();
            } else {
                self.obj().import_links(&links);
            }
            glib::ExitCode::SUCCESS
        }

        /// Links sent over D-Bus, which only come as files.
        fn open(&self, files: &[gio::File], _hint: &str) {
            let links: Vec<String> = files.iter().map(|f| f.uri().into()).collect();
            self.obj().import_links(&links);
        }

        fn shutdown(&self) {
            if let Some(m) = self.manager.get() {
                m.shutdown();
            }
            if let Some(tray) = self.tray.borrow_mut().take() {
                // Unregister from the watcher so the icon disappears at once.
                crate::runtime::runtime().block_on(async {
                    let _ =
                        tokio::time::timeout(std::time::Duration::from_secs(1), tray.shutdown())
                            .await;
                });
            }
            self.hold_guard.borrow_mut().take();
            self.parent_shutdown();
        }
    }

    impl GtkApplicationImpl for ObscureApplication {}
    impl AdwApplicationImpl for ObscureApplication {}
}

glib::wrapper! {
    pub struct ObscureApplication(ObjectSubclass<imp::ObscureApplication>)
        @extends gio::Application, gtk::Application, adw::Application,
        @implements gio::ActionGroup, gio::ActionMap;
}

impl Default for ObscureApplication {
    fn default() -> Self {
        Self::new()
    }
}

impl ObscureApplication {
    pub fn manager(&self) -> &ConnectionManager {
        self.imp()
            .manager
            .get()
            .expect("manager exists after startup")
    }

    pub fn new() -> Self {
        let app: Self = glib::Object::builder()
            .property("application-id", APP_ID)
            .property(
                "flags",
                gio::ApplicationFlags::HANDLES_COMMAND_LINE | gio::ApplicationFlags::HANDLES_OPEN,
            )
            .property("resource-base-path", "/io/github/talesam/Obscure")
            .build();
        app.add_main_option(
            "start-minimized",
            glib::Char::from(0),
            glib::OptionFlags::NONE,
            glib::OptionArg::None,
            &gettext("Start hidden in the tray (used by autostart)"),
            None,
        );
        app.add_main_option(
            "version",
            glib::Char::from(0),
            glib::OptionFlags::NONE,
            glib::OptionArg::None,
            &gettext("Show the version"),
            None,
        );
        app
    }

    fn import_links(&self, links: &[String]) {
        // Opening a link is an explicit request: show the window even if this
        // launch also asked to start minimized.
        self.imp().start_minimized.set(false);
        self.activate();
        if let Some(win) = self.active_window().and_downcast::<ObscureWindow>() {
            win.import_text(&links.join("\n"));
        }
    }

    /// Registers the system-wide shortcut when the preference is on, and
    /// re-evaluates when it changes. The portal session ends when the
    /// runtime task is dropped (app exit).
    fn setup_global_shortcut(&self) {
        // Stop signal of the running portal session, if any.
        let running: Rc<RefCell<Option<tokio::sync::oneshot::Sender<()>>>> = Rc::default();
        let apply = move |app: &Self, at_start: bool| {
            let enabled = app.settings().boolean("global-shortcut");
            if !enabled {
                if let Some(stop) = running.borrow_mut().take() {
                    let _ = stop.send(());
                }
                return;
            }
            if running.borrow().is_some() {
                return;
            }
            let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
            running.replace(Some(stop_tx));
            let (tx, rx) = async_channel::unbounded::<()>();
            let session = crate::runtime::runtime().spawn(crate::shortcuts::run(tx, stop_rx));
            let app = app.clone();
            let running = running.clone();
            glib::spawn_future_local(async move {
                // Ends when the session drops `tx`.
                while rx.recv().await.is_ok() {
                    app.manager().toggle();
                }
                let Ok(Some(failure)) = session.await else {
                    return;
                };
                tracing::warn!("global shortcut unavailable: {}", failure.error);
                running.take();
                // At start the portal may only be late: the preference stays
                // for the next one.
                if !at_start
                    || failure.registered
                    || matches!(failure.error, ashpd::Error::Response(_))
                {
                    let _ = app.settings().set_boolean("global-shortcut", false);
                }
            });
        };
        apply(self, true);
        let app = self.clone();
        self.settings()
            .connect_changed(Some("global-shortcut"), move |_, _| apply(&app, false));
    }

    /// Desktop notifications for connection events. Routine events are
    /// only shown while the window is hidden; failures always.
    fn setup_notifications(&self) {
        let app = self.clone();
        self.manager().connect_closure(
            "notification",
            false,
            glib::closure_local!(move |_m: ConnectionManager,
                                       id: String,
                                       title: String,
                                       body: String,
                                       important: bool| {
                let window_visible = app
                    .active_window()
                    .is_some_and(|w| w.is_visible() && w.is_active());
                if !important && window_visible {
                    // The window tells; an older one with this id does not hold.
                    app.withdraw_notification(&id);
                    return;
                }
                let notification = gio::Notification::new(&title);
                notification.set_body(Some(&body));
                notification.set_icon(&gio::ThemedIcon::new(APP_ID));
                notification.set_default_action("app.activate-window");
                app.send_notification(Some(&id), &notification);
            }),
        );
        self.manager().connect_closure(
            "settled",
            false,
            glib::closure_local!(
                #[weak(rename_to = app)]
                self,
                move |_m: ConnectionManager, id: String| app.withdraw_notification(&id)
            ),
        );
        let activate = gio::ActionEntry::builder("activate-window")
            .activate(|app: &Self, _, _| app.activate())
            .build();
        self.add_action_entries([activate]);
    }

    /// When running from the meson build tree (development profile, not
    /// installed) the icons are not in the icon theme; add build/data/icons
    /// as an unthemed search path so the app icon still shows up.
    fn setup_uninstalled_icons(&self) {
        let build_datadir = crate::config::BUILD_DATADIR;
        if PROFILE != "development" || build_datadir.is_empty() {
            return;
        }
        let installed = std::path::Path::new(crate::config::PKGDATADIR).join("obscure.gresource");
        if installed.exists() {
            return;
        }
        if let Some(display) = gtk::gdk::Display::default() {
            let icons = std::path::Path::new(build_datadir).join("icons");
            gtk::IconTheme::for_display(&display).add_search_path(icons);
        }
    }

    /// SIGTERM/SIGINT/SIGHUP (logout, `kill`, Ctrl+C) go through the normal
    /// shutdown path so the system proxy is restored and Xray is stopped.
    /// Signals are caught on the tokio runtime and forwarded to the main loop.
    fn handle_termination_signals(&self) {
        use tokio::signal::unix::{SignalKind, signal};
        let (tx, rx) = async_channel::bounded::<i32>(1);
        crate::runtime::runtime().spawn(async move {
            let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler");
            let mut int = signal(SignalKind::interrupt()).expect("SIGINT handler");
            let mut hup = signal(SignalKind::hangup()).expect("SIGHUP handler");
            let signum = tokio::select! {
                _ = term.recv() => 15,
                _ = int.recv() => 2,
                _ = hup.recv() => 1,
            };
            let _ = tx.send(signum).await;
        });
        let app = self.clone();
        glib::spawn_future_local(async move {
            if let Ok(signum) = rx.recv().await {
                tracing::info!("signal {signum} received, shutting down cleanly");
                app.quit();
            }
        });
    }

    fn load_css(&self) {
        let provider = gtk::CssProvider::new();
        provider.load_from_resource("/io/github/talesam/Obscure/style.css");
        if let Some(display) = gtk::gdk::Display::default() {
            gtk::style_context_add_provider_for_display(
                &display,
                &provider,
                gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
            );
        }
    }

    fn setup_gactions(&self) {
        let quit = gio::ActionEntry::builder("quit")
            .activate(|app: &Self, _, _| app.quit())
            .build();
        let preferences = gio::ActionEntry::builder("preferences")
            .activate(|app: &Self, _, _| app.show_preferences())
            .build();
        let shortcuts = gio::ActionEntry::builder("shortcuts")
            .activate(|app: &Self, _, _| app.show_shortcuts())
            .build();
        let about = gio::ActionEntry::builder("about")
            .activate(|app: &Self, _, _| app.show_about())
            .build();
        self.add_action_entries([quit, preferences, shortcuts, about]);
    }

    fn show_preferences(&self) {
        let has_tray = self.imp().tray.borrow().is_some();
        crate::preferences_dialog::PreferencesDialog::new(
            self.manager(),
            self.settings(),
            has_tray,
        )
        .present(self.active_window().as_ref());
    }

    fn settings(&self) -> &gio::Settings {
        self.imp()
            .settings
            .get()
            .expect("settings exist after startup")
    }

    /// Whether closing the window should keep the app alive in the tray.
    fn runs_in_background(&self) -> bool {
        self.imp().tray.borrow().is_some() && self.settings().boolean("run-in-background")
    }

    /// Hides instead of destroying the window when running in background.
    fn apply_background_policy(&self, win: &ObscureWindow) {
        win.set_hide_on_close(self.runs_in_background());
    }

    /// Follows the "run in background" preference live, for every window.
    /// Registered once (it used to be once per window and per tray start).
    fn follow_background_policy(&self) {
        let app = self.downgrade();
        self.settings()
            .connect_changed(Some("run-in-background"), move |_, _| {
                let Some(app) = app.upgrade() else { return };
                for win in app.windows() {
                    if let Ok(win) = win.downcast::<ObscureWindow>() {
                        app.apply_background_policy(&win);
                    }
                }
            });
    }

    /// Registers the tray icon (if a host exists) and keeps the app alive
    /// while it is shown. Tray commands are forwarded to the main loop.
    fn setup_tray(&self) {
        let (cmd_tx, cmd_rx) = async_channel::unbounded::<TrayCmd>();
        let (handle_tx, handle_rx) = async_channel::bounded::<Option<ksni::Handle<ObscureTray>>>(1);
        crate::runtime::runtime().spawn(async move {
            let handle = crate::tray::spawn(cmd_tx).await;
            let _ = handle_tx.send(handle).await;
        });

        let app = self.clone();
        glib::spawn_future_local(async move {
            let result = handle_rx.recv().await;
            app.imp().tray_decided.set(true);
            let Ok(Some(handle)) = result else {
                // No tray host: a hidden app would be unreachable, so show
                // the window even when started minimized.
                if app.imp().startup_hold.borrow().is_some() && app.active_window().is_none() {
                    tracing::info!("no tray available: showing the window");
                    app.imp().first_activation.set(false);
                    app.activate();
                }
                app.imp().startup_hold.borrow_mut().take();
                return;
            };
            tracing::info!("tray icon registered");
            *app.imp().tray.borrow_mut() = Some(handle);
            if app.imp().hold_guard.borrow().is_none() {
                *app.imp().hold_guard.borrow_mut() = Some(app.hold());
            }
            // The permanent tray hold replaces the startup hold.
            app.imp().startup_hold.borrow_mut().take();
            if let Some(win) = app.active_window().and_downcast::<ObscureWindow>() {
                app.apply_background_policy(&win);
            }
            app.mirror_state_to_tray();

            while let Ok(cmd) = cmd_rx.recv().await {
                match cmd {
                    TrayCmd::ShowWindow => app.activate(),
                    TrayCmd::ToggleConnection => app.manager().toggle(),
                    TrayCmd::Quit => app.quit(),
                }
            }
        });
    }

    /// Pushes connection state changes to the tray icon and menu. A single
    /// task applies the latest snapshot, so updates can neither arrive out
    /// of order nor pile up (one transition notifies four properties).
    fn mirror_state_to_tray(&self) {
        let Some(handle) = self.imp().tray.borrow().clone() else {
            return;
        };
        let m = self.manager();
        let snapshot = |m: &ConnectionManager| TrayState {
            connected: m.connected(),
            wanted: m.wanted(),
            server: m.selected_name(),
            status: m.status_text(),
        };
        let (tx, mut rx) = tokio::sync::watch::channel(snapshot(m));
        crate::runtime::runtime().spawn(async move {
            loop {
                let state = rx.borrow_and_update().clone();
                handle
                    .update(move |t| {
                        t.connected = state.connected;
                        t.wanted = state.wanted;
                        t.server_name = state.server;
                        t.status_text = state.status;
                    })
                    .await;
                if rx.changed().await.is_err() {
                    break;
                }
            }
        });
        let tx = std::rc::Rc::new(tx);
        let update = move |m: &ConnectionManager| {
            let _ = tx.send(snapshot(m));
        };
        m.connect_connected_notify(update.clone());
        m.connect_wanted_notify(update.clone());
        m.connect_selected_name_notify(update.clone());
        m.connect_status_text_notify(update);
    }

    fn show_shortcuts(&self) {
        let builder =
            gtk::Builder::from_resource("/io/github/talesam/Obscure/ui/shortcuts-dialog.ui");
        let dialog: adw::ShortcutsDialog = builder
            .object("shortcuts_dialog")
            .expect("shortcuts-dialog.ui must define `shortcuts_dialog`");
        dialog.present(self.active_window().as_ref());
    }

    fn show_about(&self) {
        let dialog = adw::AboutDialog::builder()
            .application_name("Obscure")
            .application_icon(APP_ID)
            .developer_name("Tales A. Mendonça")
            .version(APP_VERSION)
            .website("https://github.com/talesam/Obscure-Desktop")
            .issue_url("https://github.com/talesam/Obscure-Desktop/issues")
            .license_type(gtk::License::Gpl30)
            .developers(["Tales A. Mendonça"])
            // Translators: replace with your name and, optionally, e-mail.
            .translator_credits(gettext("translator-credits"))
            .comments(format!(
                "{}\n\n{}",
                gettext("Connect. That's it."),
                gettext("Obscure uses Xray-core, downloaded separately on first run.")
            ))
            .build();

        if PROFILE == "development" {
            dialog.add_link(
                &gettext("Project plan"),
                "https://github.com/talesam/Obscure-Desktop/blob/main/docs/PLANO.md",
            );
        }

        dialog.present(self.active_window().as_ref());
    }
}
