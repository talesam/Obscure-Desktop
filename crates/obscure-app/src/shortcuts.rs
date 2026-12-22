//! System-wide shortcut to connect/disconnect, through the GlobalShortcuts
//! portal (the desktop owns the binding and shows the configuration UI).

use std::time::{Duration, Instant};

use ashpd::desktop::global_shortcuts::{BindShortcutsOptions, GlobalShortcuts, NewShortcut};
use ashpd::desktop::{CreateSessionOptions, Session};
use futures_util::StreamExt;
use gettextrs::gettext;
use obscure_core::supervisor::RestartPolicy;

pub const SHORTCUT_ID: &str = "toggle-connection";

/// Why the shortcut does not work.
#[derive(Debug)]
pub struct Failure {
    pub error: ashpd::Error,
    /// It worked before.
    pub registered: bool,
}

/// Keeps the shortcut registered and forwards each activation to `tx`.
/// Returns `None` once `stop` fires (the session is closed, so turning the
/// preference off and on never leaves two sessions behind).
pub async fn run(
    tx: async_channel::Sender<()>,
    mut stop: tokio::sync::oneshot::Receiver<()>,
) -> Option<Failure> {
    tokio::select! {
        failure = keep_registered(tx) => Some(failure),
        _ = &mut stop => None,
    }
}

/// Registers the shortcut again when the portal restarts, which forgets it.
async fn keep_registered(tx: async_channel::Sender<()>) -> Failure {
    let mut policy = RestartPolicy::default();
    let mut registered = false;
    loop {
        let mut since = None;
        let ended = serve(&tx, &mut since).await;
        let error = ended.err().unwrap_or(ashpd::Error::NoResponse);
        if let Some(since) = since {
            registered = true;
            if since.elapsed() > Duration::from_secs(60) {
                policy.reset();
            }
        }
        let refused = matches!(error, ashpd::Error::Response(_));
        let delay = policy.next_delay().filter(|_| registered && !refused);
        let Some(delay) = delay else {
            return Failure { error, registered };
        };
        tracing::info!("global shortcut lost, registering again: {error}");
        tokio::time::sleep(delay).await;
    }
}

/// Closes the portal session when dropped (stop, error or app exit).
struct CloseOnDrop(Option<Session<GlobalShortcuts>>);

impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        if let (Some(session), Ok(rt)) = (self.0.take(), tokio::runtime::Handle::try_current()) {
            rt.spawn(async move {
                let _ = session.close().await;
            });
        }
    }
}

/// Returns when the portal lets go; `since` is set once the shortcut works.
async fn serve(
    tx: &async_channel::Sender<()>,
    since: &mut Option<Instant>,
) -> Result<(), ashpd::Error> {
    let portal = GlobalShortcuts::new().await?;
    let guard = CloseOnDrop(Some(
        portal
            .create_session(CreateSessionOptions::default())
            .await?,
    ));
    let session = guard.0.as_ref().expect("session set above");
    let mut activated = portal.receive_activated().await?;
    let mut owner = portal.receive_owner_changed().await?;
    let mut closed = session.receive_closed().await?;
    let shortcut = NewShortcut::new(SHORTCUT_ID, gettext("Connect or disconnect Obscure"))
        .preferred_trigger(Some("<Super><Alt>o"));
    portal
        .bind_shortcuts(session, &[shortcut], None, BindShortcutsOptions::default())
        .await?
        .response()?;
    *since = Some(Instant::now());
    loop {
        tokio::select! {
            Some(ev) = activated.next() => {
                if ev.shortcut_id() == SHORTCUT_ID && tx.send(()).await.is_err() {
                    return Ok(());
                }
            }
            _ = owner.next() => return Ok(()),
            _ = closed.next() => return Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    use ashpd::zbus;
    use ashpd::zbus::message::Header;
    use ashpd::zbus::object_server::SignalEmitter;
    use ashpd::zbus::zvariant::{ObjectPath, OwnedObjectPath, OwnedValue, Value};

    use super::*;

    const DESKTOP: &str = "/org/freedesktop/portal/desktop";

    /// Counts the requests for a shortcut and answers all with `response`.
    struct Portal {
        bound: Arc<AtomicU32>,
        response: u32,
    }

    impl Portal {
        async fn answer(
            response: u32,
            header: &Header<'_>,
            connection: &zbus::Connection,
            options: &HashMap<String, OwnedValue>,
            results: HashMap<&str, Value<'_>>,
        ) -> OwnedObjectPath {
            let sender = header.sender().unwrap().trim_start_matches(':');
            let sender = sender.replace('.', "_");
            let token: String = options["handle_token"]
                .try_clone()
                .unwrap()
                .try_into()
                .unwrap();
            let path = format!("{DESKTOP}/request/{sender}/{token}");
            connection
                .emit_signal(
                    None::<&str>,
                    path.as_str(),
                    "org.freedesktop.portal.Request",
                    "Response",
                    &(response, results),
                )
                .await
                .unwrap();
            ObjectPath::try_from(path).unwrap().into()
        }
    }

    #[zbus::interface(name = "org.freedesktop.portal.GlobalShortcuts", crate = "ashpd::zbus")]
    impl Portal {
        async fn create_session(
            &self,
            options: HashMap<String, OwnedValue>,
            #[zbus(header)] header: Header<'_>,
            #[zbus(connection)] connection: &zbus::Connection,
        ) -> OwnedObjectPath {
            let sender = header.sender().unwrap().trim_start_matches(':');
            let sender = sender.replace('.', "_");
            let token = options["session_handle_token"].try_clone().unwrap();
            let token: String = token.try_into().unwrap();
            let session = format!("{DESKTOP}/session/{sender}/{token}");
            let results = HashMap::from([("session_handle", Value::from(session))]);
            Self::answer(0, &header, connection, &options, results).await
        }

        async fn bind_shortcuts(
            &self,
            _session: OwnedObjectPath,
            shortcuts: Vec<(String, HashMap<String, OwnedValue>)>,
            _parent: String,
            options: HashMap<String, OwnedValue>,
            #[zbus(header)] header: Header<'_>,
            #[zbus(connection)] connection: &zbus::Connection,
        ) -> OwnedObjectPath {
            assert_eq!(shortcuts[0].0, SHORTCUT_ID);
            let none = Vec::<(String, HashMap<String, Value<'_>>)>::new();
            let results = HashMap::from([("shortcuts", Value::from(none))]);
            let handle = Self::answer(self.response, &header, connection, &options, results).await;
            self.bound.fetch_add(1, Ordering::SeqCst);
            handle
        }

        #[zbus(signal)]
        async fn activated(
            emitter: &SignalEmitter<'_>,
            session: ObjectPath<'_>,
            shortcut: &str,
            timestamp: u64,
            options: HashMap<&str, Value<'_>>,
        ) -> zbus::Result<()>;

        #[zbus(property, name = "version")]
        fn version(&self) -> u32 {
            1
        }
    }

    async fn portal(bound: &Arc<AtomicU32>, response: u32) -> zbus::Connection {
        let portal = Portal {
            bound: bound.clone(),
            response,
        };
        zbus::connection::Builder::session()
            .unwrap()
            .serve_at(DESKTOP, portal)
            .unwrap()
            .name("org.freedesktop.portal.Desktop")
            .unwrap()
            .build()
            .await
            .unwrap()
    }

    async fn press(portal: &zbus::Connection) {
        let emitter = SignalEmitter::new(portal, DESKTOP).unwrap();
        let session = ObjectPath::try_from("/session").unwrap();
        Portal::activated(&emitter, session, SHORTCUT_ID, 0, HashMap::new())
            .await
            .unwrap();
    }

    async fn until(met: impl Fn() -> bool) {
        let met = async {
            while !met() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(20), met)
            .await
            .expect("in time");
    }

    #[test]
    fn shortcut_survives_portal_restart() {
        if std::env::var_os("OBSCURE_TEST_BUS").is_some() {
            return crate::runtime::runtime().block_on(portal_restarts());
        }
        // A bus of its own, which starts no service: not the real portal.
        let bus = std::env::temp_dir().join(format!("obscure-bus-{}", std::process::id()));
        let config = format!(
            r#"<busconfig>
  <listen>unix:path={}</listen>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
</busconfig>"#,
            bus.display()
        );
        let config_file = bus.with_extension("conf");
        std::fs::write(&config_file, config).unwrap();
        let daemon = Command::new("dbus-daemon")
            .arg(format!("--config-file={}", config_file.display()))
            .args(["--nofork", "--print-address"])
            .stdout(Stdio::piped())
            .spawn();
        let Ok(mut daemon) = daemon else {
            std::fs::remove_file(&config_file).unwrap();
            eprintln!("dbus-daemon not installed; skipping");
            return;
        };
        let mut address = String::new();
        BufReader::new(daemon.stdout.take().unwrap())
            .read_line(&mut address)
            .unwrap();
        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "shortcuts::tests::shortcut_survives_portal_restart",
            ])
            .arg("--nocapture")
            .env("OBSCURE_TEST_BUS", "1")
            .env("DBUS_SESSION_BUS_ADDRESS", address.trim())
            .status();
        daemon.kill().unwrap();
        daemon.wait().unwrap();
        std::fs::remove_file(&config_file).unwrap();
        let _ = std::fs::remove_file(&bus);
        assert!(status.unwrap().success());
    }

    async fn portal_restarts() {
        let bound = Arc::new(AtomicU32::new(0));
        let count = || bound.load(Ordering::SeqCst);

        // Not there yet: a failure of the first registration.
        let (tx, _rx) = async_channel::unbounded();
        let (_stop, stopped) = tokio::sync::oneshot::channel();
        assert!(!run(tx, stopped).await.unwrap().registered);

        let first = portal(&bound, 0).await;
        let (tx, rx) = async_channel::unbounded();
        let (_stop, stopped) = tokio::sync::oneshot::channel();
        let session = tokio::spawn(run(tx, stopped));
        until(|| count() == 1).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        press(&first).await;
        rx.recv().await.unwrap();

        first.close().await.unwrap();
        let second = portal(&bound, 0).await;
        until(|| count() == 2).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        press(&second).await;
        rx.recv().await.unwrap();

        // Gone for good.
        second.close().await.unwrap();
        assert!(session.await.unwrap().unwrap().registered);

        // The person refuses it after a restart: not asked again.
        let third = portal(&bound, 0).await;
        let (tx, _rx) = async_channel::unbounded();
        let (_stop, stopped) = tokio::sync::oneshot::channel();
        let session = tokio::spawn(run(tx, stopped));
        until(|| count() == 3).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        third.close().await.unwrap();
        let _refusing = portal(&bound, 1).await;
        let failure = session.await.unwrap().unwrap();
        assert!(failure.registered);
        assert!(matches!(failure.error, ashpd::Error::Response(_)));
        assert_eq!(count(), 4);
    }
}
