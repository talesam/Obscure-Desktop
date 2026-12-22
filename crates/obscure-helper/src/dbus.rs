//! Prototype system D-Bus service. Every call is authorised through polkit
//! (`io.github.talesam.Obscure.grant-tun`) using the caller's bus name, so
//! an unprivileged client (including a Flatpak) can ask for the grant and
//! the desktop shows the usual authentication dialog.

use tokio::sync::watch;
use zbus::{interface, message::Header, zvariant::Value};

pub const BUS_NAME: &str = "io.github.talesam.Obscure.Helper";
pub const OBJECT_PATH: &str = "/io/github/talesam/Obscure/Helper";
const ACTION_ID: &str = "io.github.talesam.Obscure.grant-tun";

/// The service is D-Bus activated, so it leaves after this long without a
/// call instead of staying resident as root.
const IDLE_EXIT: std::time::Duration = std::time::Duration::from_secs(60);

struct Helper {
    calls: watch::Sender<usize>,
}

/// Counts a call as in flight until dropped; one may wait minutes for a
/// password.
struct InFlight(watch::Sender<usize>);

impl InFlight {
    fn new(calls: &watch::Sender<usize>) -> Self {
        calls.send_modify(|n| *n += 1);
        Self(calls.clone())
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.send_modify(|n| *n -= 1);
    }
}

#[interface(name = "io.github.talesam.Obscure.Helper")]
impl Helper {
    /// Grants TUN capabilities to the given Xray binary. Returns the new
    /// `getcap` line on success.
    async fn grant_tun(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &zbus::Connection,
        path: String,
    ) -> zbus::fdo::Result<String> {
        let _in_flight = InFlight::new(&self.calls);
        // First: the path is shown in the authentication dialog.
        crate::validate::check_layout(std::path::Path::new(&path))
            .map_err(zbus::fdo::Error::InvalidArgs)?;
        let sender = header
            .sender()
            .ok_or_else(|| zbus::fdo::Error::Failed("no sender".into()))?
            .to_owned();
        let failed = |e: String| zbus::fdo::Error::Failed(e);
        // Only the caller's own Xray binary may receive capabilities.
        let uid = zbus::fdo::DBusProxy::new(connection)
            .await?
            .get_connection_unix_user(sender.clone().into())
            .await?;
        check_authorization(connection, sender.as_str(), &path).await?;
        tokio::task::spawn_blocking(move || {
            let p = std::path::Path::new(&path);
            crate::grant_tun(p, uid)?;
            crate::describe_caps(p)
        })
        .await
        .map_err(|e| failed(e.to_string()))?
        .map_err(failed)
    }

    /// Protocol version, for clients to detect the helper.
    #[zbus(property)]
    fn version(&self) -> u32 {
        1
    }
}

/// Asks polkit whether `sender` may perform the action, allowing
/// interactive authentication (the agent shows the password dialog).
async fn check_authorization(
    connection: &zbus::Connection,
    sender: &str,
    path: &str,
) -> zbus::fdo::Result<()> {
    let proxy = zbus::Proxy::new(
        connection,
        "org.freedesktop.PolicyKit1",
        "/org/freedesktop/PolicyKit1/Authority",
        "org.freedesktop.PolicyKit1.Authority",
    )
    .await
    .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;

    let mut details = std::collections::HashMap::new();
    details.insert("name", Value::from(sender));
    let subject = ("system-bus-name", details);
    // Same detail pkexec provides, so the dialog names the target file.
    let command_line = format!("obscure-helper grant-tun {path}");
    let action_details: std::collections::HashMap<&str, &str> =
        [("command_line", command_line.as_str())].into();
    let flags: u32 = 1; // AllowUserInteraction
    let cancellation_id = "";

    let reply: ((bool, bool, std::collections::HashMap<String, String>),) = proxy
        .call(
            "CheckAuthorization",
            &(subject, ACTION_ID, action_details, flags, cancellation_id),
        )
        .await
        .map_err(|e| zbus::fdo::Error::Failed(format!("polkit: {e}")))?;
    let (authorized, challenge, _) = reply.0;
    decide(authorized, challenge)
}

/// Only an outright yes counts. A challenge means that authentication is still
/// missing, for example because no agent could ask for it.
fn decide(authorized: bool, challenge: bool) -> zbus::fdo::Result<()> {
    match (authorized, challenge) {
        (true, false) => Ok(()),
        (_, true) => Err(zbus::fdo::Error::AccessDenied(
            "authentication is required".into(),
        )),
        (false, false) => Err(zbus::fdo::Error::AccessDenied(
            "not authorised by polkit".into(),
        )),
    }
}

/// Runs the service on the system bus until SIGTERM/SIGINT.
pub fn serve() -> Result<(), String> {
    let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    let calls = watch::Sender::new(0);
    rt.block_on(async {
        let _conn = zbus::connection::Builder::system()
            .map_err(|e| e.to_string())?
            .name(BUS_NAME)
            .map_err(|e| e.to_string())?
            .serve_at(
                OBJECT_PATH,
                Helper {
                    calls: calls.clone(),
                },
            )
            .map_err(|e| e.to_string())?
            .build()
            .await
            .map_err(|e| format!("cannot register {BUS_NAME} on the system bus: {e}"))?;
        eprintln!("obscure-helper: serving {BUS_NAME}");
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .map_err(|e| e.to_string())?;
        tokio::select! {
            _ = term.recv() => {}
            _ = tokio::signal::ctrl_c() => {}
            _ = wait_idle(calls.subscribe(), IDLE_EXIT) => eprintln!("obscure-helper: idle, exiting"),
        }
        Ok(())
    })
}

/// Resolves once no call was in flight for `idle`.
async fn wait_idle(mut calls: watch::Receiver<usize>, idle: std::time::Duration) {
    loop {
        // Fails only without a sender, and then no call can arrive.
        if calls.wait_for(|n| *n == 0).await.is_err() {
            return;
        }
        if tokio::time::timeout(idle, calls.changed()).await.is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn polkit_answers() {
        assert!(decide(true, false).is_ok());
        for (authorized, challenge) in [(false, false), (false, true), (true, true)] {
            assert!(
                matches!(
                    decide(authorized, challenge),
                    Err(zbus::fdo::Error::AccessDenied(_))
                ),
                "authorized {authorized}, challenge {challenge}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn idle_time_starts_after_the_last_call() {
        let calls = watch::Sender::new(0);
        let started = tokio::time::Instant::now();
        let receiver = calls.subscribe();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(40)).await;
            // Two overlapping calls, the longer one waiting for a password.
            let slow = InFlight::new(&calls);
            drop(InFlight::new(&calls));
            tokio::time::sleep(Duration::from_secs(300)).await;
            drop(slow);
            std::future::pending::<()>().await;
        });
        wait_idle(receiver, IDLE_EXIT).await;
        assert_eq!(started.elapsed().as_secs(), 40 + 300 + 60);
    }
}
