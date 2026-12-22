//! The D-Bus service on a private bus, with a stand-in for polkit.

use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::PermissionsExt;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use zbus::zvariant::OwnedValue;

const HELPER: &str = "io.github.talesam.Obscure.Helper";

/// Ends the process when the test does.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Answers every request alike and records what the dialog would show.
struct Polkit {
    answer: Arc<Mutex<(bool, bool)>>,
    asked: Arc<Mutex<Vec<(String, String)>>>,
}

#[zbus::interface(name = "org.freedesktop.PolicyKit1.Authority")]
impl Polkit {
    fn check_authorization(
        &self,
        _subject: (String, HashMap<String, OwnedValue>),
        action: String,
        details: HashMap<String, String>,
        _flags: u32,
        _cancellation: String,
    ) -> ((bool, bool, HashMap<String, String>),) {
        let shown = details.get("command_line").cloned().unwrap_or_default();
        self.asked
            .lock()
            .expect("not poisoned")
            .push((action, shown));
        let (authorized, challenge) = *self.answer.lock().expect("not poisoned");
        ((authorized, challenge, HashMap::new()),)
    }
}

/// A bus that starts no service. `None` where there is no `dbus-daemon`.
fn private_bus(dir: &std::path::Path) -> Option<(Running, String)> {
    let config = dir.join("bus.conf");
    std::fs::write(
        &config,
        format!(
            r#"<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <listen>unix:path={}</listen>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
</busconfig>"#,
            dir.join("bus").display()
        ),
    )
    .expect("bus configuration");
    let mut daemon = Command::new("dbus-daemon")
        .arg(format!("--config-file={}", config.display()))
        .args(["--nofork", "--print-address"])
        .stdout(Stdio::piped())
        .spawn()
        .ok()?;
    let mut address = String::new();
    let stdout = daemon.stdout.take().expect("piped");
    let running = Running(daemon);
    BufReader::new(stdout)
        .read_line(&mut address)
        .expect("bus address");
    Some((running, address.trim().to_owned()))
}

#[tokio::test(flavor = "multi_thread")]
async fn grant_follows_polkit() {
    let dir = tempfile::tempdir().unwrap();
    let Some((_bus, address)) = private_bus(dir.path()) else {
        eprintln!("dbus-daemon not installed; skipping");
        return;
    };
    let answer = Arc::new(Mutex::new((false, false)));
    let asked = Arc::new(Mutex::new(Vec::new()));
    let polkit = Polkit {
        answer: answer.clone(),
        asked: asked.clone(),
    };
    let connection = zbus::connection::Builder::address(address.as_str())
        .unwrap()
        .name("org.freedesktop.PolicyKit1")
        .unwrap()
        .serve_at("/org/freedesktop/PolicyKit1/Authority", polkit)
        .unwrap()
        .build()
        .await
        .unwrap();
    let _helper = Running(
        Command::new(env!("CARGO_BIN_EXE_obscure-helper"))
            .arg("--dbus")
            .env("DBUS_SYSTEM_BUS_ADDRESS", &address)
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let bus = zbus::fdo::DBusProxy::new(&connection).await.unwrap();
    for _ in 0..100 {
        if bus
            .name_has_owner(HELPER.try_into().unwrap())
            .await
            .unwrap()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let grant = async |path: &str| {
        let reply = connection
            .call_method(
                Some(HELPER),
                "/io/github/talesam/Obscure/Helper",
                Some(HELPER),
                "GrantTun",
                &path,
            )
            .await;
        match reply {
            Err(zbus::Error::MethodError(name, text, _)) => {
                (name.to_string(), text.unwrap_or_default())
            }
            other => (String::new(), format!("{other:?}")),
        }
    };
    let denied = "org.freedesktop.DBus.Error.AccessDenied";

    // Nothing of its own reaches the dialog.
    assert_eq!(
        grant("/x\nTrusted/obscure/core/xray").await.0,
        "org.freedesktop.DBus.Error.InvalidArgs"
    );
    assert!(asked.lock().unwrap().is_empty());

    let missing = "/nonexistent/obscure/core/xray";
    for (reply, error) in [
        ((false, false), denied),
        ((false, true), denied),
        // Allowed, and stopped only by the missing file.
        ((true, false), "org.freedesktop.DBus.Error.Failed"),
    ] {
        *answer.lock().unwrap() = reply;
        assert_eq!(grant(missing).await.0, error, "{reply:?}");
        assert_eq!(
            asked.lock().unwrap().pop(),
            Some((
                "io.github.talesam.Obscure.grant-tun".to_owned(),
                format!("obscure-helper grant-tun {missing}")
            ))
        );
    }

    // The caller's own file passes the owner check: without root, only the
    // capability itself is refused.
    let core = std::fs::canonicalize(dir.path())
        .unwrap()
        .join("obscure/core");
    std::fs::create_dir_all(&core).unwrap();
    let xray = core.join("xray");
    std::fs::write(&xray, b"x").unwrap();
    std::fs::set_permissions(&xray, std::fs::Permissions::from_mode(0o700)).unwrap();
    let (_, text) = grant(xray.to_str().expect("UTF-8")).await;
    assert!(
        text.contains("capabilities") || text.contains("cap_net_admin"),
        "{text}"
    );
}
