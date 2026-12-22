//! The connection from the window's side, against a core that only pretends.

use std::net::TcpListener;
use std::path::PathBuf;
use std::time::Instant;

use obscure_core::links::parse_link;

use super::*;
use crate::humanize::override_port_message;

/// Stands for Xray: listens on every inbound of the configuration. The probe
/// inbounds answer while the file `server-answers` exists next to it, unless
/// the server's port has a `silent-` file; with a `refused-` one the
/// configuration is no good. Nothing listens while `stuck` exists, and it ends
/// at once while `broken` does.
const FAKE_CORE: &str = r#"#!/bin/bash
if [ "$2" = -test ]; then
    for refused in "${0%/*}"/refused-*; do
        [ -e "$refused" ] && grep -Eq "\"port\": *${refused##*-}\b" "$4" && exit 23
    done
    exit 0
fi
exec -a "$0" python3 -c '
import json, os, signal, socket, sys, threading
signal.signal(signal.SIGTERM, lambda *a: os._exit(0))
# Ends by itself when a failed test leaves it behind.
signal.alarm(120)
home = os.path.dirname(sys.argv[2])
config = json.load(open(sys.argv[1]))
server = config["outbounds"][0]["settings"]["port"]
with open(home + "/starts", "a") as starts:
    starts.write("%s\n" % server)
silent = os.path.exists("%s/silent-%s" % (home, server))
if os.path.exists(home + "/broken"):
    sys.exit(1)
if os.path.exists(home + "/stuck"):
    signal.pause()
def greet(conn):
    if conn.recv(1) and not silent and os.path.exists(home + "/server-answers"):
        conn.sendall(b"\x15")
    else:
        conn.recv(1 << 16) and conn.recv(1)
def serve(tag, port):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(64)
    while True:
        conn = s.accept()[0]
        if tag == "api":
            conn.close()
            with open(home + "/traffic-asked", "a") as asked:
                asked.write("x")
        elif tag.startswith("probe"):
            threading.Thread(target=greet, args=(conn,), daemon=True).start()
ports = [(i["tag"], i["port"]) for i in config["inbounds"]]
ports.append(("api", int(config["api"]["listen"].split(":")[1])))
threads = [threading.Thread(target=serve, args=p) for p in ports]
[t.start() for t in threads]
[t.join() for t in threads]
' "$3" "$0"
"#;

/// Runs `scenario` as the test `name` in a process of its own: the paths of
/// the app come from the environment.
fn in_own_home<F: Future<Output = ()>>(name: &str, scenario: impl FnOnce(Fixture) -> F) {
    if let Some(home) = std::env::var_os("OBSCURE_TEST_HOME") {
        let context = glib::MainContext::default();
        context.block_on(scenario(Fixture { home: home.into() }));
        return;
    }
    let home = std::env::temp_dir().join(format!("obscure-{}-{name}", std::process::id()));
    std::fs::create_dir_all(home.join("data/obscure/core")).unwrap();
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &format!("connection::tests::{name}")])
        .arg("--nocapture")
        .env("OBSCURE_TEST_HOME", &home)
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_DATA_HOME", home.join("data"))
        .env("XDG_CACHE_HOME", home.join("cache"))
        .env(
            "PATH",
            format!("{}:/usr/bin:/bin", home.join("bin").display()),
        )
        .env("GSETTINGS_BACKEND", "memory")
        .env("OBSCURE_PKEXEC", "false")
        // The network of this computer has no say in a test.
        .env("GIO_USE_NETWORK_MONITOR", "base")
        .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent")
        .status()
        .unwrap();
    std::fs::remove_dir_all(&home).unwrap();
    assert!(status.success());
}

struct Fixture {
    home: PathBuf,
}

/// What the desktop does with its proxy; `auto` before the app touches it.
fn desktop_proxy() -> String {
    gio::Settings::new("org.gnome.system.proxy")
        .string("mode")
        .into()
}

impl Fixture {
    /// A manager with a server for each of `ports`, the first one selected.
    fn manager(&self, ports: &[u16]) -> ConnectionManager {
        use std::os::unix::fs::PermissionsExt;
        let core = self.core();
        for (file, text) in [
            ("xray", FAKE_CORE),
            ("geoip.dat", ""),
            ("geosite.dat", ""),
            ("VERSION", "v99.1.1\n"),
            // Fresh, so nothing is looked up on the internet.
            ("core-checked", ""),
            ("geo-updated", ""),
        ] {
            std::fs::write(core.join(file), text).unwrap();
        }
        std::fs::set_permissions(core.join("xray"), std::fs::Permissions::from_mode(0o700))
            .unwrap();
        self.server_answers(true);

        let ([local_port], held) = free_ports().unwrap();
        // Until the test ends, so no other one gets it.
        std::mem::forget(held);
        let mut profiles = Profiles::default();
        profiles.apply_mode = ApplyMode::LocalOnly;
        profiles.local_port = local_port;
        profiles.add_servers(ports.iter().map(|port| {
            let id = "2b1e4a3c-6f7d-4e8a-9b0c-1d2e3f4a5b6c";
            parse_link(&format!(
                "vless://{id}@127.0.0.1:{port}?security=none#{port}"
            ))
            .unwrap()
        }));
        profiles.save(&paths::profiles_file()).unwrap();
        ConnectionManager::new()
    }

    /// As [`Fixture::manager`], for a desktop that has a proxy of its own.
    fn system_proxy_manager(&self, ports: &[u16]) -> ConnectionManager {
        gio::Settings::new("org.gnome.system.proxy")
            .set_string("mode", "auto")
            .unwrap();
        let m = self.manager(ports);
        m.set_apply_mode_from_ui("system_proxy");
        m
    }

    /// Adds a `kwriteconfig6` that refuses every change while `locked`.
    fn lock_kde(&self, locked: bool) {
        use std::os::unix::fs::PermissionsExt;
        let bin = self.home.join("bin");
        let config = self.home.join("config/kioslaverc");
        std::fs::create_dir_all(&bin).unwrap();
        let script = bin.join("kwriteconfig6");
        let text = if locked {
            "#!/bin/sh\nexit 1\n".to_owned()
        } else {
            format!(
                r#"#!/bin/sh
[ ! -e '{rc}' ] || sed -i "/^$6=/d" '{rc}'
[ "$7" = --delete ] || printf '[%s]\n%s=%s\n' "$4" "$6" "$7" >> '{rc}'
"#,
                rc = config.display()
            )
        };
        std::fs::write(&script, text).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    fn core(&self) -> PathBuf {
        self.home.join("data/obscure/core")
    }

    fn server_answers(&self, answers: bool) {
        self.mark("server-answers", answers);
    }

    /// See [`FAKE_CORE`].
    fn mark(&self, name: &str, present: bool) {
        let mark = self.core().join(name);
        if present {
            std::fs::write(mark, "").unwrap();
        } else {
            std::fs::remove_file(mark).unwrap();
        }
    }

    /// The server port each core was started for, in order.
    fn starts(&self) -> Vec<u16> {
        std::fs::read_to_string(self.core().join("starts"))
            .unwrap_or_default()
            .lines()
            .map(|l| l.parse().unwrap())
            .collect()
    }

    fn kill_core(&self) {
        let recorded = std::fs::read_to_string(self.home.join("data/obscure/xray.pid")).unwrap();
        let pid = recorded.split_whitespace().next().unwrap();
        let killed = std::process::Command::new("kill")
            .args(["-9", pid])
            .status()
            .unwrap();
        assert!(killed.success());
    }
}

fn server_id(m: &ConnectionManager, index: usize) -> String {
    m.profiles().servers[index].id.clone()
}

/// Turns the main loop until `met`.
#[track_caller]
fn until(seconds: u64, met: impl Fn() -> bool) -> impl Future<Output = ()> {
    let caller = std::panic::Location::caller();
    let deadline = Instant::now() + Duration::from_secs(seconds);
    async move {
        while !met() {
            assert!(Instant::now() < deadline, "too late, waited at {caller}");
            glib::timeout_future(Duration::from_millis(10)).await;
        }
    }
}

/// The body of each notification, as they come.
fn notifications(m: &ConnectionManager) -> std::rc::Rc<RefCell<Vec<String>>> {
    let told = std::rc::Rc::<RefCell<Vec<String>>>::default();
    let list = told.clone();
    m.connect_local("notification", false, move |values| {
        list.borrow_mut().push(values[3].get().unwrap());
        None
    });
    told
}

/// The id of each failure that is over, as they are told.
fn settled_failures(m: &ConnectionManager) -> std::rc::Rc<RefCell<Vec<String>>> {
    let told = std::rc::Rc::<RefCell<Vec<String>>>::default();
    let list = told.clone();
    m.connect_local("settled", false, move |values| {
        list.borrow_mut().push(values[1].get().unwrap());
        None
    });
    told
}

async fn pause(ms: u64) {
    glib::timeout_future(Duration::from_millis(ms)).await;
}

fn idle(m: &ConnectionManager) -> bool {
    !m.busy() && !m.connected()
}

#[test]
fn last_chosen_server_wins() {
    in_own_home("last_chosen_server_wins", async |t| {
        let m = t.manager(&[1001, 1002, 1003]);
        m.connect();
        until(10, || m.connected()).await;
        m.select_server(&server_id(&m, 1));
        m.select_server(&server_id(&m, 2));
        until(10, || !m.busy() && m.connected()).await;
        pause(500).await;
        assert!(m.connected());
        assert_eq!(t.starts(), [1001, 1003]);
        m.shutdown();
    });
}

#[test]
fn disconnect_cancels_pending_reconnect() {
    in_own_home("disconnect_cancels_pending_reconnect", async |t| {
        let m = t.manager(&[1001, 1002, 1003]);
        m.connect();
        until(10, || m.connected()).await;
        m.select_server(&server_id(&m, 1));
        m.disconnect();
        // Choosing a server says where to connect, not that it should.
        m.select_server(&server_id(&m, 2));
        until(10, || idle(&m)).await;
        pause(1000).await;
        assert!(idle(&m));
        assert_eq!(m.status_text(), gettext("Disconnected"));
        assert_eq!(t.starts(), [1001]);
    });
}

#[test]
fn toggle_while_disconnecting_connects() {
    in_own_home("toggle_while_disconnecting_connects", async |t| {
        let m = t.manager(&[1001]);
        m.connect();
        until(10, || m.connected()).await;
        m.toggle();
        m.toggle();
        until(10, || t.starts().len() == 2 && m.connected()).await;
        // And back, however often.
        m.toggle();
        m.toggle();
        m.toggle();
        until(10, || idle(&m)).await;
        pause(1000).await;
        assert!(idle(&m));
        assert_eq!(t.starts(), [1001, 1001]);
    });
}

#[test]
fn late_events_stay_unseen() {
    in_own_home("late_events_stay_unseen", async |t| {
        let m = t.manager(&[1001]);
        let told = notifications(&m);
        // The engine is ready before the main loop hears of it.
        m.connect();
        while t.starts().is_empty() {
            std::thread::sleep(Duration::from_millis(10));
        }
        std::thread::sleep(Duration::from_secs(1));
        m.disconnect();
        let shown = m.clone();
        until(10, || {
            assert!(!shown.connected());
            !shown.busy()
        })
        .await;
        assert_eq!(told.borrow().len(), 0, "{told:?}");
    });
}

#[test]
fn removed_server_ends_connecting() {
    in_own_home("removed_server_ends_connecting", async |t| {
        let m = t.manager(&[1001, 1002]);
        m.connect();
        assert!(!m.connected());
        m.remove_server(&server_id(&m, 0));
        until(10, || idle(&m)).await;
        pause(500).await;
        assert!(idle(&m));
    });
}

#[test]
fn silent_server_never_connects() {
    in_own_home("silent_server_never_connects", async |t| {
        let m = t.manager(&[1001]);
        t.server_answers(false);
        m.connect();
        let claimed = m.clone();
        until(25, || {
            assert!(!claimed.connected());
            !claimed.busy()
        })
        .await;
        assert_eq!(m.last_error(), Some(error_message(&Error::NoAnswer)));
        assert!(!t.home.join("data/obscure/xray.pid").exists());
    });
}

#[test]
fn disconnect_stops_waiting_for_answer() {
    in_own_home("disconnect_stops_waiting_for_answer", async |t| {
        let m = t.manager(&[1001]);
        t.server_answers(false);
        m.connect();
        until(5, || !t.starts().is_empty()).await;
        pause(500).await;
        m.disconnect();
        until(2, || idle(&m)).await;
        assert_eq!(m.last_error(), None);
    });
}

#[test]
fn own_configuration_connects_unchecked() {
    in_own_home("own_configuration_connects_unchecked", async |t| {
        let m = t.manager(&[1001]);
        t.server_answers(false);
        m.set_config_override(m.generated_config_json());
        m.connect();
        until(5, || m.connected()).await;
        m.shutdown();
    });
}

#[test]
fn own_configuration_needs_the_local_port() {
    in_own_home("own_configuration_needs_the_local_port", async |t| {
        let m = t.manager(&[1001]);
        m.set_config_override(m.generated_config_json());
        m.imp().profiles.borrow_mut().local_port += 1;
        let port = m.profiles().local_port;
        m.connect();
        until(5, || idle(&m)).await;
        assert_eq!(m.last_error(), Some(override_port_message(port)));
        assert_eq!(t.starts(), [0; 0]);
    });
}

#[test]
fn login_waits_for_network() {
    in_own_home("login_waits_for_network", async |t| {
        let m = t.manager(&[1001]);
        t.server_answers(false);
        m.connect_at_login();
        until(25, || t.starts().len() == 2).await;
        t.server_answers(true);
        until(10, || m.connected()).await;
        m.shutdown();
    });
}

#[test]
fn network_at_login_chooses_again() {
    in_own_home("network_at_login_chooses_again", async |t| {
        let ([dead, later], held) = free_ports().unwrap();
        let m = t.manager(&[dead, later]);
        t.mark(&format!("silent-{dead}"), true);
        m.set_auto_select_from_ui(true);
        m.connect_at_login();
        until(5, || !t.starts().is_empty()).await;
        let _up = TcpListener::bind(("127.0.0.1", later)).unwrap();
        m.network_changed(false);
        m.network_changed(true);
        until(10, || m.connected()).await;
        assert_eq!(t.starts(), [dead, later]);
        m.shutdown();
        drop(held);
    });
}

#[test]
fn network_at_login_starts_over_once() {
    in_own_home("network_at_login_starts_over_once", async |t| {
        let m = t.manager(&[1001]);
        t.server_answers(false);
        m.connect_at_login();
        until(5, || !t.starts().is_empty()).await;
        for _ in 0..3 {
            m.network_changed(false);
            m.network_changed(true);
            until(5, || t.starts().len() == 2).await;
        }
        pause(3000).await;
        assert_eq!(t.starts().len(), 2);
        m.disconnect();
        until(5, || idle(&m)).await;
    });
}

#[test]
fn late_network_still_connects_login() {
    in_own_home("late_network_still_connects_login", async |t| {
        let m = t.manager(&[1001]);
        t.server_answers(false);
        m.connect_at_login();
        if let Some(login) = m.imp().login.borrow_mut().as_mut() {
            login.policy.max_restarts = 0;
        }
        m.network_changed(false);
        until(20, || idle(&m)).await;
        assert!(m.last_error().is_some());
        t.server_answers(true);
        m.network_changed(true);
        until(5, || m.connected()).await;
        m.shutdown();
    });
}

/// A network goes and another one comes, twice.
fn change_network(m: &ConnectionManager) {
    for up in [false, true, false, true] {
        m.network_changed(up);
    }
}

#[test]
fn settled_login_ignores_network() {
    in_own_home("settled_login_ignores_network", async |t| {
        let m = t.manager(&[1001, 1002]);
        let settled = async |starts: &[u16]| {
            let connected = m.connected();
            change_network(&m);
            pause(700).await;
            assert_eq!(t.starts(), starts);
            assert_eq!(m.connected(), connected);
            m.disconnect();
            until(5, || idle(&m)).await;
        };

        // It is up.
        m.connect_at_login();
        until(10, || m.connected()).await;
        settled(&[1001]).await;

        // The person picked another server.
        t.server_answers(false);
        m.connect_at_login();
        until(5, || t.starts().len() == 2).await;
        m.select_server(&server_id(&m, 1));
        until(5, || t.starts().len() == 3).await;
        settled(&[1001, 1001, 1002]).await;

        // No network would help.
        t.mark("refused-1002", true);
        m.connect_at_login();
        until(5, || idle(&m)).await;
        t.mark("refused-1002", false);
        settled(&[1001, 1001, 1002]).await;

        // It was tried enough, with a network.
        m.connect_at_login();
        if let Some(login) = m.imp().login.borrow_mut().as_mut() {
            login.policy.max_restarts = 0;
        }
        until(20, || idle(&m)).await;
        settled(&[1001, 1001, 1002, 1002]).await;
    });
}

#[test]
fn login_ends_with_its_server() {
    in_own_home("login_ends_with_its_server", async |t| {
        // There is none yet.
        let m = t.manager(&[]);
        m.connect_at_login();
        until(5, || idle(&m)).await;
        let link = "vless://2b1e4a3c-6f7d-4e8a-9b0c-1d2e3f4a5b6c@127.0.0.1";
        for port in [1001, 1002] {
            let server = parse_link(&format!("{link}:{port}?security=none#{port}")).unwrap();
            m.imp().profiles.borrow_mut().add_servers([server]);
        }
        change_network(&m);
        pause(700).await;
        assert_eq!(t.starts(), [0; 0]);

        // It goes away between two tries.
        t.server_answers(false);
        m.connect_at_login();
        until(20, || !t.starts().is_empty() && !m.session_active()).await;
        assert!(m.wanted());
        m.remove_server(&m.profiles().selected.unwrap());
        assert!(!m.wanted() && idle(&m));
        change_network(&m);
        pause(3000).await;
        assert_eq!(t.starts().len(), 1);
    });
}

#[test]
fn own_tunnel_is_no_new_network() {
    in_own_home("own_tunnel_is_no_new_network", async |t| {
        let m = t.manager(&[1001]);
        t.server_answers(false);
        m.connect_at_login();
        until(5, || t.starts().len() == 1).await;
        // Behind the back of the session: a real tunnel needs privileges.
        m.imp().profiles.borrow_mut().apply_mode = ApplyMode::Tunnel;
        change_network(&m);
        m.imp().profiles.borrow_mut().apply_mode = ApplyMode::LocalOnly;
        pause(700).await;
        assert_eq!(t.starts().len(), 1);
        m.disconnect();
        until(5, || idle(&m)).await;
    });
}

#[test]
fn internal_ports_held_until_engine_listens() {
    in_own_home("internal_ports_held_until_engine_listens", async |t| {
        let m = t.manager(&[1001]);
        t.mark("stuck", true);
        m.connect();
        until(5, || !t.starts().is_empty()).await;
        let config = std::fs::read(paths::runtime_config_file()).unwrap();
        let config: serde_json::Value = serde_json::from_slice(&config).unwrap();
        let mut ports = vec![config["api"]["listen"].as_str().unwrap().to_owned()];
        for inbound in config["inbounds"].as_array().unwrap() {
            if inbound["tag"].as_str().unwrap().starts_with("probe") {
                ports.push(format!("127.0.0.1:{}", inbound["port"]));
            }
        }
        assert_eq!(ports.len(), 1 + TARGETS.len());
        for port in ports {
            // As a program does that does not ask to share the port.
            let other = tokio::net::TcpSocket::new_v4().unwrap();
            let taken = other.bind(port.parse().unwrap()).unwrap_err();
            assert_eq!(taken.kind(), std::io::ErrorKind::AddrInUse);
        }
        m.disconnect();
        until(5, || idle(&m)).await;
    });
}

#[test]
fn network_respects_disconnect() {
    in_own_home("network_respects_disconnect", async |t| {
        let m = t.manager(&[1001]);
        t.server_answers(false);
        m.connect_at_login();
        until(5, || !t.starts().is_empty()).await;
        m.disconnect();
        m.network_changed(false);
        m.network_changed(true);
        until(5, || idle(&m)).await;
        pause(1000).await;
        assert!(idle(&m));
        assert_eq!(t.starts().len(), 1);
    });
}

#[test]
fn unseen_traffic_is_not_asked() {
    in_own_home("unseen_traffic_is_not_asked", async |t| {
        let m = t.manager(&[1001]);
        let asked = || std::fs::read(t.core().join("traffic-asked")).map_or(0, |a| a.len());
        m.connect();
        until(10, || m.connected()).await;
        pause(2500).await;
        assert_eq!(asked(), 0);
        m.set_shown(true);
        until(5, || asked() > 1).await;
        m.set_shown(false);
        pause(500).await;
        let before = asked();
        pause(2500).await;
        assert_eq!(asked(), before);
        m.shutdown();
    });
}

#[test]
fn disconnect_during_core_restart() {
    in_own_home("disconnect_during_core_restart", async |t| {
        let m = t.manager(&[1001]);
        m.connect();
        until(10, || m.connected()).await;
        t.mark("stuck", true);
        t.kill_core();
        until(10, || t.starts().len() == 2).await;
        pause(500).await;
        m.disconnect();
        until(2, || idle(&m)).await;
        assert_eq!(m.last_error(), None);
    });
}

#[test]
fn restart_leaves_taken_ports() {
    in_own_home("restart_leaves_taken_ports", async |t| {
        let m = t.manager(&[1001]);
        m.connect();
        until(10, || m.connected()).await;
        let config = std::fs::read(paths::runtime_config_file()).unwrap();
        let config: serde_json::Value = serde_json::from_slice(&config).unwrap();
        t.kill_core();
        pause(300).await;
        // Another program takes the ports of the probe meanwhile.
        let taken: Vec<TcpListener> = config["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|i| i["tag"].as_str().unwrap().starts_with("probe"))
            .map(|i| TcpListener::bind(("127.0.0.1", i["port"].as_u64().unwrap() as u16)).unwrap())
            .collect();
        assert_eq!(taken.len(), TARGETS.len());
        until(10, || t.starts().len() == 2 && m.connected()).await;
        m.shutdown();
    });
}

#[test]
fn desktop_proxy_follows_connection() {
    in_own_home("desktop_proxy_follows_connection", async |t| {
        let m = t.system_proxy_manager(&[1001]);
        t.server_answers(false);
        m.connect();
        until(5, || !t.starts().is_empty()).await;
        pause(500).await;
        assert_eq!(desktop_proxy(), "auto");
        t.server_answers(true);
        until(10, || m.connected()).await;
        assert_eq!(desktop_proxy(), "manual");
        m.disconnect();
        until(5, || idle(&m)).await;
        assert_eq!(desktop_proxy(), "auto");
    });
}

#[test]
fn quick_restart_keeps_desktop_proxy() {
    in_own_home("quick_restart_keeps_desktop_proxy", async |t| {
        let m = t.system_proxy_manager(&[1001]);
        m.connect();
        until(10, || m.connected()).await;
        let told = notifications(&m);
        t.kill_core();
        let kept = || {
            assert_eq!(desktop_proxy(), "manual");
            t.starts().len() == 2 && m.connected()
        };
        until(10, kept).await;
        assert_eq!(told.borrow().len(), 0, "{told:?}");
        m.shutdown();
        assert_eq!(desktop_proxy(), "auto");
    });
}

#[test]
fn failed_restart_frees_the_desktop() {
    in_own_home("failed_restart_frees_the_desktop", async |t| {
        let m = t.system_proxy_manager(&[1001]);
        m.connect();
        until(10, || m.connected()).await;
        let told = notifications(&m);
        t.mark("broken", true);
        t.kill_core();
        until(10, || t.starts().len() == 2).await;
        until(2, || desktop_proxy() == "auto").await;
        until(1, || m.status_text() == direct_traffic_message()).await;
        assert!(m.wanted() && !m.connected());
        assert_eq!(*told.borrow(), [direct_traffic_message()]);
        t.mark("broken", false);
        until(10, || m.connected()).await;
        assert_eq!(desktop_proxy(), "manual");
        assert_eq!(told.borrow().len(), 2, "{told:?}");

        // The same again, given up by the person this time.
        t.mark("broken", true);
        t.kill_core();
        until(10, || desktop_proxy() == "auto").await;
        m.disconnect();
        until(5, || idle(&m)).await;
        assert_eq!(desktop_proxy(), "auto");
    });
}

#[test]
fn lost_connection_frees_the_desktop() {
    in_own_home("lost_connection_frees_the_desktop", async |t| {
        let m = t.system_proxy_manager(&[1001]);
        m.connect();
        until(10, || m.connected()).await;
        t.mark("broken", true);
        t.kill_core();
        until(20, || idle(&m)).await;
        assert_eq!(desktop_proxy(), "auto");
        assert!(m.last_error().is_some());
        assert_eq!(t.starts().len(), 4);
    });
}

#[test]
fn disconnect_in_first_restart_frees_the_desktop() {
    in_own_home("disconnect_in_first_restart_frees_the_desktop", async |t| {
        let m = t.system_proxy_manager(&[1001]);
        m.connect();
        until(10, || m.connected()).await;
        t.mark("stuck", true);
        t.kill_core();
        until(10, || t.starts().len() == 2).await;
        assert_eq!(desktop_proxy(), "manual");
        m.disconnect();
        until(5, || idle(&m)).await;
        assert_eq!(desktop_proxy(), "auto");
    });
}

#[test]
fn stuck_proxy_is_told_and_retried() {
    in_own_home("stuck_proxy_is_told_and_retried", async |t| {
        let m = t.system_proxy_manager(&[1001]);
        let left = SysProxy::new(paths::state_file());
        t.lock_kde(false);
        m.connect();
        until(10, || m.connected()).await;
        let told = notifications(&m);
        t.lock_kde(true);
        m.disconnect();
        until(5, || idle(&m)).await;
        assert_eq!(*told.borrow(), [stuck_proxy_message()]);
        assert_eq!(m.last_error(), Some(stuck_proxy_message()));
        assert!(left.is_dirty());

        // At the next start of the program, and with any other mode.
        assert!(!m.recover_from_crash());
        assert_eq!(
            m.take_startup_warning(),
            Some((STUCK_PROXY_NOTE, stuck_proxy_message()))
        );
        // A failure right after it is one more notification.
        let ids = std::rc::Rc::<RefCell<Vec<String>>>::default();
        let list = ids.clone();
        m.connect_local("notification", false, move |values| {
            list.borrow_mut().push(values[1].get().unwrap());
            None
        });
        t.mark("refused-1001", true);
        m.connect();
        until(5, || idle(&m)).await;
        assert_eq!(*ids.borrow(), ["stuck-proxy", "connection-state"]);
        t.mark("refused-1001", false);

        // The advice goes once it would do harm.
        let settled = settled_failures(&m);
        t.lock_kde(false);
        m.set_apply_mode_from_ui("local_only");
        m.connect();
        until(10, || m.connected()).await;
        assert!(settled.borrow().contains(&STUCK_PROXY_NOTE.to_owned()));
        assert!(!left.is_dirty());
        m.shutdown();
    });
}

#[test]
fn failed_restart_is_one_attempt() {
    in_own_home("failed_restart_is_one_attempt", async |t| {
        let m = t.manager(&[1001]);
        m.connect();
        until(10, || m.connected()).await;
        t.server_answers(false);
        t.kill_core();
        until(35, || t.starts().len() == 3).await;
        t.server_answers(true);
        until(10, || m.connected()).await;
        m.shutdown();
    });
}

#[test]
fn automatic_finds_server_behind_dead_ones() {
    in_own_home("automatic_finds_server_behind_dead_ones", async |t| {
        let live = TcpListener::bind("127.0.0.1:0").unwrap();
        let live_port = live.local_addr().unwrap().port();
        let (silent, _held) = silent_listener();
        let mut ports: Vec<u16> = vec![live_port];
        ports.splice(0..0, [silent]);
        let m = t.manager(&ports);
        m.set_auto_select_from_ui(true);
        let start = Instant::now();
        m.connect();
        until(10, || m.connected()).await;
        assert!(start.elapsed() < Duration::from_secs(3));
        assert_eq!(t.starts(), [live_port]);
        assert!(!m.testing());
        m.shutdown();
    });
}

/// Servers that all accept connections, as a list of ports.
fn live_servers<const N: usize>() -> ([u16; N], impl Sized) {
    let listeners = [(); N].map(|()| TcpListener::bind("127.0.0.1:0").unwrap());
    let ports = listeners.each_ref().map(|l| l.local_addr().unwrap().port());
    (ports, listeners)
}

#[test]
fn automatic_passes_over_silent_servers() {
    in_own_home("automatic_passes_over_silent_servers", async |t| {
        let (ports, _held) = live_servers::<3>();
        let m = t.manager(&ports);
        t.mark(&format!("silent-{}", ports[0]), true);
        t.mark(&format!("silent-{}", ports[1]), true);
        m.set_auto_select_from_ui(true);
        m.connect();
        let first = server_id(&m, 0);
        until(20, || {
            if m.connected() {
                return true;
            }
            assert_eq!(m.profiles().selected.as_ref(), Some(&first));
            false
        })
        .await;
        assert_eq!(t.starts().last(), Some(&ports[2]));
        assert_eq!(m.profiles().selected, Some(server_id(&m, 2)));
        assert_eq!(m.selected_name(), ports[2].to_string());
        // A crash keeps the server that answered.
        t.kill_core();
        let before = t.starts().len();
        until(10, || t.starts().len() > before && m.connected()).await;
        assert_eq!(t.starts().last(), Some(&ports[2]));
        m.shutdown();
    });
}

#[test]
fn automatic_passes_over_refused_servers() {
    in_own_home("automatic_passes_over_refused_servers", async |t| {
        let (ports, _held) = live_servers::<2>();
        let m = t.manager(&ports);
        m.set_auto_select_from_ui(true);
        for (refused, works) in [(0, 1), (1, 0)] {
            let mark = format!("refused-{}", ports[refused]);
            t.mark(&mark, true);
            m.connect();
            until(10, || !m.busy()).await;
            assert!(m.connected(), "{:?}", m.last_error());
            assert_eq!(m.selected_name(), ports[works].to_string());
            m.disconnect();
            until(5, || idle(&m)).await;
            t.mark(&mark, false);
        }

        // None works, and one of them says why.
        t.mark(&format!("refused-{}", ports[0]), true);
        t.mark(&format!("silent-{}", ports[1]), true);
        m.connect();
        until(25, || idle(&m)).await;
        let refusal = error_message(&Error::ConfigRejected(String::new()));
        assert_eq!(m.last_error(), Some(refusal));
    });
}

#[test]
fn silent_servers_leave_the_choice_alone() {
    in_own_home("silent_servers_leave_the_choice_alone", async |t| {
        let (ports, _held) = live_servers::<2>();
        let m = t.manager(&ports);
        t.server_answers(false);
        m.select_server(&server_id(&m, 1));
        m.set_auto_select_from_ui(true);
        m.connect();
        until(30, || idle(&m)).await;
        assert_eq!(m.last_error(), Some(error_message(&Error::NoAnswer)));
        assert_eq!(m.profiles().selected, Some(server_id(&m, 1)));
        assert_eq!(t.starts().len(), 2);
    });
}

#[test]
fn settings_changed_while_choosing_choose_again() {
    in_own_home("settings_changed_while_choosing_choose_again", async |t| {
        let (ports, _held) = live_servers::<2>();
        let m = t.manager(&ports);
        t.mark(&format!("silent-{}", ports[0]), true);
        m.set_auto_select_from_ui(true);
        m.connect();
        until(5, || !t.starts().is_empty()).await;
        m.set_route_preset_from_ui("all");
        until(20, || !m.busy() && m.connected()).await;
        assert_eq!(m.selected_name(), ports[1].to_string());
        m.shutdown();
    });
}

#[test]
fn removed_choice_is_not_the_one_in_use() {
    in_own_home("removed_choice_is_not_the_one_in_use", async |t| {
        let ([chosen], _bound) = free_ports().unwrap();
        let ([live], _held) = live_servers();
        let m = t.manager(&[chosen, live]);
        t.server_answers(false);
        m.set_auto_select_from_ui(true);
        m.connect();
        until(5, || !t.starts().is_empty()).await;
        m.remove_server(&server_id(&m, 0));
        assert!(m.wanted());
        t.server_answers(true);
        until(10, || m.connected()).await;
        assert_eq!(t.starts(), [live]);
        m.shutdown();
    });
}

#[test]
fn picked_server_ends_the_choice() {
    in_own_home("picked_server_ends_the_choice", async |t| {
        // The one picked refuses pings: Automatic never takes it.
        let ([picked], _bound) = free_ports().unwrap();
        let ([live], _held) = live_servers();
        let m = t.manager(&[picked, live]);
        m.set_auto_select_from_ui(true);
        // While the pings run, then while the servers are tried.
        for tried in [false, true] {
            for marked in [0, 1] {
                m.select_server(&server_id(&m, marked));
                t.server_answers(!tried);
                let before = t.starts().len();
                m.connect();
                if tried {
                    until(5, || t.starts().len() > before).await;
                    assert_eq!(t.starts().last(), Some(&live));
                }
                m.select_server(&server_id(&m, 0));
                // A setting must not start the choice again.
                m.set_route_preset_from_ui("all");
                m.set_route_preset_from_ui("smart");
                t.server_answers(true);
                until(10, || m.connected() && !m.busy()).await;
                assert_eq!(t.starts().last(), Some(&picked), "{tried} {marked}");
                assert_eq!(m.selected_name(), picked.to_string());
                m.disconnect();
                until(5, || idle(&m)).await;
            }
        }
        // Nor does its removal.
        t.server_answers(false);
        let before = t.starts().len();
        m.connect();
        until(5, || t.starts().len() > before).await;
        m.select_server(&server_id(&m, 0));
        m.remove_server(&server_id(&m, 0));
        t.server_answers(true);
        until(5, || idle(&m)).await;
        pause(500).await;
        assert!(idle(&m));
    });
}

#[test]
fn server_removed_while_tried_is_left() {
    in_own_home("server_removed_while_tried_is_left", async |t| {
        let (ports, _held) = live_servers::<3>();
        let m = t.manager(&ports);
        t.server_answers(false);
        m.set_auto_select_from_ui(true);
        // The chosen one is not the first to be tried.
        m.select_server(&server_id(&m, 2));
        m.connect();
        until(5, || !t.starts().is_empty()).await;
        let tried = t.starts()[0];
        let row = m.profiles().servers;
        let row = row.iter().find(|e| e.server.port == tried).unwrap();
        m.remove_server(&row.id);
        t.server_answers(true);
        until(20, || !m.busy() && m.connected()).await;
        assert_ne!(t.starts().last(), Some(&tried));
        m.shutdown();
    });
}

#[test]
fn cancelled_search_never_connects() {
    in_own_home("cancelled_search_never_connects", async |t| {
        let (silent, _held) = silent_listener();
        let m = t.manager(&[silent, 1]);
        m.set_auto_select_from_ui(true);
        m.connect();
        pause(100).await;
        m.disconnect();
        assert!(idle(&m) && !m.testing());
        pause(1000).await;
        assert!(idle(&m));
        assert!(t.starts().is_empty());
    });
}

#[test]
fn first_results_shown_early() {
    in_own_home("first_results_shown_early", async |t| {
        let (silent, _held) = silent_listener();
        let m = t.manager(&[silent, 1]);
        m.test_all_latency();
        let row = |i| m.servers().item(i).and_downcast::<ServerObject>().unwrap();
        until(2, || row(1).latency_ms() == LATENCY_FAILED).await;
        assert_eq!(row(0).latency_ms(), LATENCY_TESTING);
        until(6, || !m.testing()).await;
        assert_eq!(row(0).latency_ms(), LATENCY_FAILED);
    });
}

/// A port whose connections stay unanswered, while the second value lives.
fn silent_listener() -> (u16, impl Sized) {
    let (listener, addr) = runtime().block_on(async {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = socket.listen(0).unwrap();
        let addr = listener.local_addr().unwrap();
        (listener, addr)
    });
    let mut queued = Vec::new();
    while let Ok(stream) = std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(100)) {
        queued.push(stream);
    }
    (addr.port(), (listener, queued))
}

#[test]
fn plain_dns_server_refused() {
    in_own_home("plain_dns_server_refused", async |t| {
        let m = t.manager(&[1001]);
        assert!(!m.update_settings(3000, "8.8.8.8"));
        let kept = m.profiles();
        assert_eq!(kept.dns, obscure_core::profile::DEFAULT_DNS);
        assert_eq!(kept.local_port, 3000);
        assert!(m.update_settings(3000, " https://dns.example/q "));
        assert_eq!(m.profiles().dns, "https://dns.example/q");
    });
}

/// Serves `body` to every request; returns the address of a subscription.
fn subscription_server(body: String) -> String {
    use std::io::{Read, Write};
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/sub", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let _ = stream.read(&mut [0; 4096]).unwrap();
            let length = body.len();
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n{body}"
            )
            .unwrap();
        }
    });
    url
}

async fn add_subscription(m: &ConnectionManager, url: &str) -> Result<usize, Error> {
    let (tx, rx) = async_channel::bounded(1);
    m.add_subscription_url(url.to_owned(), move |result| {
        tx.send_blocking(result).unwrap();
    });
    rx.recv().await.unwrap()
}

#[test]
fn subscription_servers_get_flags() {
    in_own_home("subscription_servers_get_flags", async |t| {
        let m = t.manager(&[]);
        // One entry of a geoip list: "BR", 127.0.0.0/8.
        let geoip = b"\x0a\x0e\x0a\x02BR\x12\x08\x0a\x04\x7f\x00\x00\x00\x10\x08";
        std::fs::write(t.core().join("geoip.dat"), geoip).unwrap();
        let link = "trojan://pw@127.0.0.1:443#A".to_owned();
        let url = subscription_server(link);
        assert_eq!(add_subscription(&m, &url).await.unwrap(), 1);
        until(5, || !m.selected_flag().is_empty()).await;
    });
}

#[test]
fn failed_subscription_blames_its_address() {
    in_own_home("failed_subscription_blames_its_address", async |t| {
        let m = t.manager(&[]);
        let err = add_subscription(&m, "http://127.0.0.1:1/sub")
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Subscription(_)), "{err}");
    });
}

#[test]
fn updating_mark_survives_other_updates() {
    in_own_home("updating_mark_survives_other_updates", async |t| {
        let m = t.manager(&[]);
        let url = subscription_server("trojan://pw@127.0.0.1:443#A".into());
        add_subscription(&m, &url).await.unwrap();
        let row = m
            .subscriptions()
            .item(0)
            .and_downcast::<SubscriptionObject>()
            .unwrap();
        row.set_updating(true);
        let other = subscription_server("trojan://pw@127.0.0.1:444#B".into());
        add_subscription(&m, &other).await.unwrap();
        let shown = m.subscriptions().item(0).unwrap();
        assert!(shown.downcast::<SubscriptionObject>().unwrap().updating());
    });
}

#[test]
fn failed_save_told_once() {
    in_own_home("failed_save_told_once", async |t| {
        let m = t.manager(&[1001]);
        let told = std::rc::Rc::new(Cell::new(0));
        let count = told.clone();
        m.connect_local("failed", false, move |_| {
            count.set(count.get() + 1);
            None
        });
        let config = t.home.join("config/obscure");
        let aside = t.home.join("aside");
        // A file where the directory was refuses every write.
        std::fs::rename(&config, &aside).unwrap();
        std::fs::write(&config, "").unwrap();
        let id = server_id(&m, 0);
        for name in ["A", "AB", "ABC"] {
            m.rename_server(&id, name);
        }
        assert_eq!(told.get(), 1);
        assert!(m.last_error().is_some());

        std::fs::remove_file(&config).unwrap();
        std::fs::rename(&aside, &config).unwrap();
        let settled = settled_failures(&m);
        m.rename_server(&id, "ABCD");
        assert_eq!(told.get(), 1);
        assert_eq!(*settled.borrow(), [FAILED_SAVE]);
        std::fs::rename(&config, &aside).unwrap();
        std::fs::write(&config, "").unwrap();
        m.rename_server(&id, "ABCDE");
        assert_eq!(told.get(), 2);
    });
}
