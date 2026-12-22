//! What `restore` does when the desktop's proxy settings changed after
//! `apply`: each value goes back only while it holds what was applied. One test
//! per binary: it sets process env.

mod common;

use std::collections::BTreeMap;
use std::path::Path;

use gio::prelude::*;
use obscure_core::sysproxy::SysProxy;

const PORT: u16 = 2080;

fn set_gnome(mode: &str, host: &str, port: i32) {
    for s in ["http", "https", "socks"] {
        let g = gio::Settings::new(&format!("org.gnome.system.proxy.{s}"));
        g.set_string("host", host).expect("writable key");
        g.set_int("port", port).expect("writable key");
    }
    gio::Settings::new("org.gnome.system.proxy")
        .set_string("mode", mode)
        .expect("writable key");
}

/// Mode and HTTP proxy.
fn gnome() -> (String, String, i32) {
    let http = gio::Settings::new("org.gnome.system.proxy.http");
    (
        common::gnome_mode(),
        http.string("host").into(),
        http.int("port"),
    )
}

fn set_kde(rc: &Path, kind: &str, http: &str, socks: &str) {
    std::fs::write(
        rc,
        format!(
            "[Proxy Settings]\nProxyType={kind}\nhttpProxy={http}\nhttpsProxy={http}\nsocksProxy={socks}\n"
        ),
    )
    .expect("writable kioslaverc");
}

fn kde(rc: &Path) -> BTreeMap<String, String> {
    std::fs::read_to_string(rc)
        .expect("readable kioslaverc")
        .lines()
        .filter_map(|l| l.split_once('='))
        .filter(|(k, _)| ["ProxyType", "httpProxy", "socksProxy"].contains(k))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect()
}

#[tokio::test]
async fn user_changes_survive_restore() {
    let Some(env) = common::FakeDesktop::new(true, false) else {
        eprintln!("org.gnome.system.proxy schema not installed; skipping");
        return;
    };
    let rc = env.kioslaverc();
    let sp = SysProxy::new(env.state_file());
    let old_gnome = ("auto".to_owned(), "old.corp".to_owned(), 3128);
    set_kde(&rc, "2", "http://old.corp 3128", "socks://old.corp 1080");
    let old_kde = kde(&rc);
    let reset = || {
        set_gnome("auto", "old.corp", 3128);
        set_kde(&rc, "2", "http://old.corp 3128", "socks://old.corp 1080");
    };

    // Untouched by the user; a second `apply` keeps the user's settings.
    reset();
    sp.apply(PORT).await.unwrap();
    assert_eq!(gnome().1, "127.0.0.1");
    assert_eq!(kde(&rc)["ProxyType"], "1");
    sp.apply(PORT + 1).await.unwrap();
    sp.restore().await.unwrap();
    assert_eq!((gnome(), kde(&rc)), (old_gnome.clone(), old_kde.clone()));

    // The user set another proxy in GNOME only.
    reset();
    sp.apply(PORT).await.unwrap();
    set_gnome("manual", "new.corp", 8080);
    sp.restore().await.unwrap();
    assert_eq!(gnome(), ("manual".into(), "new.corp".into(), 8080));
    assert_eq!(kde(&rc), old_kde);
    assert!(!sp.is_dirty(), "backup dropped");

    // The same in KDE only.
    reset();
    sp.apply(PORT).await.unwrap();
    set_kde(&rc, "1", "http://new.corp 8080", "socks://new.corp 1081");
    let new_kde = kde(&rc);
    sp.restore().await.unwrap();
    assert_eq!((gnome(), kde(&rc)), (old_gnome.clone(), new_kde));

    // KDE's settings page saved our own values in its format.
    reset();
    sp.apply(PORT).await.unwrap();
    set_kde(&rc, "1", "http://127.0.0.1:2080", "socks://127.0.0.1:2080");
    sp.restore().await.unwrap();
    assert_eq!(kde(&rc), old_kde);

    // The user set only the HTTP proxy, on both.
    reset();
    sp.apply(PORT).await.unwrap();
    let http = gio::Settings::new("org.gnome.system.proxy.http");
    http.set_string("host", "new.corp").unwrap();
    http.set_int("port", 8080).unwrap();
    let ours = "socks://127.0.0.1 2080";
    set_kde(&rc, "1", "http://new.corp 8080", ours);
    sp.restore().await.unwrap();
    assert_eq!(gnome(), ("manual".into(), "new.corp".into(), 8080));
    let socks = gio::Settings::new("org.gnome.system.proxy.socks");
    assert_eq!(socks.string("host"), "", "stored, but off before");
    assert_eq!(kde(&rc)["ProxyType"], "1");
    assert_eq!(kde(&rc)["httpProxy"], "http://new.corp 8080");
    assert_eq!(kde(&rc).get("socksProxy"), None);

    // The user typed the old, disabled proxy back.
    reset();
    sp.apply(PORT).await.unwrap();
    http.set_string("host", "old.corp").unwrap();
    http.set_int("port", 3128).unwrap();
    set_kde(&rc, "1", "http://old.corp 3128", ours);
    sp.restore().await.unwrap();
    assert_eq!(gnome(), ("manual".into(), "old.corp".into(), 3128));
    assert_eq!(kde(&rc)["ProxyType"], "1");
    assert_eq!(kde(&rc)["httpProxy"], "http://old.corp 3128");

    // The user turned the proxy off: it stays off, without our addresses.
    reset();
    sp.apply(PORT).await.unwrap();
    gio::Settings::new("org.gnome.system.proxy")
        .set_string("mode", "none")
        .unwrap();
    set_kde(&rc, "0", "http://127.0.0.1 2080", "socks://127.0.0.1 2080");
    sp.restore().await.unwrap();
    assert_eq!(gnome(), ("none".into(), "old.corp".into(), 3128));
    assert_eq!(kde(&rc)["ProxyType"], "0");
    assert_eq!(kde(&rc)["httpProxy"], "http://old.corp 3128");

    // A state file without the port is restored whatever the settings say.
    reset();
    sp.apply(PORT).await.unwrap();
    let mut state: serde_json::Value =
        serde_json::from_slice(&std::fs::read(env.state_file()).unwrap()).unwrap();
    state["proxy_backup"]
        .as_object_mut()
        .unwrap()
        .remove("port")
        .expect("port recorded");
    std::fs::write(env.state_file(), state.to_string()).unwrap();
    set_gnome("manual", "new.corp", 8080);
    sp.restore().await.unwrap();
    assert_eq!((gnome(), kde(&rc)), (old_gnome, old_kde));
}
