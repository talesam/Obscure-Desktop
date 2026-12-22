//! A desktop still pointing at our port with a clean `state.json`:
//! `release_stray` turns the proxy off on GNOME and KDE, but leaves it alone
//! while something listens on the port or when it is another proxy. One test
//! per binary: it sets process env.

mod common;

use gio::prelude::*;
use obscure_core::sysproxy::SysProxy;

fn set_gnome(port: u16) {
    for s in ["http", "https", "socks"] {
        let g = gio::Settings::new(&format!("org.gnome.system.proxy.{s}"));
        g.set_string("host", "127.0.0.1").expect("writable key");
        g.set_int("port", i32::from(port)).expect("writable key");
    }
    gio::Settings::new("org.gnome.system.proxy")
        .set_string("mode", "manual")
        .expect("writable key");
}

#[tokio::test]
async fn stray_proxy_turned_off() {
    let Some(env) = common::FakeDesktop::new(true) else {
        eprintln!("org.gnome.system.proxy schema not installed; skipping");
        return;
    };
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = env.state_file().ancestors().nth(3).unwrap().join("config");
    std::fs::create_dir_all(&config).unwrap();
    std::fs::write(
        config.join("kioslaverc"),
        format!(
            "[Proxy Settings]\nProxyType=1\nhttpProxy=http://127.0.0.1 {port}\nhttpsProxy=http://127.0.0.1:{port}\nsocksProxy=socks://127.0.0.1 {port}\n"
        ),
    )
    .unwrap();
    set_gnome(port);
    let sp = SysProxy::new(env.state_file());
    assert!(!sp.is_dirty());

    assert!(!sp.release_stray(port).await.unwrap(), "port in use");
    assert_eq!(common::gnome_mode(), "manual");
    drop(listener);

    // `restore` alone has no backup to go by.
    sp.restore().await.unwrap();
    assert_eq!(common::gnome_mode(), "manual");

    assert!(!sp.release_stray(port ^ 1).await.unwrap(), "another port");
    assert_eq!(common::gnome_mode(), "manual");
    assert_eq!(env.kwrite_calls(), "");

    assert!(sp.release_stray(port).await.unwrap());
    assert_eq!(common::gnome_mode(), "none");
    let calls = env.kwrite_calls();
    assert!(calls.trim_end().ends_with("--key ProxyType 0"), "{calls}");
}
