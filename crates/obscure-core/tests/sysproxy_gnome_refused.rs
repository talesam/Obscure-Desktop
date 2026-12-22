//! A desktop that refuses the proxy settings (a locked-down GSettings) makes
//! `apply` fail, and nothing stays half applied. One test per binary: it sets
//! process env.

mod common;

use std::os::unix::fs::PermissionsExt;

use obscure_core::Error;
use obscure_core::sysproxy::SysProxy;

#[tokio::test]
async fn refused_gnome_key_fails_apply() {
    let Some(env) = common::FakeDesktop::new(true, false) else {
        eprintln!("org.gnome.system.proxy schema not installed; skipping");
        return;
    };
    // The keyfile backend reports every key as locked when it cannot write.
    let settings = env.kioslaverc().with_file_name("glib-2.0").join("settings");
    std::fs::create_dir_all(&settings).unwrap();
    std::fs::write(settings.join("keyfile"), "").unwrap();
    std::fs::set_permissions(&settings, std::fs::Permissions::from_mode(0o500)).unwrap();
    std::fs::set_permissions(
        settings.join("keyfile"),
        std::fs::Permissions::from_mode(0o400),
    )
    .unwrap();
    // SAFETY: single test per binary, set before any thread reads env.
    unsafe { std::env::set_var("GSETTINGS_BACKEND", "keyfile") };

    let sp = SysProxy::new(env.state_file());
    let result = sp.apply(2080).await;
    std::fs::set_permissions(&settings, std::fs::Permissions::from_mode(0o700)).unwrap();

    assert!(matches!(result, Err(Error::SysProxy(_))), "{result:?}");
    assert_ne!(common::gnome_mode(), "manual");
    assert!(!env.kwrite_calls().contains("ProxyType 1"));
    assert!(!sp.is_dirty(), "nothing left to restore");
}
