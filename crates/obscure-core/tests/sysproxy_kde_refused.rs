//! Plasma session where the GNOME settings are present too: KDE programs read
//! only `kioslaverc`, so its refusal is a failure and GNOME goes back. One test
//! per binary: it sets process env.

mod common;

use obscure_core::sysproxy::SysProxy;

#[tokio::test]
async fn plasma_refusal_is_a_failure() {
    let Some(env) = common::FakeDesktop::new(true, true) else {
        eprintln!("org.gnome.system.proxy schema not installed; skipping");
        return;
    };
    // SAFETY: single test per binary, set before any thread reads env.
    unsafe { std::env::set_var("XDG_CURRENT_DESKTOP", "KDE") };
    let sp = SysProxy::new(env.state_file());
    let before = common::gnome_mode();

    assert!(sp.apply(2080).await.is_err());
    assert!(!sp.is_dirty());
    assert_eq!(common::gnome_mode(), before);
}
