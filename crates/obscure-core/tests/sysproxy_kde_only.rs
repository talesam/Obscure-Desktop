//! KDE-only desktop whose `kwriteconfig6` fails halfway: `apply` returns the
//! error and rolls back what it already wrote, leaving the state clean.

mod common;

use obscure_core::sysproxy::SysProxy;

#[tokio::test]
async fn kde_only_failure_rolls_back() {
    let env = common::FakeDesktop::new(false, true).expect("fake desktop");
    let sp = SysProxy::new(env.state_file());

    assert!(sp.apply(2080).await.is_err());
    assert!(!sp.is_dirty(), "rolled back, nothing left to restore");
    let calls = env.kwrite_calls();
    assert!(calls.contains("httpProxy http://127.0.0.1 2080"), "{calls}");
    let left = std::fs::read_to_string(env.kioslaverc()).unwrap();
    assert!(!left.contains("127.0.0.1"), "values taken back: {left}");
    assert!(!left.contains("ProxyType=1"), "proxy off: {left}");
}
