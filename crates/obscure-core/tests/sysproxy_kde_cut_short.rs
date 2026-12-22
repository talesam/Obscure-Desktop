//! KDE-only desktop where the writes of `apply` or `restore` stop at any point:
//! the next `restore` still gives every old value back. One test per binary: it
//! sets process env.

mod common;

use obscure_core::sysproxy::SysProxy;

const OLD: &str = "[Proxy Settings]
ProxyType=0
httpProxy=http://old.corp 3128
socksProxy=socks://old.corp 1080
NoProxyFor=old.example
";

fn sorted(text: &str) -> Vec<&str> {
    let mut lines: Vec<_> = text.lines().filter(|l| l.contains('=')).collect();
    lines.sort_unstable();
    lines
}

#[tokio::test]
async fn kde_cut_anywhere_goes_back() {
    let env = common::FakeDesktop::new(false, false).expect("fake desktop");
    let sp = SysProxy::new(env.state_file());
    let rc = env.kioslaverc();
    for in_apply in [true, false] {
        for count in 0..5 {
            std::fs::write(&rc, OLD).unwrap();
            if !in_apply {
                sp.apply(2080).await.unwrap();
            }
            env.limit_kwrite(Some(count));
            let cut = if in_apply {
                sp.apply(2080).await
            } else {
                sp.restore().await
            };
            assert!(cut.is_err(), "{in_apply}, {count}");
            env.limit_kwrite(None);
            sp.restore().await.unwrap();
            let left = std::fs::read_to_string(&rc).unwrap();
            assert_eq!(sorted(&left), sorted(OLD), "{in_apply}, {count}");
            assert!(!sp.is_dirty());
        }
    }

    // One refused key keeps none of the others from going back.
    sp.apply(2080).await.unwrap();
    env.lock_kwrite("httpProxy");
    assert!(sp.restore().await.is_err());
    let left = std::fs::read_to_string(&rc).unwrap();
    let ours = OLD.replace("old.corp 3128", "127.0.0.1 2080");
    assert_eq!(sorted(&left), sorted(&ours));
    env.lock_kwrite("");
    sp.restore().await.unwrap();
    assert_eq!(sorted(&std::fs::read_to_string(&rc).unwrap()), sorted(OLD));
}
