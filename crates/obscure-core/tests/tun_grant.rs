//! The permission request with a stub in place of `pkexec`. One test per
//! binary: it sets process env.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use obscure_core::Error;
use obscure_core::tun::{CapStatus, grant, is_nosuid};

#[tokio::test]
async fn grant_outcomes() {
    // Not the default temporary directory: `/tmp` is often mounted nosuid.
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let xray = dir.path().join("xray");
    std::fs::write(&xray, b"x").unwrap();
    assert!(!is_nosuid(&xray), "the build tree is on a nosuid mount");
    let asked = dir.path().join("asked");
    let code = dir.path().join("code");
    let stub = dir.path().join("pkexec");
    std::fs::write(
        &stub,
        format!(
            "#!/bin/sh\ntouch '{}'\nexit \"$(cat '{}')\"\n",
            asked.display(),
            code.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
    // SAFETY: single test per binary, set before any thread reads env.
    unsafe { std::env::set_var("OBSCURE_PKEXEC", &stub) };
    let helper = Path::new("/nonexistent/obscure-helper");

    std::fs::write(&code, "126").unwrap();
    let r = grant(helper, &xray).await;
    assert!(matches!(r, Err(Error::TunDismissed)), "{r:?}");

    std::fs::write(&code, "127").unwrap();
    let r = grant(helper, &xray).await;
    assert!(matches!(r, Err(Error::Tun(_))), "{r:?}");

    // The helper's word is not enough: the file is read again.
    std::fs::write(&code, "0").unwrap();
    let r = grant(helper, &xray).await;
    assert!(matches!(r, Ok(CapStatus::Missing)), "{r:?}");

    // procfs is always mounted nosuid.
    std::fs::remove_file(&asked).unwrap();
    let r = grant(helper, Path::new("/proc/version")).await;
    assert!(
        matches!(r, Err(Error::Tun(ref m)) if m.contains("nosuid")),
        "{r:?}"
    );
    assert!(!asked.exists(), "asked for a password in vain");
}
