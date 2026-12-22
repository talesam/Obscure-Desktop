//! Refusals of the installed command, run without root.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::process::{Command, Output};

fn helper(args: &[&OsStr]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_obscure-helper"))
        .args(args)
        .env_remove("PKEXEC_UID")
        .output()
        .expect("the helper runs")
}

#[test]
fn non_utf8_path_refused_cleanly() {
    let path = OsStr::from_bytes(b"/nonexistent/\xff/obscure/core/xray");
    let out = helper(&[OsStr::new("check-tun"), path]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
}

#[test]
fn grant_needs_pkexec() {
    let dir = tempfile::tempdir().unwrap();
    let core = std::fs::canonicalize(dir.path())
        .unwrap()
        .join("obscure/core");
    std::fs::create_dir_all(&core).unwrap();
    let xray = core.join("xray");
    std::fs::write(&xray, b"x").unwrap();
    let out = helper(&[OsStr::new("grant-tun"), xray.as_os_str()]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let error = String::from_utf8_lossy(&out.stderr);
    assert!(error.contains("PKEXEC_UID"), "{error}");
}
