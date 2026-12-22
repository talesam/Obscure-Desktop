//! Refusals of the installed command, run without root.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::Command;

/// The error of a refused `grant-tun`, run as pkexec would for `uid`.
fn refusal(path: &Path, uid: Option<&str>) -> String {
    let mut helper = Command::new(env!("CARGO_BIN_EXE_obscure-helper"));
    helper.arg("grant-tun").arg(path).env_remove("PKEXEC_UID");
    if let Some(uid) = uid {
        helper.env("PKEXEC_UID", uid);
    }
    let out = helper.output().expect("the helper runs");
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn non_utf8_path_refused_cleanly() {
    let path = OsStr::from_bytes(b"/nonexistent/\xff/obscure/core/xray");
    let error = refusal(Path::new(path), Some("1000"));
    assert!(error.contains("/obscure/core/xray"), "{error}");
}

#[test]
fn grant_needs_the_owner() {
    let dir = tempfile::tempdir().unwrap();
    let core = std::fs::canonicalize(dir.path())
        .unwrap()
        .join("obscure/core");
    std::fs::create_dir_all(&core).unwrap();
    let xray = core.join("xray");
    std::fs::write(&xray, b"x").unwrap();
    std::fs::set_permissions(&xray, std::fs::Permissions::from_mode(0o700)).unwrap();
    let error = refusal(&xray, None);
    assert!(error.contains("PKEXEC_UID"), "{error}");
    let other = xray.metadata().unwrap().uid() + 1;
    let error = refusal(&xray, Some(&other.to_string()));
    assert!(error.contains("requesting user"), "{error}");
}
