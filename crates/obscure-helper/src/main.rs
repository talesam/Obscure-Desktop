//! Privileged helper for Obscure.
//!
//! Two entry points, both narrow on purpose:
//!
//! * `obscure-helper grant-tun <xray>` — run as root through `pkexec`
//!   (polkit action `io.github.talesam.Obscure.grant-tun`). Sets the file
//!   capabilities Xray needs for its `tun` inbound. The path is validated
//!   so this cannot be turned into a generic `setcap`.
//! * `obscure-helper check-tun <xray>` — prints the current capabilities.
//! * `obscure-helper --dbus` — prototype system D-Bus service
//!   (`io.github.talesam.Obscure.Helper`) exposing `GrantTun(path)` guarded
//!   by a polkit `CheckAuthorization`. This is the path Flatpak will need,
//!   since `pkexec` cannot be used from inside the sandbox.

mod caps;
mod dbus;
mod validate;

use std::ffi::OsString;
use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        [cmd, path] if cmd == "grant-tun" => {
            run(validate::pkexec_uid().and_then(|uid| grant_tun(Path::new(path), uid)))
        }
        [cmd, path] if cmd == "check-tun" => run(check_tun(Path::new(path))),
        [flag] if flag == "--dbus" => run(dbus::serve()),
        _ => {
            eprintln!(
                "usage:\n  obscure-helper grant-tun <path-to-xray>\n  obscure-helper check-tun <path-to-xray>\n  obscure-helper --dbus"
            );
            ExitCode::from(2)
        }
    }
}

fn run(result: Result<(), String>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("obscure-helper: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Grants the capabilities to the Xray binary of user `owner` after
/// validating it, and closes it to everyone else, who would get them too by
/// running it.
fn grant_tun(path: &Path, owner: u32) -> Result<(), String> {
    let file = validate::open_xray_binary(path, Some(owner))?;
    file.set_permissions(Permissions::from_mode(0o700))
        .map_err(|e| format!("cannot restrict the file to its owner: {e}"))?;
    caps::set(&file, caps::TUN_CAPS)
}

/// Prints `<path> <caps>` like `getcap`, or nothing when there are none.
fn check_tun(path: &Path) -> Result<(), String> {
    println!("{}", describe_caps(path)?);
    Ok(())
}

fn describe_caps(path: &Path) -> Result<String, String> {
    let file = validate::open_xray_binary(path, None)?;
    let caps = caps::describe(&caps::get(&file)?);
    Ok(if caps.is_empty() {
        String::new()
    } else {
        format!("{} {caps}", path.display())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn binary_closed_before_the_grant() {
        let dir = tempfile::tempdir().unwrap();
        let core = std::fs::canonicalize(dir.path())
            .unwrap()
            .join("obscure/core");
        std::fs::create_dir_all(&core).unwrap();
        let xray = core.join("xray");
        std::fs::write(&xray, b"x").unwrap();
        std::fs::set_permissions(&xray, Permissions::from_mode(0o755)).unwrap();
        let meta = std::fs::metadata(&xray).unwrap();
        // Without root the capabilities themselves are refused.
        let _ = grant_tun(&xray, meta.uid());
        assert_eq!(std::fs::metadata(&xray).unwrap().mode() & 0o777, 0o700);
    }
}
