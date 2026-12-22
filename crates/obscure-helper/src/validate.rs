//! Only ever touch a file that really is the Xray binary managed by Obscure
//! for the requesting user: absolute canonical path (no symlink anywhere),
//! regular file named `xray` inside `<data dir>/obscure/core/`, owned by
//! that user, closed to every other account and with a single hard link.
//!
//! The file is opened once and every later step works on that descriptor,
//! so swapping the path after validation cannot redirect the operation.

use std::fs::File;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

/// Validates `path` and returns it opened read-only. `owner` is the uid of
/// the user who asked for the grant.
pub fn open_xray_binary(path: &Path, owner: u32) -> Result<File, String> {
    check_layout(path)?;
    // Canonical means no `..`, no `.` and no symlink in any component.
    let canonical = std::fs::canonicalize(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if canonical != path {
        return Err("path must not contain symlinks or relative components".into());
    }
    open_canonical(path, owner)
}

/// The rest of [`open_xray_binary`], on a path that was canonical a moment ago.
fn open_canonical(path: &Path, owner: u32) -> Result<File, String> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NOCTTY | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    // The descriptor must still point at the validated path: closes the
    // window between `canonicalize` and `open` (a directory swapped in).
    let opened = std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))
        .map_err(|e| format!("cannot verify the opened file: {e}"))?;
    if opened != path {
        return Err("file changed while it was being checked".into());
    }
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err("not a regular file".into());
    }
    if meta.nlink() != 1 {
        return Err("refusing a file with several hard links".into());
    }
    if meta.uid() != owner {
        return Err("the file does not belong to the requesting user".into());
    }
    // Whoever can run the file gets its capabilities.
    if meta.mode() & 0o077 != 0 {
        return Err("the file is open to other accounts".into());
    }
    Ok(file)
}

/// Lexical checks: `/…/obscure/core/xray` (or the Flatpak app-id folder), and
/// nothing that could forge the text of the authentication dialog.
pub fn check_layout(path: &Path) -> Result<(), String> {
    if path.to_string_lossy().chars().any(misleads) {
        return Err("path must not contain control characters".into());
    }
    if !path.is_absolute() {
        return Err("path must be absolute".into());
    }
    if path.file_name().and_then(|n| n.to_str()) != Some("xray") {
        return Err("file must be named `xray`".into());
    }
    let parent_ok = path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        == Some("core");
    let grandparent_ok = path
        .parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .is_some_and(|n| n == "obscure" || n.starts_with("io.github.talesam.Obscure"));
    if !(parent_ok && grandparent_ok) {
        return Err("path must be <data dir>/obscure/core/xray".into());
    }
    Ok(())
}

/// Control characters, line separators and bidirectional overrides.
fn misleads(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{200e}' | '\u{200f}')
}

/// The uid that asked for the grant through pkexec.
pub fn pkexec_uid() -> Result<u32, String> {
    std::env::var("PKEXEC_UID")
        .ok()
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| "must be run through pkexec (PKEXEC_UID missing)".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::Permissions;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    fn me() -> u32 {
        std::fs::metadata("/proc/self").unwrap().uid()
    }

    /// tempdir may live under a symlinked /tmp; work on its canonical path.
    fn tmp() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        (dir, root)
    }

    fn write(path: &Path, mode: u32) {
        std::fs::write(path, b"x").unwrap();
        std::fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn managed_layouts_accepted() {
        let (_d, root) = tmp();
        // Flatpak: XDG_DATA_HOME is ~/.var/app/<id>/data, so the grandparent
        // is still `obscure`; the app-id folder is accepted too.
        for data in ["obscure", "é/obscure", "io.github.talesam.Obscure.Devel"] {
            let core = root.join(data).join("core");
            std::fs::create_dir_all(&core).unwrap();
            write(&core.join("xray"), 0o700);
            open_xray_binary(&core.join("xray"), me()).expect(data);
        }
    }

    /// Each refusal has a row that only it catches, told apart by its message.
    #[test]
    fn other_paths_refused() {
        let (_d, root) = tmp();
        let file = |path: &str| {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            write(&path, 0o700);
            path
        };
        let dir = root.join("dir/obscure/core/xray");
        std::fs::create_dir_all(&dir).unwrap();
        let good = file("obscure/core/xray");
        let linked = file("linked/obscure/core/xray");
        std::fs::hard_link(&linked, root.join("elsewhere")).unwrap();
        let group = file("group/obscure/core/xray");
        write(&group, 0o710);
        let others = file("others/obscure/core/xray");
        write(&others, 0o701);
        let last = root.join("last/obscure/core/xray");
        std::fs::create_dir_all(last.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&good, &last).unwrap();
        let middle = root.join("middle/obscure");
        std::fs::create_dir_all(&middle).unwrap();
        std::os::unix::fs::symlink(good.parent().unwrap(), middle.join("core")).unwrap();
        let middle = middle.join("core/xray");
        let other = me().wrapping_add(1);

        type Open = fn(&Path, u32) -> Result<File, String>;
        let whole: Open = open_xray_binary;
        let rest: Open = open_canonical;
        for (open, path, owner, message) in [
            (whole, "obscure/core/xray".into(), me(), "absolute"),
            (whole, file("obscure/core/notxray"), me(), "named `xray`"),
            (whole, file("obscure/other/xray"), me(), "<data dir>"),
            (whole, file("other/core/xray"), me(), "<data dir>"),
            (whole, file("a\nb/obscure/core/xray"), me(), "control"),
            (whole, file("a\u{202e}b/obscure/core/xray"), me(), "control"),
            (
                whole,
                root.join("other/../obscure/core/xray"),
                me(),
                "symlinks",
            ),
            (whole, last.clone(), me(), "symlinks"),
            (whole, middle.clone(), me(), "symlinks"),
            // Swapped in after the canonical check.
            (rest, last, me(), "os error 40"),
            (rest, middle, me(), "changed while"),
            (whole, dir, me(), "regular file"),
            (whole, linked, me(), "hard links"),
            (whole, good, other, "requesting user"),
            (whole, group, me(), "other accounts"),
            (whole, others, me(), "other accounts"),
        ] {
            let error = open(&path, owner).expect_err(message);
            assert!(error.contains(message), "{}: {error}", path.display());
        }
    }

    #[test]
    fn misleading_characters_refused() {
        let layout = |c: char| check_layout(Path::new(&format!("/a{c}b/obscure/core/xray")));
        for c in [
            '\n', '\u{1b}', '\u{7f}', '\u{85}', '\u{200e}', '\u{200f}', '\u{2028}', '\u{2029}',
            '\u{202a}', '\u{202e}', '\u{2066}', '\u{2069}',
        ] {
            assert!(layout(c).is_err(), "{c:?}");
        }
        // The zero-width joiner is part of ordinary spelling in some scripts.
        for c in ['é', '中', 'ש', '\u{200d}'] {
            layout(c).unwrap_or_else(|e| panic!("{c:?}: {e}"));
        }
    }

    #[test]
    fn fifo_refused_without_waiting() {
        let (_d, root) = tmp();
        let core = root.join("obscure/core");
        std::fs::create_dir_all(&core).unwrap();
        let fifo = core.join("xray");
        let made = std::process::Command::new("mkfifo").arg(&fifo).status();
        assert!(made.unwrap().success());
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || tx.send(open_xray_binary(&fifo, me()).map(drop)));
        let result = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("waits for a writer");
        assert!(result.unwrap_err().contains("regular file"));
    }
}
