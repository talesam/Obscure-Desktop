//! Fake desktop environment for system proxy tests.

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

pub struct FakeDesktop {
    dir: tempfile::TempDir,
}

impl FakeDesktop {
    /// Sets up HOME/XDG dirs, a session bus that does not exist, an
    /// in-memory GSettings backend (or no GNOME schemas at all when `gnome`
    /// is false) and a `kwriteconfig6` that writes `kioslaverc`, or with
    /// `kde_fails` refuses our SOCKS proxy halfway through. Returns `None` if
    /// `gnome` is requested but the schema is missing on this machine.
    pub fn new(gnome: bool, kde_fails: bool) -> Option<Self> {
        let dir = tempfile::tempdir().expect("temporary directory");
        let bin = dir.path().join("bin");
        std::fs::create_dir_all(&bin).expect("bin directory");
        let config = dir.path().join("config");
        std::fs::create_dir_all(&config).expect("config directory");
        let log = dir.path().join("kwrite.log");
        let refused = if kde_fails { "socks://127*" } else { "-" };
        let script = bin.join("kwriteconfig6");
        std::fs::write(
            &script,
            format!(
                r#"#!/bin/sh
# --file kioslaverc --group <group> --key <key> <value>|--delete
echo "$*" >> '{log}'
case "$7" in {refused}) exit 1;; esac
[ "$6" != "$(cat '{locked}' 2>/dev/null)" ] || exit 1
[ ! -e '{limit}' ] || [ "$(wc -l < '{log}')" -le "$(cat '{limit}')" ] || exit 1
rc='{rc}'
[ -e "$rc" ] && sed -i "/^$6=/d" "$rc"
[ "$7" = --delete ] || printf '[%s]\n%s=%s\n' "$4" "$6" "$7" >> "$rc"
"#,
                log = log.display(),
                locked = dir.path().join("kwrite.locked").display(),
                limit = dir.path().join("kwrite.limit").display(),
                rc = config.join("kioslaverc").display()
            ),
        )
        .expect("fake kwriteconfig6");
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
            .expect("executable bit");

        let has_schema = std::path::Path::new("/usr/share/glib-2.0/schemas/gschemas.compiled")
            .exists()
            && std::path::Path::new(
                "/usr/share/glib-2.0/schemas/org.gnome.system.proxy.gschema.xml",
            )
            .exists();
        if gnome && !has_schema {
            return None;
        }
        // SAFETY: single test per binary, set before any thread reads env.
        unsafe {
            std::env::set_var("HOME", dir.path());
            std::env::set_var("XDG_CONFIG_HOME", &config);
            std::env::set_var("XDG_DATA_HOME", dir.path().join("data"));
            std::env::set_var("PATH", format!("{}:/usr/bin:/bin", bin.display()));
            std::env::set_var("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent");
            std::env::set_var("GSETTINGS_BACKEND", "memory");
            std::env::set_var("XDG_CURRENT_DESKTOP", "GNOME");
            if !gnome {
                // No schema dirs at all: GNOME support is "absent".
                std::env::set_var("XDG_DATA_DIRS", dir.path().join("none"));
                std::env::set_var("GSETTINGS_SCHEMA_DIR", dir.path().join("none"));
            }
        }
        Some(Self { dir })
    }

    pub fn state_file(&self) -> PathBuf {
        self.dir.path().join("data/obscure/state.json")
    }

    #[allow(dead_code, reason = "each test binary uses a part of it")]
    pub fn kioslaverc(&self) -> PathBuf {
        self.dir.path().join("config/kioslaverc")
    }

    /// Lets `kwriteconfig6` write `count` more keys and refuse the others.
    #[allow(dead_code, reason = "each test binary uses a part of it")]
    pub fn limit_kwrite(&self, count: Option<usize>) {
        let limit = self.dir.path().join("kwrite.limit");
        std::fs::write(self.dir.path().join("kwrite.log"), "").expect("writable log");
        match count {
            Some(count) => std::fs::write(limit, count.to_string()).expect("writable limit"),
            None => std::fs::remove_file(limit).expect("limit set before"),
        }
    }

    /// Makes `kwriteconfig6` refuse `key`; an empty one refuses none.
    #[allow(dead_code, reason = "each test binary uses a part of it")]
    pub fn lock_kwrite(&self, key: &str) {
        std::fs::write(self.dir.path().join("kwrite.locked"), key).expect("writable lock");
    }

    #[allow(dead_code, reason = "each test binary uses a part of it")]
    pub fn kwrite_calls(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("kwrite.log")).unwrap_or_default()
    }
}

#[allow(dead_code, reason = "each test binary uses a part of it")]
pub fn gnome_mode() -> String {
    use gio::prelude::*;
    gio::Settings::new("org.gnome.system.proxy")
        .string("mode")
        .to_string()
}
