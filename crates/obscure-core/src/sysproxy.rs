//! Desktop system proxy: GNOME-family via GSettings and KDE via
//! `kioslaverc`. Previous settings are saved to `state.json` so they can be
//! restored on disconnect, on shutdown and on the next start after a crash.

use std::path::Path;

use gio::glib;
use gio::prelude::*;
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

const GNOME_SCHEMA: &str = "org.gnome.system.proxy";
const IGNORE_HOSTS: &[&str] = &["localhost", "127.0.0.0/8", "::1"];

/// Snapshot of the GNOME proxy settings we touch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GnomeBackup {
    pub mode: String,
    pub use_same_proxy: bool,
    pub ignore_hosts: Vec<String>,
    pub http: (String, i32),
    pub https: (String, i32),
    pub socks: (String, i32),
    pub http_enabled: bool,
}

/// Snapshot of the `[Proxy Settings]` group of `kioslaverc`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct KdeBackup {
    pub proxy_type: Option<String>,
    pub http_proxy: Option<String>,
    pub https_proxy: Option<String>,
    pub socks_proxy: Option<String>,
    pub no_proxy_for: Option<String>,
}

/// `true` while a setting holds what `apply` wrote, so `restore` may give
/// `back`. That value itself counts too: it is there when a write or a restore
/// was cut short.
fn unchanged<T: PartialEq>(now: &T, applied: &T, back: &T) -> bool {
    now == applied || now == back
}

impl GnomeBackup {
    /// What `gnome_write` sets for `port`.
    fn applied(port: u16) -> Self {
        let proxy = ("127.0.0.1".to_owned(), i32::from(port));
        Self {
            mode: "manual".into(),
            use_same_proxy: true,
            ignore_hosts: IGNORE_HOSTS.iter().map(|h| (*h).to_owned()).collect(),
            http: proxy.clone(),
            https: proxy.clone(),
            socks: proxy,
            http_enabled: true,
        }
    }

    /// `true` if all traffic goes to what `gnome_write` sets for `port`.
    fn points_at(&self, port: u16) -> bool {
        let ours = Self::applied(port);
        (&self.mode, &self.http, &self.https, &self.socks)
            == (&ours.mode, &ours.http, &ours.https, &ours.socks)
    }

    /// These settings, except where the user changed `now` after `apply` on
    /// `port`. The mode stays with a proxy the user set. The proxies stored
    /// here were off then, so ours are cleared. The two flags on how the HTTP
    /// proxy is used stay with that one.
    fn over(&self, mut now: Self, port: u16) -> Self {
        let ours = Self::applied(port);
        let set_by_user = |proxy: &(String, i32)| !proxy.0.is_empty() && *proxy != ours.http;
        // The mode is the last write of `apply` and the first of `restore`:
        // while it is ours, a proxy that is not was set by the user.
        let keep_mode = (now.mode == ours.mode && self.mode != ours.mode)
            && [&now.http, &now.https, &now.socks]
                .into_iter()
                .any(set_by_user);
        let cleared = (String::new(), 0);
        let [http, https, socks] = if keep_mode {
            [&cleared; 3]
        } else {
            [&self.http, &self.https, &self.socks]
        };
        for (now, back) in [
            (&mut now.http, http),
            (&mut now.https, https),
            (&mut now.socks, socks),
        ] {
            // Two writes, but one choice of the user.
            if unchanged(&now.0, &ours.http.0, &back.0) && unchanged(&now.1, &ours.http.1, &back.1)
            {
                now.clone_from(back);
            }
        }
        if now.http == *http {
            if now.use_same_proxy == ours.use_same_proxy {
                now.use_same_proxy = self.use_same_proxy;
            }
            if now.http_enabled == ours.http_enabled {
                now.http_enabled = self.http_enabled;
            }
        }
        let added = added_hosts(now.ignore_hosts.iter().map(String::as_str), |host| {
            self.ignore_hosts.iter().any(|old| old == host)
        });
        now.ignore_hosts = [self.ignore_hosts.clone(), added].concat();
        if !keep_mode && now.mode == ours.mode {
            now.mode.clone_from(&self.mode);
        }
        now
    }
}

impl KdeBackup {
    /// What `kde_write` sets for `port`.
    fn applied(port: u16) -> Self {
        let http = Some(format!("http://127.0.0.1 {port}"));
        Self {
            proxy_type: Some("1".into()),
            http_proxy: http.clone(),
            https_proxy: http,
            socks_proxy: Some(format!("socks://127.0.0.1 {port}")),
            no_proxy_for: Some(IGNORE_HOSTS.join(",")),
        }
    }

    /// `true` if all traffic goes to what `kde_write` sets for `port`.
    fn points_at(&self, port: u16) -> bool {
        let ours = Self::applied(port);
        [
            (&self.proxy_type, &ours.proxy_type),
            (&self.http_proxy, &ours.http_proxy),
            (&self.https_proxy, &ours.https_proxy),
            (&self.socks_proxy, &ours.socks_proxy),
        ]
        .iter()
        .all(|(now, ours)| kde_parts(now) == kde_parts(ours))
    }

    /// As [`GnomeBackup::over`].
    fn over(&self, mut now: Self, port: u16) -> Self {
        let ours = Self::applied(port);
        let set_by_user = |(now, ours): (&Option<String>, &Option<String>)| {
            let now = kde_parts(now);
            !now.is_empty() && now != kde_parts(ours)
        };
        let keep_mode = (now.proxy_type == ours.proxy_type && self.proxy_type != ours.proxy_type)
            && [
                (&now.http_proxy, &ours.http_proxy),
                (&now.https_proxy, &ours.https_proxy),
                (&now.socks_proxy, &ours.socks_proxy),
            ]
            .into_iter()
            .any(set_by_user);
        let [http, https, socks] = if keep_mode {
            [&None; 3]
        } else {
            [&self.http_proxy, &self.https_proxy, &self.socks_proxy]
        };
        for (now, ours, back) in [
            (&mut now.http_proxy, &ours.http_proxy, http),
            (&mut now.https_proxy, &ours.https_proxy, https),
            (&mut now.socks_proxy, &ours.socks_proxy, socks),
        ] {
            if unchanged(&kde_parts(now), &kde_parts(ours), &kde_parts(back)) {
                now.clone_from(back);
            }
        }
        let old = self.no_proxy_for.as_deref().unwrap_or_default();
        let added = added_hosts(
            kde_hosts(now.no_proxy_for.as_deref().unwrap_or_default()),
            |host| kde_hosts(old).any(|old| old == host),
        );
        now.no_proxy_for = if added.is_empty() {
            self.no_proxy_for.clone()
        } else {
            let old = kde_hosts(old).map(str::to_owned).collect();
            Some([old, added].concat().join(","))
        };
        if !keep_mode && now.proxy_type == ours.proxy_type {
            now.proxy_type.clone_from(&self.proxy_type);
        }
        now
    }
}

/// The exceptions in `now` that are neither ours nor `old` ones.
fn added_hosts<'a>(now: impl Iterator<Item = &'a str>, old: impl Fn(&str) -> bool) -> Vec<String> {
    now.filter(|host| !IGNORE_HOSTS.contains(host) && !old(host))
        .map(str::to_owned)
        .collect()
}

/// The entries of a `NoProxyFor` value.
fn kde_hosts(value: &str) -> impl Iterator<Item = &str> {
    value.split([',', ' ']).filter(|host| !host.is_empty())
}

/// A value without its separators: KDE's own settings page writes a colon
/// where `kde_write` puts a space before the port, and an empty value where a
/// key was missing.
fn kde_parts(value: &Option<String>) -> Vec<&str> {
    value
        .iter()
        .flat_map(|v| v.split([' ', ',', ':']))
        .filter(|part| !part.is_empty())
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ProxyBackup {
    /// The port applied over these settings; absent in files of versions that
    /// did not record it.
    pub port: Option<u16>,
    pub gnome: Option<GnomeBackup>,
    pub kde: Option<KdeBackup>,
}

/// Persistent runtime state (`~/.local/share/obscure/state.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct State {
    /// Set while the system proxy is applied; `None` when clean.
    pub proxy_backup: Option<ProxyBackup>,
}

impl State {
    /// # Errors
    ///
    /// [`Error::Io`] when the file cannot be read, [`Error::Json`] when it is damaged.
    pub fn load(path: &Path) -> Result<Self> {
        match std::fs::read(path) {
            Ok(b) => Ok(serde_json::from_slice(&b)?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(Error::io(path, e)),
        }
    }

    /// Like [`State::load`], but an unparsable file does not block the
    /// system proxy forever: it is moved aside to
    /// `state.json.corrupt-<unix time>` (kept for inspection) and an empty
    /// state is returned. Read errors other than "not found" still fail.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] when the file cannot be read, moved aside or replaced.
    pub fn load_or_quarantine(path: &Path) -> Result<Self> {
        let bytes = match std::fs::read(path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(Error::io(path, e)),
        };
        match serde_json::from_slice(&bytes) {
            Ok(s) => Ok(s),
            Err(e) => {
                let ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let mut aside = path.as_os_str().to_owned();
                aside.push(format!(".corrupt-{ts}"));
                let aside = std::path::PathBuf::from(aside);
                match std::fs::rename(path, &aside) {
                    Ok(()) => tracing::warn!(
                        "unreadable {} ({e}); moved to {} and starting clean",
                        path.display(),
                        aside.display()
                    ),
                    Err(re) => {
                        tracing::warn!(
                            "unreadable {} ({e}); cannot move it aside: {re}",
                            path.display()
                        );
                        // Do not keep failing on it: replace it outright.
                        Self::default().save(path)?;
                    }
                }
                Ok(Self::default())
            }
        }
    }

    /// # Errors
    ///
    /// As [`crate::paths::write_private`].
    pub fn save(&self, path: &Path) -> Result<()> {
        crate::paths::write_private(path, &serde_json::to_vec_pretty(self)?)
    }
}

/// Applies and restores the system proxy, persisting the backup in `state`.
#[derive(Debug, Clone)]
pub struct SysProxy {
    state_file: std::path::PathBuf,
    kioslaverc: std::path::PathBuf,
}

impl SysProxy {
    pub fn new(state_file: std::path::PathBuf) -> Self {
        let kioslaverc = crate::paths::config_dir()
            .parent()
            .map(|p| p.join("kioslaverc"))
            .unwrap_or_else(|| std::path::PathBuf::from("kioslaverc"));
        Self {
            state_file,
            kioslaverc,
        }
    }

    /// `true` if a previous session left the system proxy applied.
    ///
    /// A state file that exists but cannot be parsed counts as dirty
    /// ("unknown"): `restore` then moves it aside instead of ignoring it.
    pub fn is_dirty(&self) -> bool {
        match State::load(&self.state_file) {
            Ok(s) => s.proxy_backup.is_some(),
            Err(Error::Io { .. }) => false,
            Err(_) => true,
        }
    }

    /// Points the desktop at `127.0.0.1:port` (HTTP, HTTPS and SOCKS).
    /// Writes both GNOME and KDE settings when available. A previous `apply`
    /// is undone first, so the backup never holds our own values.
    ///
    /// # Errors
    ///
    /// [`Error::SysProxy`] when no supported desktop is found, or when one
    /// refuses the settings: what was written is undone. [`Error::Io`] when the
    /// backup cannot be saved.
    pub async fn apply(&self, port: u16) -> Result<()> {
        self.restore().await?;
        let kde = kde_available();
        // GSettings reads/writes (and `sync`) block; keep them off the async
        // workers. `gio::Settings` is not `Send`, so it lives entirely
        // inside the blocking closure.
        let gnome = gnome_blocking(|| gnome_settings().map(|g| gnome_read(&g))).await?;
        let has_gnome = gnome.is_some();
        if !has_gnome && !kde {
            return Err(Error::SysProxy(
                "no supported desktop found (GNOME GSettings or KDE kioslaverc)".into(),
            ));
        }
        // Persist the backup before touching anything: if a write below
        // fails, or the app dies halfway, `restore` still has what it needs.
        State {
            proxy_backup: Some(ProxyBackup {
                port: Some(port),
                gnome,
                kde: kde.then(|| kde_read(&self.kioslaverc)),
            }),
        }
        .save(&self.state_file)?;

        let applied = Self::write_desktops(has_gnome, kde, port).await;
        if applied.is_err()
            && let Err(e) = self.restore().await
        {
            tracing::warn!("cannot roll back the system proxy: {e}");
        }
        applied
    }

    async fn write_desktops(gnome: bool, kde: bool, port: u16) -> Result<()> {
        if gnome {
            gnome_blocking(move || gnome_settings().map_or(Ok(()), |g| gnome_write(&g, port)))
                .await
                .flatten()?;
        }
        if kde && let Err(e) = kde_write(port).await {
            if !gnome || kde_session() {
                return Err(e);
            }
            // GNOME-family settings are applied; KDE apps just miss out.
            tracing::warn!("KDE proxy settings not applied: {e}");
        }
        Ok(())
    }

    /// Gives back each setting `apply` changed and the user did not change
    /// since, and marks the state clean. A backup without the port is given back
    /// whole.
    ///
    /// # Errors
    ///
    /// When a desktop refuses its old settings; the backup is kept for a retry.
    pub async fn restore(&self) -> Result<()> {
        let mut state = State::load_or_quarantine(&self.state_file)?;
        let Some(backup) = state.proxy_backup.take() else {
            return Ok(());
        };
        let port = backup.port;
        let gnome = match backup.gnome {
            Some(b) => gnome_blocking(move || {
                gnome_settings().map_or(Ok(()), |g| gnome_restore(&g, &b, port))
            })
            .await
            .flatten(),
            None => Ok(()),
        };
        if let Some(b) = &backup.kde
            && kde_available()
        {
            kde_restore(b, kde_read(&self.kioslaverc), port).await?;
        }
        gnome?;
        state.save(&self.state_file)
    }

    /// Turns the system proxy off if it still points at our `port` while
    /// nothing listens there, which `restore` cannot undo without a backup.
    /// Returns `true` if something was turned off.
    ///
    /// Call it only while no core of ours is running.
    ///
    /// # Errors
    ///
    /// When a desktop still points at us and refuses the change.
    pub async fn release_stray(&self, port: u16) -> Result<bool> {
        if tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok()
        {
            return Ok(false);
        }
        let gnome = gnome_blocking(move || match gnome_settings() {
            Some(g) if gnome_read(&g).points_at(port) => {
                gnome_set_mode(&g, "none")?;
                gio::Settings::sync();
                Ok(true)
            }
            _ => Ok(false),
        })
        .await
        .flatten();
        let kde = kde_available() && kde_read(&self.kioslaverc).points_at(port);
        if kde {
            kwrite("ProxyType", Some("0")).await?;
            kde_notify().await?;
        }
        Ok(gnome? || kde)
    }
}

/// Runs GSettings work on the blocking pool.
async fn gnome_blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| Error::SysProxy(format!("gsettings task failed: {e}")))
}

// ---------------------------------------------------------------------------
// GNOME

struct GnomeSettings {
    root: gio::Settings,
    http: gio::Settings,
    https: gio::Settings,
    socks: gio::Settings,
}

fn gnome_settings() -> Option<GnomeSettings> {
    let source = gio::SettingsSchemaSource::default()?;
    source.lookup(GNOME_SCHEMA, true)?;
    Some(GnomeSettings {
        root: gio::Settings::new(GNOME_SCHEMA),
        http: gio::Settings::new(&format!("{GNOME_SCHEMA}.http")),
        https: gio::Settings::new(&format!("{GNOME_SCHEMA}.https")),
        socks: gio::Settings::new(&format!("{GNOME_SCHEMA}.socks")),
    })
}

fn host_port(s: &gio::Settings) -> (String, i32) {
    (s.string("host").to_string(), s.int("port"))
}

fn gnome_read(g: &GnomeSettings) -> GnomeBackup {
    GnomeBackup {
        mode: g.root.string("mode").to_string(),
        use_same_proxy: g.root.boolean("use-same-proxy"),
        ignore_hosts: g
            .root
            .strv("ignore-hosts")
            .iter()
            .map(|s| s.to_string())
            .collect(),
        http: host_port(&g.http),
        https: host_port(&g.https),
        socks: host_port(&g.socks),
        http_enabled: g.http.boolean("enabled"),
    }
}

/// Mode last: a refused key (a locked-down desktop) never enables half of it.
fn gnome_write(g: &GnomeSettings, port: u16) -> Result<()> {
    let ours = GnomeBackup::applied(port);
    for (settings, key, value) in gnome_values(g, &ours) {
        settings
            .set_value(key, &value)
            .map_err(|e| Error::SysProxy(format!("gsettings: cannot set {key}: {e}")))?;
    }
    gnome_set_mode(g, &ours.mode)?;
    gio::Settings::sync();
    Ok(())
}

/// Every key but the mode, in the order they are written.
fn gnome_values<'a>(
    g: &'a GnomeSettings,
    values: &GnomeBackup,
) -> [(&'a gio::Settings, &'static str, glib::Variant); 9] {
    [
        (&g.http, "host", values.http.0.to_variant()),
        (&g.http, "port", values.http.1.to_variant()),
        (&g.https, "host", values.https.0.to_variant()),
        (&g.https, "port", values.https.1.to_variant()),
        (&g.socks, "host", values.socks.0.to_variant()),
        (&g.socks, "port", values.socks.1.to_variant()),
        (&g.http, "enabled", values.http_enabled.to_variant()),
        (
            &g.root,
            "use-same-proxy",
            values.use_same_proxy.to_variant(),
        ),
        (&g.root, "ignore-hosts", values.ignore_hosts.to_variant()),
    ]
}

fn gnome_set_mode(g: &GnomeSettings, mode: &str) -> Result<()> {
    g.root
        .set_string("mode", mode)
        .map_err(|e| Error::SysProxy(format!("gsettings: cannot set mode: {e}")))
}

/// `port` is the one applied, `None` when it was not recorded.
fn gnome_restore(g: &GnomeSettings, b: &GnomeBackup, port: Option<u16>) -> Result<()> {
    let now = gnome_read(g);
    let target = port.map_or_else(|| b.clone(), |p| b.over(now.clone(), p));
    // Mode first: switching away from manual is what matters most. A refusal
    // ends it here, so that the retry still knows our proxies from the user's.
    if now.mode != target.mode {
        gnome_set_mode(g, &target.mode)?;
    }
    // One locked key keeps none of the others from going back.
    for (settings, key, value) in gnome_values(g, &target) {
        if let Err(e) = settings.set_value(key, &value) {
            tracing::warn!("gsettings: cannot give {key} back: {e}");
        }
    }
    gio::Settings::sync();
    Ok(())
}

// ---------------------------------------------------------------------------
// KDE

const KDE_GROUP: &str = "Proxy Settings";

fn kwriteconfig() -> Option<&'static str> {
    ["kwriteconfig6", "kwriteconfig5"]
        .into_iter()
        .find(|bin| which(bin))
}

/// `true` if an executable regular file named `bin` is on `PATH`.
fn which(bin: &str) -> bool {
    std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).any(|d| is_executable(&d.join(bin))))
        .unwrap_or(false)
}

fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

fn kde_available() -> bool {
    kwriteconfig().is_some()
}

/// `true` in a Plasma session, whose programs follow only `kioslaverc`.
fn kde_session() -> bool {
    std::env::var("XDG_CURRENT_DESKTOP").is_ok_and(|names| names.split(':').any(|n| n == "KDE"))
}

/// Reads the current `[Proxy Settings]` keys straight from the file (no
/// external process needed for reading).
fn kde_read(kioslaverc: &Path) -> KdeBackup {
    let Ok(text) = std::fs::read_to_string(kioslaverc) else {
        return KdeBackup::default();
    };
    parse_kioslaverc(&text)
}

pub(crate) fn parse_kioslaverc(text: &str) -> KdeBackup {
    let mut b = KdeBackup::default();
    let mut in_group = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_group = line == format!("[{KDE_GROUP}]");
            continue;
        }
        if !in_group {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let v = Some(v.trim().to_owned());
            match k.trim() {
                "ProxyType" => b.proxy_type = v,
                "httpProxy" => b.http_proxy = v,
                "httpsProxy" => b.https_proxy = v,
                "socksProxy" => b.socks_proxy = v,
                "NoProxyFor" => b.no_proxy_for = v,
                _ => {}
            }
        }
    }
    b
}

async fn kwrite(key: &str, value: Option<&str>) -> Result<()> {
    let bin = kwriteconfig().ok_or_else(|| Error::SysProxy("kwriteconfig not found".into()))?;
    let mut cmd = tokio::process::Command::new(bin);
    cmd.args(["--file", "kioslaverc", "--group", KDE_GROUP, "--key", key]);
    match value {
        Some(v) => {
            cmd.arg(v);
        }
        None => {
            cmd.arg("--delete");
        }
    }
    let status = cmd.status().await.map_err(|e| Error::io(bin, e))?;
    if !status.success() {
        return Err(Error::SysProxy(format!("{bin} failed for {key}")));
    }
    Ok(())
}

async fn kde_write(port: u16) -> Result<()> {
    let ours = KdeBackup::applied(port);
    kwrite("httpProxy", ours.http_proxy.as_deref()).await?;
    kwrite("httpsProxy", ours.https_proxy.as_deref()).await?;
    kwrite("socksProxy", ours.socks_proxy.as_deref()).await?;
    kwrite("NoProxyFor", ours.no_proxy_for.as_deref()).await?;
    // Last, like the GNOME mode: a write cut short never enables half of it.
    kwrite("ProxyType", ours.proxy_type.as_deref()).await?;
    kde_notify().await
}

/// `port` is the one applied, `None` when it was not recorded.
async fn kde_restore(b: &KdeBackup, now: KdeBackup, port: Option<u16>) -> Result<()> {
    let target = port.map_or_else(|| b.clone(), |p| b.over(now.clone(), p));
    if now == target {
        return Ok(());
    }
    if now.proxy_type != target.proxy_type {
        kwrite(
            "ProxyType",
            Some(target.proxy_type.as_deref().unwrap_or("0")),
        )
        .await?;
    }
    let mut written = Ok(());
    for (key, now, target) in [
        ("httpProxy", now.http_proxy, target.http_proxy),
        ("httpsProxy", now.https_proxy, target.https_proxy),
        ("socksProxy", now.socks_proxy, target.socks_proxy),
        ("NoProxyFor", now.no_proxy_for, target.no_proxy_for),
    ] {
        if now != target {
            written = written.and(kwrite(key, target.as_deref()).await);
        }
    }
    written.and(kde_notify().await)
}

/// Tells running KDE apps to re-read `kioslaverc`.
async fn kde_notify() -> Result<()> {
    let conn = match zbus::Connection::session().await {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!("no session bus, KDE apps will pick the proxy up later: {e}");
            return Ok(());
        }
    };
    conn.emit_signal(
        None::<zbus::names::BusName>,
        "/KIO/Scheduler",
        "org.kde.KIO.Scheduler",
        "reparseSlaveConfiguration",
        &("",),
    )
    .await?;
    Ok(())
}

/// Shell snippet for terminals (`export http_proxy=…`).
pub fn env_snippet(port: u16) -> String {
    format!(
        "export http_proxy=http://127.0.0.1:{port}\nexport https_proxy=http://127.0.0.1:{port}\nexport all_proxy=socks5://127.0.0.1:{port}\nexport no_proxy={}\n",
        IGNORE_HOSTS.join(",")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_kioslaverc_group_only() {
        let text = "[Other]\nProxyType=9\n\n[Proxy Settings]\nProxyType=1\nhttpProxy=http://127.0.0.1 2080\nNoProxyFor=localhost\n[Next]\nsocksProxy=nope\n";
        let b = parse_kioslaverc(text);
        assert_eq!(b.proxy_type.as_deref(), Some("1"));
        assert_eq!(b.http_proxy.as_deref(), Some("http://127.0.0.1 2080"));
        assert_eq!(b.no_proxy_for.as_deref(), Some("localhost"));
        assert_eq!(b.socks_proxy, None);
    }

    #[test]
    fn state_roundtrip_and_dirty_flag() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let sp = SysProxy::new(path.clone());
        assert!(!sp.is_dirty());
        let st = State {
            proxy_backup: Some(ProxyBackup {
                port: Some(2080),
                gnome: None,
                kde: Some(KdeBackup::default()),
            }),
        };
        st.save(&path).unwrap();
        assert!(sp.is_dirty());
        assert_eq!(State::load(&path).unwrap(), st);
    }

    #[test]
    fn parses_odd_kioslaverc_files() {
        // No group at all.
        assert_eq!(
            parse_kioslaverc("ProxyType=1\nhttpProxy=x\n"),
            KdeBackup::default()
        );
        // CRLF line endings, spaces around '=', duplicate keys (last wins,
        // like KConfig) and the group appearing twice.
        let text = "[Proxy Settings]\r\nProxyType = 1\r\nProxyType=2\r\n[Other]\r\nhttpProxy=no\r\n[Proxy Settings]\r\nhttpProxy=http://h 8080\r\nsocksProxy=\r\n";
        let b = parse_kioslaverc(text);
        assert_eq!(b.proxy_type.as_deref(), Some("2"));
        assert_eq!(b.http_proxy.as_deref(), Some("http://h 8080"));
        assert_eq!(b.socks_proxy.as_deref(), Some(""));
        assert_eq!(b.https_proxy, None);
        // Values may contain '='; garbage lines are skipped; no panics on
        // unicode or a truncated header.
        let b = parse_kioslaverc(
            "[Proxy Settings]\nNoProxyFor=a=b,ç.example\njunk line\n=orphan\n[Proxy Sett",
        );
        assert_eq!(b.no_proxy_for.as_deref(), Some("a=b,ç.example"));
        assert_eq!(parse_kioslaverc(""), KdeBackup::default());
    }

    #[test]
    fn which_requires_the_exec_bit() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("kwriteconfig6");
        std::fs::write(&f, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!is_executable(&f));
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(is_executable(&f));
        assert!(!is_executable(dir.path()), "directories do not count");
        assert!(!is_executable(&dir.path().join("missing")));
    }

    fn old_gnome() -> GnomeBackup {
        GnomeBackup {
            mode: "none".into(),
            use_same_proxy: false,
            ignore_hosts: vec!["old.example".into()],
            http: ("old.http".into(), 1),
            https: ("old.https".into(), 2),
            socks: ("old.socks".into(), 3),
            http_enabled: false,
        }
    }

    #[test]
    fn gnome_value_by_value() {
        type Edit = fn(&mut GnomeBackup);
        let off = (String::new(), 0);
        // What the user changed after `apply`, and what must differ from the
        // old settings once restored.
        let rows: [(&str, Edit, Edit); 8] = [
            ("nothing", |_| {}, |_| {}),
            (
                "the HTTP proxy",
                |s| s.http = ("new.corp".into(), 8080),
                |s| {
                    s.http = ("new.corp".into(), 8080);
                    s.use_same_proxy = true;
                    s.http_enabled = true;
                },
            ),
            (
                "the HTTP proxy, back to the old one",
                |s| s.http = old_gnome().http,
                |s| {
                    s.use_same_proxy = true;
                    s.http_enabled = true;
                },
            ),
            (
                "only a port",
                |s| s.https.1 = 9999,
                |s| s.https = ("127.0.0.1".into(), 9999),
            ),
            (
                "the SOCKS proxy, cleared",
                |s| s.socks = (String::new(), 0),
                |s| s.socks = (String::new(), 0),
            ),
            (
                "an exception added",
                |s| s.ignore_hosts.push("new.example".into()),
                |s| s.ignore_hosts.push("new.example".into()),
            ),
            (
                "an exception of ours removed",
                |s| drop(s.ignore_hosts.remove(0)),
                |_| {},
            ),
            (
                "the mode",
                |s| s.mode = "auto".into(),
                |s| s.mode = "auto".into(),
            ),
        ];
        for (i, (case, edit, kept)) in rows.into_iter().enumerate() {
            for old_mode in ["none", "manual"] {
                let old = GnomeBackup {
                    mode: old_mode.into(),
                    ..old_gnome()
                };
                let mut now = GnomeBackup::applied(2080);
                edit(&mut now);
                let mut expected = old.clone();
                kept(&mut expected);
                match (old_mode, i) {
                    // Indistinguishable from a restore cut short.
                    ("manual", 2) => expected = old.clone(),
                    // The old proxies were off: they do not come on.
                    ("none", 1 | 2) => {
                        expected.mode = "manual".into();
                        (expected.https, expected.socks) = (off.clone(), off.clone());
                    }
                    ("none", 3) => {
                        expected.mode = "manual".into();
                        (expected.http, expected.socks) = (off.clone(), off.clone());
                    }
                    _ => {}
                }
                assert_eq!(old.over(now, 2080), expected, "{old_mode}, {case}");
            }
        }
    }

    #[test]
    fn kde_value_by_value() {
        type Edit = fn(&mut KdeBackup);
        let old = || KdeBackup {
            proxy_type: Some("2".into()),
            http_proxy: Some("http://old.http 1".into()),
            https_proxy: None,
            socks_proxy: Some("socks://old.socks 3".into()),
            no_proxy_for: Some("old.example".into()),
        };
        let rows: [(&str, Edit, Edit); 9] = [
            ("nothing", |_| {}, |_| {}),
            (
                "the HTTP proxy",
                |s| s.http_proxy = Some("http://new.corp:8080".into()),
                |s| {
                    s.http_proxy = Some("http://new.corp:8080".into());
                    s.proxy_type = Some("1".into());
                    s.socks_proxy = None;
                },
            ),
            (
                "the HTTP proxy, back to the old one",
                |s| s.http_proxy = Some("http://old.http:1".into()),
                |s| {
                    s.http_proxy = Some("http://old.http:1".into());
                    s.proxy_type = Some("1".into());
                    s.socks_proxy = None;
                },
            ),
            (
                "only a port",
                |s| s.https_proxy = Some("http://127.0.0.1:9999".into()),
                |s| {
                    s.https_proxy = Some("http://127.0.0.1:9999".into());
                    s.proxy_type = Some("1".into());
                    (s.http_proxy, s.socks_proxy) = (None, None);
                },
            ),
            (
                "the SOCKS proxy, cleared",
                |s| s.socks_proxy = Some(String::new()),
                |s| s.socks_proxy = Some(String::new()),
            ),
            (
                "an exception added",
                |s| s.no_proxy_for = Some("localhost, 127.0.0.0/8, ::1, new.example:81".into()),
                |s| s.no_proxy_for = Some("old.example,new.example:81".into()),
            ),
            (
                "an exception of ours removed",
                |s| s.no_proxy_for = Some("localhost".into()),
                |_| {},
            ),
            (
                "the type",
                |s| s.proxy_type = Some("0".into()),
                |s| s.proxy_type = Some("0".into()),
            ),
            // Not a change by the user: the settings page saved our values.
            (
                "the separators",
                |s| {
                    s.http_proxy = Some("http://127.0.0.1:2080".into());
                    s.https_proxy = Some("http://127.0.0.1:2080".into());
                    s.socks_proxy = Some("socks://127.0.0.1:2080".into());
                    s.no_proxy_for = Some("localhost, 127.0.0.0/8, ::1".into());
                },
                |_| {},
            ),
        ];
        for (case, edit, kept) in rows {
            let mut now = KdeBackup::applied(2080);
            edit(&mut now);
            let mut expected = old();
            kept(&mut expected);
            assert_eq!(old().over(now, 2080), expected, "{case}");
        }

        // With a proxy in use before, the others go back to what they were.
        let old = KdeBackup {
            proxy_type: Some("1".into()),
            ..old()
        };
        let mut now = KdeBackup::applied(2080);
        now.https_proxy = Some("http://new.corp:8080".into());
        let expected = KdeBackup {
            https_proxy: now.https_proxy.clone(),
            ..old.clone()
        };
        assert_eq!(old.over(now, 2080), expected);
    }

    /// `None` where the GNOME schemas are not installed.
    fn gnome_on(backend: &gio::SettingsBackend) -> Option<GnomeSettings> {
        gio::SettingsSchemaSource::default()?.lookup(GNOME_SCHEMA, true)?;
        let on = |id: &str| gio::Settings::with_backend(id, backend);
        Some(GnomeSettings {
            root: on(GNOME_SCHEMA),
            http: on(&format!("{GNOME_SCHEMA}.http")),
            https: on(&format!("{GNOME_SCHEMA}.https")),
            socks: on(&format!("{GNOME_SCHEMA}.socks")),
        })
    }

    /// Writes `to`, the mode first or last, and stops after `count` keys.
    fn gnome_cut_short(g: &GnomeSettings, to: &GnomeBackup, mode_first: bool, count: usize) {
        let mode = (&g.root, "mode", to.mode.to_variant());
        let mut writes = Vec::from(gnome_values(g, to));
        writes.insert(if mode_first { 0 } else { writes.len() }, mode);
        for (settings, key, value) in &writes[..count] {
            settings.set_value(key, value).expect("writable key");
        }
    }

    #[test]
    fn gnome_cut_anywhere_ends_alike() {
        let Some(g) = gnome_on(&gio::functions::memory_settings_backend_new()) else {
            eprintln!("org.gnome.system.proxy schema not installed; skipping");
            return;
        };
        let ours = GnomeBackup::applied(2080);
        let edits: [fn(&mut GnomeBackup); 6] = [
            |_| {},
            |s| s.http = ("new.corp".into(), 8080),
            |s| s.https = old_gnome().https,
            |s| s.socks = (String::new(), 0),
            |s| s.ignore_hosts.push("new.example".into()),
            |s| s.mode = "auto".into(),
        ];
        let empty = GnomeBackup {
            http: (String::new(), 8080),
            https: (String::new(), 0),
            socks: (String::new(), 0),
            ignore_hosts: Vec::new(),
            ..old_gnome()
        };
        for stored in [old_gnome(), empty] {
            for mode in ["none", "auto", "manual"] {
                let old = GnomeBackup {
                    mode: mode.into(),
                    ..stored.clone()
                };
                for count in 0..=10 {
                    gnome_cut_short(&g, &old, false, 10);
                    gnome_cut_short(&g, &ours, false, count);
                    gnome_restore(&g, &old, Some(2080)).unwrap();
                    assert_eq!(gnome_read(&g), old, "apply cut after {count}");
                }
                for (i, edit) in edits.iter().enumerate() {
                    let mut now = ours.clone();
                    edit(&mut now);
                    let target = old.over(now.clone(), 2080);
                    for count in 0..=10 {
                        gnome_cut_short(&g, &now, false, 10);
                        gnome_cut_short(&g, &target, true, count);
                        gnome_restore(&g, &old, Some(2080)).unwrap();
                        assert_eq!(gnome_read(&g), target, "{mode}, {i}, cut after {count}");
                    }
                }
            }
        }
    }

    #[test]
    fn locked_key_stops_no_other() {
        let dir = tempfile::tempdir().unwrap();
        let ours = GnomeBackup::applied(2080);
        let old = old_gnome();
        let file = dir.path().join("keyfile");
        let open = |locks: &str| {
            std::fs::write(dir.path().join("defaults"), "").unwrap();
            std::fs::write(dir.path().join("locks"), locks).unwrap();
            // Loads the type, whose own constructor takes no folder of locks.
            gio::functions::keyfile_settings_backend_new("/dev/null", "/", None);
            let backend = glib::Object::builder_with_type(
                glib::Type::from_name("GKeyfileSettingsBackend").expect("loaded"),
            )
            .property("filename", file.to_str().expect("UTF-8"))
            .property("root-path", "/")
            .property("defaults-dir", dir.path().to_str().expect("UTF-8"))
            .build();
            gnome_on(backend.downcast_ref().expect("a backend"))
        };
        let Some(g) = open("") else {
            eprintln!("org.gnome.system.proxy schema not installed; skipping");
            return;
        };
        gnome_write(&g, 2080).unwrap();
        assert_eq!(gnome_read(&g), ours);

        let g = open("/system/proxy/http/host\n").expect("schema");
        gnome_restore(&g, &old, Some(2080)).unwrap();
        // A lock also hides what the user's file holds.
        let locked = g.http.string("host").to_string();
        assert_ne!(locked, old.http.0);
        let expected = GnomeBackup {
            http: (locked, old.http.1),
            ..old
        };
        assert_eq!(gnome_read(&g), expected);
    }

    fn corrupt_files(dir: &Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with("state.json.corrupt-"))
            .collect()
    }

    #[tokio::test]
    async fn corrupt_state_is_dirty_then_quarantined_by_restore() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        std::fs::write(&path, b"{\"proxy_backup\": {\"gno").unwrap();
        let sp = SysProxy::new(path.clone());
        assert!(State::load(&path).is_err());
        assert!(sp.is_dirty(), "unknown state must be looked at");
        // Nothing known to restore, but the broken file no longer blocks.
        sp.restore().await.unwrap();
        assert!(!path.exists());
        assert_eq!(corrupt_files(dir.path()).len(), 1);
        assert!(!sp.is_dirty());
        assert_eq!(State::load_or_quarantine(&path).unwrap(), State::default());
    }

    #[test]
    fn quarantine_keeps_good_state_and_moves_bad_one() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        assert_eq!(State::load_or_quarantine(&path).unwrap(), State::default());
        let st = State {
            proxy_backup: Some(ProxyBackup::default()),
        };
        st.save(&path).unwrap();
        assert_eq!(State::load_or_quarantine(&path).unwrap(), st);
        assert!(corrupt_files(dir.path()).is_empty());
        for junk in [
            &b""[..],
            b"null",
            b"[]",
            b"\xff\xfe",
            b"{\"proxy_backup\": 5}",
        ] {
            std::fs::write(&path, junk).unwrap();
            assert_eq!(State::load_or_quarantine(&path).unwrap(), State::default());
            assert!(!path.exists());
        }
        assert!(!corrupt_files(dir.path()).is_empty());
    }

    #[test]
    fn env_snippet_mentions_port() {
        let s = env_snippet(2080);
        assert!(s.contains("http://127.0.0.1:2080"));
        assert!(s.contains("socks5://127.0.0.1:2080"));
    }
}
