//! Downloads, verifies and updates the Xray-core binary and geo files.
//! See docs/PLANO.md §3.3.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use futures_util::StreamExt;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;

use crate::error::{Error, Result};
use crate::supervisor::Supervisor;

const RELEASES_API: &str = "https://api.github.com/repos/XTLS/Xray-core/releases";
const GEO_BASE: &str = "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download";
const GEO_FILES: [&str; 2] = ["geoip.dat", "geosite.dat"];
const GEO_STAMP: &str = "geo-updated";
/// Touched when a geo update fails; postpones the next attempt.
const GEO_RETRY_STAMP: &str = "geo-retry";
/// After a failed geo update, wait this long before trying again.
pub const GEO_RETRY_INTERVAL: Duration = Duration::from_secs(3600);
/// Largest release archive and geo file accepted; both are below 30 MB today.
const MAX_ARCHIVE_SIZE: u64 = 256 * 1024 * 1024;
const MAX_GEO_SIZE: u64 = 128 * 1024 * 1024;
/// Files a core installation consists of (besides `VERSION`).
const CORE_FILES: [&str; 3] = ["xray", "geoip.dat", "geosite.dat"];
/// Minimum time between two download progress reports.
const PROGRESS_INTERVAL: Duration = Duration::from_millis(100);
/// Temporary files older than this are leftovers of a crashed install.
const STALE_TEMP_AGE: Duration = Duration::from_secs(3600);
const CORE_STAMP: &str = "core-checked";
/// Touched when the check or download of a core fails.
const CORE_RETRY_STAMP: &str = "core-retry";
/// After a failed core check or download, wait this long before trying again.
pub const CORE_RETRY_INTERVAL: Duration = Duration::from_secs(3600);
/// Subdirectory where a new core waits, as `xray` and `VERSION`, until a
/// connection adopts it.
const NEXT_DIR: &str = "next";
/// Version of the last core that refused a configuration the installed one
/// accepts.
const REFUSED_FILE: &str = "refused";
/// Longest test of a new core: reading it and the geo files from a cold, slow
/// disk takes seconds, and a core that hangs must not block connecting.
const TEST_LIMIT: Duration = Duration::from_secs(20);
/// The core release list is consulted at most once per this interval.
pub const CORE_UPDATE_INTERVAL: Duration = Duration::from_secs(24 * 3600);
/// Connection setup limit for every request: networks that silently drop
/// GitHub traffic must not leave "Connecting…" hanging forever.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum silence between two reads of a response body (large downloads
/// have no total limit, only this one).
const READ_TIMEOUT: Duration = Duration::from_secs(30);
/// Total limit for small requests (release list, checksums).
const API_TIMEOUT: Duration = Duration::from_secs(20);

/// Geo files are refreshed at most once per this interval.
pub const GEO_UPDATE_INTERVAL: Duration = Duration::from_secs(24 * 3600);

/// Progress of a download/installation, for the UI.
#[derive(Debug, Clone, PartialEq)]
pub enum Progress {
    /// Looking up the latest release.
    Resolving,
    /// Bytes downloaded so far and total when known.
    Downloading {
        received: u64,
        total: Option<u64>,
    },
    Verifying,
    Extracting,
    Done {
        version: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub version: String,
    pub zip_url: String,
    pub dgst_url: String,
}

#[derive(Debug, Deserialize)]
struct ApiRelease {
    tag_name: String,
    assets: Vec<ApiAsset>,
}

#[derive(Debug, Deserialize)]
struct ApiAsset {
    name: String,
    browser_download_url: String,
}

/// First Xray release whose `tun` inbound assigns addresses and installs
/// system routes on Linux by itself (`gateway`, `autoSystemRoutingTable`).
/// Older cores only create the interface, so tunnel mode silently carries
/// no traffic with them.
pub const MIN_TUN_ROUTING_VERSION: (u32, u32, u32) = (26, 7, 11);

/// Parses a tag such as `v26.7.11` (or `v26.7.11-rc1`) into `(26, 7, 11)`.
/// Any pre-release/build suffix is ignored here; see [`compare_versions`]
/// for an ordering that takes it into account.
pub fn parse_version(tag: &str) -> Option<(u32, u32, u32)> {
    parse_full_version(tag).map(|(v, _)| v)
}

/// `(major, minor, patch)` and the pre-release suffix.
type FullVersion<'a> = ((u32, u32, u32), Option<&'a str>);

/// `(major, minor, patch)` plus the pre-release suffix, if any
/// (`v26.7.11-rc1` → `((26, 7, 11), Some("rc1"))`). Build metadata after
/// `+` is dropped.
fn parse_full_version(tag: &str) -> Option<FullVersion<'_>> {
    let s = tag.trim();
    let s = s.strip_prefix('v').unwrap_or(s);
    let s = s.split_once('+').map_or(s, |(v, _)| v);
    let (core, pre) = match s.split_once('-') {
        Some((c, p)) => (c, Some(p).filter(|p| !p.is_empty())),
        None => (s, None),
    };
    let mut it = core.split('.');
    let a = it.next()?.parse().ok()?;
    let b = it.next()?.parse().ok()?;
    let c = it.next()?.parse().ok()?;
    Some(((a, b, c), pre))
}

/// Orders two pre-release suffixes: dot-separated identifiers, each split
/// into alternating letter/digit runs so that `rc10 > rc9` and `beta > alpha`.
fn compare_pre(a: &str, b: &str) -> std::cmp::Ordering {
    fn runs(s: &str) -> Vec<&str> {
        let mut out = Vec::new();
        for ident in s.split(['.', '-']).filter(|i| !i.is_empty()) {
            let mut start = 0;
            let mut prev_digit = None;
            for (i, ch) in ident.char_indices() {
                let digit = ch.is_ascii_digit();
                if prev_digit.is_some_and(|p| p != digit) {
                    out.push(&ident[start..i]);
                    start = i;
                }
                prev_digit = Some(digit);
            }
            out.push(&ident[start..]);
        }
        out
    }
    let (ra, rb) = (runs(a), runs(b));
    for (x, y) in ra.iter().zip(&rb) {
        let ord = match (x.parse::<u64>(), y.parse::<u64>()) {
            (Ok(m), Ok(n)) => m.cmp(&n),
            // Numeric identifiers sort below alphanumeric ones (semver).
            (Ok(_), Err(_)) => std::cmp::Ordering::Less,
            (Err(_), Ok(_)) => std::cmp::Ordering::Greater,
            (Err(_), Err(_)) => x.cmp(y),
        };
        if ord.is_ne() {
            return ord;
        }
    }
    ra.len().cmp(&rb.len())
}

/// Compares two version tags; `None` if either cannot be read. A
/// pre-release sorts below the plain version (`v26.7.11-rc1 < v26.7.11`).
pub fn compare_versions(a: &str, b: &str) -> Option<std::cmp::Ordering> {
    let (va, pa) = parse_full_version(a)?;
    let (vb, pb) = parse_full_version(b)?;
    Some(va.cmp(&vb).then_with(|| match (pa, pb) {
        (None, None) => std::cmp::Ordering::Equal,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (Some(_), None) => std::cmp::Ordering::Less,
        (Some(x), Some(y)) => compare_pre(x, y),
    }))
}

/// `true` if `release` should replace `installed`: never downgrade, and
/// replace anything whose version cannot be read.
fn is_upgrade(release: &str, installed: Option<&str>) -> bool {
    let Some(old) = installed.filter(|o| parse_full_version(o).is_some()) else {
        return true;
    };
    compare_versions(release, old).is_some_and(|o| o.is_gt())
}

/// `true` when this core version can set up tunnel routing on its own. A
/// pre-release of the minimum version does not count.
pub fn supports_tun_routing(tag: &str) -> bool {
    parse_full_version(tag).is_some_and(|(v, pre)| {
        v > MIN_TUN_ROUTING_VERSION || (v == MIN_TUN_ROUTING_VERSION && pre.is_none())
    })
}

/// Name of the Xray asset for the running machine.
///
/// # Errors
///
/// [`Error::NoAssetForArch`] on a machine Xray publishes no build for.
pub fn asset_name() -> Result<&'static str> {
    match std::env::consts::ARCH {
        "x86_64" => Ok("Xray-linux-64.zip"),
        "aarch64" => Ok("Xray-linux-arm64-v8a.zip"),
        other => Err(Error::NoAssetForArch(other.to_owned())),
    }
}

/// What became of a core waiting in the staging directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Adoption {
    /// It is the installed core now.
    Adopted(String),
    /// It refused the configuration and was dropped; the installed core stays.
    Refused { version: String, output: String },
}

/// Manages the core installation directory (`~/.local/share/obscure/core`).
#[derive(Debug, Clone)]
pub struct CoreManager {
    dir: PathBuf,
    client: reqwest::Client,
    releases_api: String,
    geo_base: String,
    api_timeout: Duration,
    test_limit: Duration,
}

impl CoreManager {
    /// # Panics
    ///
    /// If the TLS backend cannot be initialized.
    pub fn new(dir: PathBuf, user_agent: &str) -> Self {
        crate::init_crypto();
        let client = reqwest::Client::builder()
            .user_agent(user_agent)
            .connect_timeout(CONNECT_TIMEOUT)
            .read_timeout(READ_TIMEOUT)
            .build()
            .expect("reqwest client");
        Self {
            dir,
            client,
            releases_api: RELEASES_API.to_owned(),
            geo_base: GEO_BASE.to_owned(),
            api_timeout: API_TIMEOUT,
            test_limit: TEST_LIMIT,
        }
    }

    /// Points release lookups at another API (tests use a local server).
    #[doc(hidden)]
    pub fn with_releases_api(mut self, url: &str, timeout: Duration) -> Self {
        self.releases_api = url.trim_end_matches('/').to_owned();
        self.api_timeout = timeout;
        self
    }

    /// Points geo downloads at another base URL (tests use a local server).
    #[doc(hidden)]
    pub fn with_geo_base(mut self, url: &str) -> Self {
        self.geo_base = url.trim_end_matches('/').to_owned();
        self
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn xray_path(&self) -> PathBuf {
        self.dir.join("xray")
    }

    pub fn is_installed(&self) -> bool {
        self.xray_path().is_file() && self.missing_geo().is_empty()
    }

    fn missing_geo(&self) -> Vec<&'static str> {
        GEO_FILES
            .into_iter()
            .filter(|f| !self.dir.join(f).is_file())
            .collect()
    }

    /// Installed version tag (e.g. `v26.3.27`), if any.
    pub fn installed_version(&self) -> Option<String> {
        read_version(&self.dir.join("VERSION"))
    }

    /// Resolves the newest release, pre-releases included.
    ///
    /// # Errors
    ///
    /// [`Error::Http`] when the release list cannot be read, [`Error::NoAssetForArch`]
    /// when no release carries a build for this machine.
    pub async fn latest_release(&self) -> Result<Release> {
        let asset = asset_name()?;
        let url = format!("{}?per_page=10", self.releases_api);
        let releases: Vec<ApiRelease> = self
            .client
            .get(&url)
            .timeout(self.api_timeout)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let release = releases
            .into_iter()
            .find(|r| r.assets.iter().any(|a| a.name == asset))
            .ok_or_else(|| Error::NoAssetForArch(asset.to_owned()))?;
        let find = |name: &str| {
            release
                .assets
                .iter()
                .find(|a| a.name == name)
                .map(|a| a.browser_download_url.clone())
                .ok_or_else(|| Error::NoAssetForArch(name.to_owned()))
        };
        Ok(Release {
            version: release.tag_name.clone(),
            zip_url: find(asset)?,
            dgst_url: find(&format!("{asset}.dgst"))?,
        })
    }

    /// Downloads, verifies and installs `release`, reporting progress.
    ///
    /// `progress` is called from the async task that runs the download, so
    /// it must not block: post to an unbounded channel or similar (the app
    /// uses `async_channel::unbounded` + `send_blocking`, which never waits
    /// on an unbounded channel). Download progress is throttled to about
    /// ten calls per second.
    ///
    /// The archive is streamed to a uniquely named temporary file, verified,
    /// and then every file is extracted and synced to disk before any of
    /// them replaces the installed one; `VERSION` is written last,
    /// atomically. Geo files already present are kept: they are refreshed
    /// daily and newer than those of the archive. Temporary files are removed
    /// on every failure path.
    ///
    /// # Errors
    ///
    /// On a failed download, a missing or different digest, a broken archive or a
    /// failed write. The previous installation stays in place.
    pub async fn install(&self, release: &Release, progress: impl FnMut(Progress)) -> Result<()> {
        let mut missing = self.missing_geo();
        missing.insert(0, "xray");
        self.fetch(release, &self.dir, missing, progress).await
    }

    /// Downloads and verifies `release` and puts `files` of it, then
    /// `VERSION`, in `dir`.
    async fn fetch(
        &self,
        release: &Release,
        dir: &Path,
        files: Vec<&'static str>,
        mut progress: impl FnMut(Progress),
    ) -> Result<()> {
        create_private_dir(dir)?;
        remove_legacy_temps(dir);

        // Digest first: small, and lets us fail early if malformed.
        let dgst = self.small_text(&release.dgst_url).await?;
        let expected =
            parse_sha256(&dgst).ok_or_else(|| Error::MalformedDigest(release.version.clone()))?;

        // Removed when `zip` is dropped: on error, cancellation or success.
        let (zip, file) = TempFile::create(dir, "download.zip.part", 0o600)?;
        let actual = self
            .download(
                &release.zip_url,
                MAX_ARCHIVE_SIZE,
                &zip,
                file,
                |received, total| progress(Progress::Downloading { received, total }),
            )
            .await?;
        progress(Progress::Verifying);
        if actual != expected {
            return Err(Error::Checksum {
                file: release.zip_url.clone(),
                expected,
                actual,
            });
        }

        progress(Progress::Extracting);
        let target = dir.to_path_buf();
        let zip_for_extract = zip.path().to_path_buf();
        tokio::task::spawn_blocking(move || {
            extract(&zip_for_extract, &target, &files, MAX_ENTRY_SIZE)
        })
        .await
        .map_err(|e| Error::io(zip.path(), std::io::Error::other(e)))??;
        drop(zip);

        // Last: only a complete installation gets a version.
        crate::paths::write_private(
            &dir.join("VERSION"),
            format!("{}\n", release.version).as_bytes(),
        )?;

        // Exec of a just-written binary can fail with ETXTBSY for a moment
        // if another thread forked while the write descriptor was open (the
        // child holds it until its own exec). Wait it out here so whoever
        // spawns the core next does not trip over it.
        wait_until_executable(&dir.join("xray")).await;

        progress(Progress::Done {
            version: release.version.clone(),
        });
        Ok(())
    }

    async fn small_text(&self, url: &str) -> Result<String> {
        Ok(self
            .client
            .get(url)
            .timeout(self.api_timeout)
            .send()
            .await?
            .error_for_status()?
            .text()
            .await?)
    }

    /// Streams `url` into `file`, the open descriptor of `tmp`, synced, and
    /// returns its SHA-256. `progress` gets the bytes so far and the total.
    async fn download(
        &self,
        url: &str,
        max: u64,
        tmp: &TempFile,
        file: std::fs::File,
        mut progress: impl FnMut(u64, Option<u64>),
    ) -> Result<String> {
        let resp = self.client.get(url).send().await?.error_for_status()?;
        let total = resp.content_length();
        let mut received = 0u64;
        progress(received, total);
        let mut out =
            tokio::io::BufWriter::with_capacity(256 * 1024, tokio::fs::File::from_std(file));
        let mut hasher = Sha256::new();
        let mut stream = resp.bytes_stream();
        let mut last_report = std::time::Instant::now();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk?;
            received += chunk.len() as u64;
            if received > max {
                return Err(Error::TooLarge {
                    file: url.to_owned(),
                    max,
                });
            }
            hasher.update(&chunk);
            out.write_all(&chunk)
                .await
                .map_err(|e| Error::io(tmp.path(), e))?;
            if last_report.elapsed() >= PROGRESS_INTERVAL {
                last_report = std::time::Instant::now();
                progress(received, total);
            }
        }
        progress(received, total);
        out.flush().await.map_err(|e| Error::io(tmp.path(), e))?;
        out.into_inner()
            .sync_all()
            .await
            .map_err(|e| Error::io(tmp.path(), e))?;
        Ok(hex::encode(hasher.finalize()))
    }

    /// `true` if the release list was not consulted in the last day and no
    /// attempt failed in the last [`CORE_RETRY_INTERVAL`].
    pub fn core_needs_check(&self) -> bool {
        stamp_older_than(&self.dir.join(CORE_STAMP), CORE_UPDATE_INTERVAL)
            && stamp_older_than(&self.dir.join(CORE_RETRY_STAMP), CORE_RETRY_INTERVAL)
    }

    fn touch(&self, stamp: &str) {
        let _ = std::fs::write(self.dir.join(stamp), b"");
    }

    /// Installs the newest core if none is installed, or the geo files that an
    /// installed one lacks. Returns the version in use.
    ///
    /// # Errors
    ///
    /// As [`CoreManager::latest_release`] and [`CoreManager::install`];
    /// [`Error::GeoMissing`] when only geo files are missing and cannot be
    /// downloaded.
    pub async fn ensure_installed(&self, mut progress: impl FnMut(Progress)) -> Result<String> {
        if self.xray_path().is_file()
            && let Some(version) = self.installed_version()
        {
            self.make_private();
            for file in self.missing_geo() {
                progress(Progress::Resolving);
                self.fetch_geo(file).await.map_err(|e| Error::GeoMissing {
                    file,
                    source: Box::new(e),
                })?;
            }
            return Ok(version);
        }
        progress(Progress::Resolving);
        let release = self.latest_release().await?;
        self.install(&release, progress).await?;
        self.touch(CORE_STAMP);
        Ok(release.version)
    }

    /// Closes the core to other accounts: once granted its capabilities, it
    /// would give them to whoever can run it.
    fn make_private(&self) {
        use std::os::unix::fs::PermissionsExt;
        for path in [self.dir.clone(), self.xray_path()] {
            if let Err(e) = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
            {
                tracing::warn!("cannot restrict {}: {e}", path.display());
            }
        }
    }

    fn next_dir(&self) -> PathBuf {
        self.dir.join(NEXT_DIR)
    }

    /// `None` while another download or adoption holds the lock, in this
    /// process or another.
    fn lock_next(&self) -> Result<Option<StagingLock>> {
        let next = self.next_dir();
        create_private_dir(&next)?;
        let dir = std::fs::File::open(&next).map_err(|e| Error::io(&next, e))?;
        match dir.try_lock() {
            Ok(()) => Ok(Some(StagingLock(dir))),
            Err(std::fs::TryLockError::WouldBlock) => Ok(None),
            Err(std::fs::TryLockError::Error(e)) => Err(Error::io(&next, e)),
        }
    }

    /// Version of the complete core waiting to be adopted.
    fn staged_version(&self) -> Option<String> {
        let next = self.next_dir();
        read_version(&next.join("VERSION")).filter(|_| next.join("xray").is_file())
    }

    fn refused_version(&self) -> Option<String> {
        read_version(&self.dir.join(REFUSED_FILE))
    }

    /// `VERSION` goes first: without it the staged core does not count.
    fn drop_staged(&self) {
        let _ = std::fs::remove_file(self.next_dir().join("VERSION"));
        let _ = std::fs::remove_file(self.next_dir().join("xray"));
    }

    /// Looks for a newer release, at most once a day, and leaves it ready for
    /// [`CoreManager::adopt_upgrade`]. The installed core is not touched, so
    /// this runs beside a connection. Xray publishes its regular releases as
    /// pre-releases and only rarely promotes a stable tag, so "newer" includes
    /// pre-releases. Returns the version downloaded, if any.
    ///
    /// # Errors
    ///
    /// As [`CoreManager::latest_release`] and [`CoreManager::install`]; the next
    /// attempt is postponed by [`CORE_RETRY_INTERVAL`].
    pub async fn prepare_upgrade(&self) -> Result<Option<String>> {
        if !self.core_needs_check() {
            return Ok(None);
        }
        let Some(_lock) = self.lock_next()? else {
            return Ok(None);
        };
        let result = match self.latest_release().await {
            Ok(release) if self.refused_version().as_ref() == Some(&release.version) => Ok(None),
            Ok(release) => self.stage(&release, |_| {}).await,
            Err(e) => Err(e),
        };
        self.touch(if result.is_ok() {
            CORE_STAMP
        } else {
            CORE_RETRY_STAMP
        });
        result
    }

    /// Downloads `release` to the staging directory unless it is there or is no
    /// upgrade. The caller holds the lock.
    async fn stage(
        &self,
        release: &Release,
        progress: impl FnMut(Progress),
    ) -> Result<Option<String>> {
        if self.staged_version().as_ref() == Some(&release.version)
            || !is_upgrade(&release.version, self.installed_version().as_deref())
        {
            return Ok(None);
        }
        self.drop_staged();
        self.fetch(release, &self.next_dir(), vec!["xray"], progress)
            .await?;
        Ok(Some(release.version.clone()))
    }

    /// Replaces the installed core with the one [`CoreManager::prepare_upgrade`]
    /// left ready, if it accepts `config`. When both cores refuse `config` the
    /// configuration is at fault, and the new core keeps waiting. Returns `None`
    /// when nothing was decided. Call it while no core of ours is starting.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] on a failed write, [`Error::CoreExited`] or
    /// [`Error::StartTimeout`] when the test itself did not finish. A core that
    /// works stays installed, and an untested one keeps waiting.
    pub async fn adopt_upgrade(&self, config: &Path) -> Result<Option<Adoption>> {
        if !self.next_dir().join("VERSION").is_file() {
            return Ok(None);
        }
        let Some(_lock) = self.lock_next()? else {
            return Ok(None);
        };
        self.adopt_staged(config).await
    }

    fn core_at(&self, xray: PathBuf) -> Supervisor {
        Supervisor::new(xray, self.dir.clone())
    }

    /// [`CoreManager::adopt_upgrade`] for a caller that holds the lock.
    async fn adopt_staged(&self, config: &Path) -> Result<Option<Adoption>> {
        let next = self.next_dir();
        let staged_xray = next.join("xray");
        let Some(version) = read_version(&next.join("VERSION")) else {
            return Ok(None);
        };
        // Without its binary: an adoption was cut short between the renames.
        if staged_xray.is_file() {
            if !is_upgrade(&version, self.installed_version().as_deref()) {
                self.drop_staged();
                return Ok(None);
            }
            let test = self.core_at(staged_xray.clone());
            let tested = tokio::time::timeout(self.test_limit, test.test_config(config))
                .await
                .unwrap_or_else(|_| Err(Error::StartTimeout(format!("test of {version}"))));
            match tested {
                Ok(()) => {}
                Err(Error::ConfigRejected(output)) => {
                    let installed = self.core_at(self.xray_path());
                    let accepted =
                        tokio::time::timeout(self.test_limit, installed.test_config(config)).await;
                    if !matches!(accepted, Ok(Ok(()))) {
                        return Ok(None);
                    }
                    crate::paths::write_private(&self.dir.join(REFUSED_FILE), version.as_bytes())?;
                    self.drop_staged();
                    return Ok(Some(Adoption::Refused { version, output }));
                }
                Err(e) => return Err(e),
            }
            std::fs::rename(&staged_xray, self.xray_path())
                .map_err(|e| Error::io(self.xray_path(), e))?;
        }
        let installed = self.dir.join("VERSION");
        std::fs::rename(next.join("VERSION"), &installed).map_err(|e| Error::io(&installed, e))?;
        sync_dir(&self.dir);
        Ok(Some(Adoption::Adopted(version)))
    }

    /// Makes sure the installed core can do tunnel routing, upgrading it to
    /// the newest release (pre-releases included, since the feature is not in
    /// a stable release yet) when it is too old. Returns the version in use and
    /// whether the binary was replaced. A version refused before is tried again:
    /// the refusal may be about another configuration, and the installed core
    /// cannot serve this one. Call it after [`CoreManager::ensure_installed`].
    ///
    /// # Errors
    ///
    /// As [`CoreManager::latest_release`] and [`CoreManager::install`];
    /// [`Error::Tun`] when the newest release is still too old and
    /// [`Error::ConfigRejected`] when it does not take `config`.
    pub async fn ensure_tun_capable(
        &self,
        config: &Path,
        mut progress: impl FnMut(Progress),
    ) -> Result<(String, bool)> {
        let capable = || self.installed_version().filter(|v| supports_tun_routing(v));
        if let Some(version) = capable() {
            return Ok((version, false));
        }
        progress(Progress::Resolving);
        // A background download may be about to deliver it.
        let _lock = loop {
            if let Some(lock) = self.lock_next()? {
                break lock;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        };
        let release = self.latest_release().await?;
        if !supports_tun_routing(&release.version) {
            return Err(Error::Tun(format!(
                "newest core {} does not support tunnel routing yet",
                release.version
            )));
        }
        self.stage(&release, progress).await?;
        let refusal = match self.adopt_staged(config).await? {
            Some(Adoption::Refused { output, .. }) => output,
            _ => format!("core {} refused the configuration", release.version),
        };
        capable()
            .map(|version| (version, true))
            .ok_or(Error::ConfigRejected(refusal))
    }
}

impl CoreManager {
    /// `true` if the geo files were never refreshed or are older than
    /// [`GEO_UPDATE_INTERVAL`], and no failed attempt happened in the last
    /// [`GEO_RETRY_INTERVAL`] (so an unreachable server is not hit on
    /// every connection).
    pub fn geo_needs_update(&self) -> bool {
        stamp_older_than(&self.dir.join(GEO_STAMP), GEO_UPDATE_INTERVAL)
            && stamp_older_than(&self.dir.join(GEO_RETRY_STAMP), GEO_RETRY_INTERVAL)
    }

    /// Downloads `geoip.dat` and `geosite.dat` from Loyalsoldier's daily
    /// releases, verifying each against its `.sha256sum`. Files are swapped
    /// in atomically; on any failure the previous files stay in place and
    /// the next attempt is postponed by [`GEO_RETRY_INTERVAL`].
    ///
    /// # Errors
    ///
    /// On a failed download, a malformed or different digest or a failed write.
    pub async fn update_geo(&self) -> Result<()> {
        let result = self.fetch_all_geo().await;
        let retry = self.dir.join(GEO_RETRY_STAMP);
        match &result {
            Ok(()) => {
                let _ = std::fs::remove_file(&retry);
            }
            Err(_) => {
                let _ = create_private_dir(&self.dir);
                let _ = std::fs::write(&retry, b"");
            }
        }
        result
    }

    async fn fetch_all_geo(&self) -> Result<()> {
        for name in GEO_FILES {
            self.fetch_geo(name).await?;
        }
        let stamp = self.dir.join(GEO_STAMP);
        std::fs::write(&stamp, b"").map_err(|e| Error::io(&stamp, e))
    }

    async fn fetch_geo(&self, name: &'static str) -> Result<()> {
        remove_legacy_temps(&self.dir);
        create_private_dir(&self.dir)?;
        let url = format!("{}/{name}", self.geo_base);
        let sum = self.small_text(&format!("{url}.sha256sum")).await?;
        let expected =
            parse_sha256sum_line(&sum).ok_or_else(|| Error::MalformedDigest(name.to_owned()))?;
        let (tmp, file) = TempFile::create(&self.dir, name, 0o644)?;
        let actual = self
            .download(&url, MAX_GEO_SIZE, &tmp, file, |_, _| {})
            .await?;
        if actual != expected {
            return Err(Error::Checksum {
                file: name.to_owned(),
                expected,
                actual,
            });
        }
        tmp.persist(&self.dir.join(name))?;
        sync_dir(&self.dir);
        Ok(())
    }
}

fn read_version(file: &Path) -> Option<String> {
    std::fs::read_to_string(file)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn stamp_older_than(stamp: &Path, interval: Duration) -> bool {
    match std::fs::metadata(stamp).and_then(|m| m.modified()) {
        Ok(modified) => SystemTime::now()
            .duration_since(modified)
            .map(|age| age >= interval)
            .unwrap_or(true),
        Err(_) => true,
    }
}

/// Parses `<hex>  <filename>` (sha256sum format) and returns the hex digest.
pub fn parse_sha256sum_line(text: &str) -> Option<String> {
    let hex = text.split_whitespace().next()?.to_ascii_lowercase();
    (hex.len() == 64 && hex.chars().all(|c| c.is_ascii_hexdigit())).then_some(hex)
}

/// A temporary file in the installation directory, removed on drop unless
/// [`TempFile::persist`] moved it into place. Names are unique per process
/// and call (`.{name}.{pid}.{n}.tmp`), so concurrent installs never write
/// to the same file.
struct TempFile {
    path: PathBuf,
    armed: bool,
}

impl TempFile {
    fn create(dir: &Path, name: &str, mode: u32) -> Result<(Self, std::fs::File)> {
        use std::os::unix::fs::OpenOptionsExt;
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        loop {
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = dir.join(format!(".{name}.{}.{n}.tmp", std::process::id()));
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(mode)
                .open(&path)
            {
                Ok(f) => return Ok((Self { path, armed: true }, f)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(Error::io(&path, e)),
            }
        }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    /// Renames the file over `dest`; it is no longer removed on drop.
    fn persist(mut self, dest: &Path) -> Result<()> {
        std::fs::rename(&self.path, dest).map_err(|e| Error::io(dest, e))?;
        self.armed = false;
        Ok(())
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Syncs a directory so that renames inside it survive a crash. Failure
/// is not worth an error: the files themselves are already in place.
fn sync_dir(dir: &Path) {
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
}

/// Lock of the staging directory. Unlocked by hand: closing the descriptor
/// is not enough while a child forked meanwhile still holds a copy of it.
struct StagingLock(std::fs::File);

impl Drop for StagingLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

fn create_private_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| Error::io(dir, e))
}

/// Removes temporary files left by older versions (fixed names) or by a
/// crashed install of this one. Only our own naming patterns are touched.
fn remove_legacy_temps(dir: &Path) {
    let _ = std::fs::remove_file(dir.join("download.zip.part"));
    for name in CORE_FILES {
        let _ = std::fs::remove_file(dir.join(format!("{name}.tmp")));
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let pid = std::process::id().to_string();
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(n) = file_name.to_str() else {
            continue;
        };
        let ours = CORE_FILES
            .iter()
            .chain(std::iter::once(&"download.zip.part"))
            .any(|f| n.starts_with(&format!(".{f}.")));
        // Never remove temp files of a live install in this process.
        let this_process = n.split('.').nth(n.split('.').count().saturating_sub(3)) == Some(&pid);
        if ours && n.ends_with(".tmp") && !this_process {
            let stale = entry
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| SystemTime::now().duration_since(t).ok())
                .is_some_and(|age| age > STALE_TEMP_AGE);
            if stale {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
}

/// Retries running `xray version` while exec fails with ETXTBSY (errno 26),
/// for up to about a second. Any other outcome ends the wait.
async fn wait_until_executable(xray: &Path) {
    const ETXTBSY: i32 = 26;
    for _ in 0..50 {
        let out = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::process::Command::new(xray)
                .arg("version")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .kill_on_drop(true)
                .status(),
        )
        .await;
        match out {
            Ok(Err(e)) if e.raw_os_error() == Some(ETXTBSY) => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Ok(Err(e)) => {
                tracing::warn!("installed core cannot be executed: {e}");
                return;
            }
            _ => return,
        }
    }
}

/// Largest archive entry we accept. Xray is ~30 MB and the geo files are
/// below 20 MB; anything far larger is not a real release.
const MAX_ENTRY_SIZE: u64 = 512 * 1024 * 1024;

/// Extracts `files` from the archive into `dir`. Every file is first written
/// to a temporary file and synced; only when all are on disk are they renamed
/// into place, so a missing or broken entry leaves the previous installation
/// untouched. Only these exact names are read, so other entries (`../x`,
/// absolute paths) are never written anywhere.
fn extract(zip_path: &Path, dir: &Path, files: &[&'static str], max_entry: u64) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let file = std::fs::File::open(zip_path).map_err(|e| Error::io(zip_path, e))?;
    let mut archive = zip::ZipArchive::new(file)?;
    let mut staged = Vec::with_capacity(files.len());
    for name in files {
        let entry = archive.by_name(name)?;
        let mode = if *name == "xray" { 0o700 } else { 0o644 };
        let (tmp, out) = TempFile::create(dir, name, mode)?;
        let mut writer = std::io::BufWriter::new(out);
        // The declared size may lie: cap what is actually decompressed.
        let copied = std::io::copy(&mut entry.take(max_entry + 1), &mut writer)
            .map_err(|e| Error::io(tmp.path(), e))?;
        if copied > max_entry {
            return Err(Error::TooLarge {
                file: (*name).to_owned(),
                max: max_entry,
            });
        }
        let out = writer
            .into_inner()
            .map_err(|e| Error::io(tmp.path(), e.into_error()))?;
        if *name == "xray" {
            // Explicit, so a restrictive umask cannot drop the exec bit.
            out.set_permissions(std::fs::Permissions::from_mode(0o700))
                .map_err(|e| Error::io(tmp.path(), e))?;
        }
        out.sync_all().map_err(|e| Error::io(tmp.path(), e))?;
        drop(out);
        staged.push((tmp, dir.join(name)));
    }
    for (tmp, dest) in staged {
        tmp.persist(&dest)?;
    }
    sync_dir(dir);
    Ok(())
}

/// Extracts the SHA-256 hex digest from a Xray `.dgst` file.
pub fn parse_sha256(dgst: &str) -> Option<String> {
    dgst.lines().find_map(|line| {
        let (key, value) = line.split_once('=')?;
        if key.trim().eq_ignore_ascii_case("SHA2-256") || key.trim().eq_ignore_ascii_case("SHA256")
        {
            let v = value.trim().to_ascii_lowercase();
            (v.len() == 64 && v.chars().all(|c| c.is_ascii_hexdigit())).then_some(v)
        } else {
            None
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    #[test]
    fn parses_dgst() {
        let dgst = "MD5= ee4e\nSHA1= b55b\nSHA2-256= 23CD9AF937744D97776EE35ECAD4972CF4B2109D1E0FE6BE9930467608F7C8AE\nSHA2-512= e8bc\n";
        assert_eq!(
            parse_sha256(dgst).unwrap(),
            "23cd9af937744d97776ee35ecad4972cf4b2109d1e0fe6be9930467608f7c8ae"
        );
        assert_eq!(parse_sha256("SHA2-256= nothex"), None);
        assert_eq!(parse_sha256(""), None);
    }

    #[test]
    fn sha256sum_line() {
        assert_eq!(
            parse_sha256sum_line(
                "23CD9AF937744D97776EE35ECAD4972CF4B2109D1E0FE6BE9930467608F7C8AE  geoip.dat\n"
            )
            .unwrap(),
            "23cd9af937744d97776ee35ecad4972cf4b2109d1e0fe6be9930467608f7c8ae"
        );
        assert_eq!(parse_sha256sum_line("zz  x"), None);
    }

    #[test]
    fn core_stamp_controls_check() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = CoreManager::new(dir.path().to_path_buf(), "test");
        assert!(mgr.core_needs_check());
        mgr.touch(CORE_STAMP);
        assert!(!mgr.core_needs_check());
    }

    #[test]
    fn geo_stamp_controls_update() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = CoreManager::new(dir.path().to_path_buf(), "test");
        assert!(mgr.geo_needs_update());
        std::fs::write(dir.path().join(GEO_STAMP), b"").unwrap();
        assert!(!mgr.geo_needs_update());
    }

    #[test]
    fn version_parsing_and_tun_support() {
        assert_eq!(parse_version("v26.7.11"), Some((26, 7, 11)));
        assert_eq!(parse_version("26.3.27\n"), Some((26, 3, 27)));
        assert_eq!(parse_version("garbage"), None);
        assert!(!supports_tun_routing("v26.3.27"));
        assert!(!supports_tun_routing("v26.6.27"));
        assert!(supports_tun_routing("v26.7.11"));
        assert!(supports_tun_routing("v26.9.9"));
        assert!(!supports_tun_routing(""));
    }

    #[test]
    fn never_downgrades() {
        assert!(is_upgrade("v26.9.9", Some("v26.7.11")));
        assert!(!is_upgrade("v26.7.11", Some("v26.9.9")));
        assert!(!is_upgrade("v26.9.9", Some("v26.9.9")));
        assert!(is_upgrade("v26.9.9", None));
        assert!(is_upgrade("v26.9.9", Some("garbage")));
        assert!(!is_upgrade("garbage", Some("v26.9.9")));
    }

    /// Minimal HTTP server: `/releases` lists one release whose assets point
    /// back here; every other path answers 500. With `hang`, it accepts
    /// connections and never answers.
    async fn fake_github(hang: bool) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let asset = asset_name().unwrap();
        let body = format!(
            r#"[{{"tag_name":"v99.1.1","prerelease":true,"assets":[{{"name":"{asset}","browser_download_url":"{base}/zip"}},{{"name":"{asset}.dgst","browser_download_url":"{base}/dgst"}}]}}]"#
        );
        tokio::spawn(async move {
            let mut held = Vec::new();
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                if hang {
                    held.push(sock);
                    continue;
                }
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let resp = if req.starts_with("GET /releases") {
                    format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    )
                } else {
                    "HTTP/1.1 500 Oops\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".into()
                };
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        format!("{base}/releases")
    }

    fn fake_installed_core(dir: &Path, version: &str) {
        for f in ["xray", "geoip.dat", "geosite.dat"] {
            std::fs::write(dir.join(f), b"x").unwrap();
        }
        std::fs::write(dir.join("VERSION"), version).unwrap();
    }

    #[tokio::test]
    async fn failed_upgrade_keeps_working_core() {
        let dir = tempfile::tempdir().unwrap();
        fake_installed_core(dir.path(), "v26.9.9");
        let api = fake_github(false).await;
        let mgr = CoreManager::new(dir.path().to_path_buf(), "test")
            .with_releases_api(&api, Duration::from_secs(5));
        assert!(mgr.prepare_upgrade().await.is_err());
        assert_eq!(mgr.ensure_installed(|_| {}).await.unwrap(), "v26.9.9");
        assert_eq!(std::fs::read(mgr.xray_path()).unwrap(), b"x");
        assert!(!mgr.core_needs_check(), "retry postponed");
        make_older(
            &dir.path().join(CORE_RETRY_STAMP),
            CORE_RETRY_INTERVAL + Duration::from_secs(5),
        );
        assert!(mgr.core_needs_check(), "due again after an hour");

        // Nothing installed: the failure is reported.
        let empty = tempfile::tempdir().unwrap();
        let mgr = CoreManager::new(empty.path().to_path_buf(), "test")
            .with_releases_api(&api, Duration::from_secs(5));
        assert!(mgr.ensure_installed(|_| {}).await.is_err());
    }

    #[tokio::test]
    async fn unresponsive_api_times_out() {
        let dir = tempfile::tempdir().unwrap();
        fake_installed_core(dir.path(), "v26.9.9");
        let api = fake_github(true).await;
        let mgr = CoreManager::new(dir.path().to_path_buf(), "test")
            .with_releases_api(&api, Duration::from_millis(500));
        let v = tokio::time::timeout(Duration::from_millis(400), mgr.ensure_installed(|_| {}))
            .await
            .expect("an installed core needs no network")
            .unwrap();
        assert_eq!(v, "v26.9.9");
        let check = tokio::time::timeout(Duration::from_secs(10), mgr.prepare_upgrade())
            .await
            .expect("must not hang");
        assert!(matches!(check, Err(Error::Http(_))), "{check:?}");
        assert!(!mgr.core_needs_check(), "retry postponed");
    }

    fn make_older(path: &Path, age: Duration) {
        std::fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(SystemTime::now() - age))
            .unwrap();
    }

    #[test]
    fn asset_for_this_machine() {
        let name = asset_name().unwrap();
        assert!(name.starts_with("Xray-linux-"));
    }

    #[test]
    fn extract_and_version_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let zip_path = dir.path().join("a.zip");
        {
            let f = std::fs::File::create(&zip_path).unwrap();
            let mut w = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();
            for (name, body) in [
                ("xray", "#!/bin/sh\necho xray\n"),
                ("geoip.dat", "ip"),
                ("geosite.dat", "site"),
                ("README.md", "x"),
            ] {
                w.start_file(name, opts).unwrap();
                w.write_all(body.as_bytes()).unwrap();
            }
            w.finish().unwrap();
        }
        let core = dir.path().join("core");
        std::fs::create_dir_all(&core).unwrap();
        extract(&zip_path, &core, &CORE_FILES, MAX_ENTRY_SIZE).unwrap();
        let mgr = CoreManager::new(core.clone(), "test");
        assert!(mgr.is_installed());
        assert_eq!(mgr.installed_version(), None);
        std::fs::write(core.join("VERSION"), "v1.2.3\n").unwrap();
        assert_eq!(mgr.installed_version().unwrap(), "v1.2.3");
        use std::os::unix::fs::PermissionsExt;
        assert!(
            std::fs::metadata(core.join("xray"))
                .unwrap()
                .permissions()
                .mode()
                & 0o111
                != 0
        );
        assert!(!core.join("README.md").exists());
    }

    #[test]
    fn versions_with_prerelease_suffixes() {
        use std::cmp::Ordering::*;
        assert_eq!(parse_version("v26.7.11-rc1"), Some((26, 7, 11)));
        assert_eq!(parse_version("v26.7.11+build.5"), Some((26, 7, 11)));
        assert_eq!(parse_version("v26.7"), None);
        assert_eq!(parse_version("v26.x.1"), None);
        assert_eq!(compare_versions("v26.7.11-rc1", "v26.7.11"), Some(Less));
        assert_eq!(compare_versions("v26.7.11", "v26.7.11-rc1"), Some(Greater));
        assert_eq!(
            compare_versions("v26.7.11-rc2", "v26.7.11-rc10"),
            Some(Less)
        );
        assert_eq!(
            compare_versions("v26.7.11-alpha", "v26.7.11-beta"),
            Some(Less)
        );
        assert_eq!(
            compare_versions("v26.7.11-rc.1", "v26.7.11-rc.1"),
            Some(Equal)
        );
        assert_eq!(compare_versions("v26.7.11-rc1", "v26.7.10"), Some(Greater));
        assert_eq!(compare_versions("v26.7.11-", "v26.7.11"), Some(Equal));
        assert_eq!(compare_versions("garbage", "v1.0.0"), None);
        // Odd suffixes must never panic.
        for s in ["-", "-ü", "-1.ü2", "-..", "-rc.", "-9999999999999999999999"] {
            let _ = compare_versions(&format!("v1.2.3{s}"), "v1.2.3-rc1");
        }

        assert!(is_upgrade("v26.7.11", Some("v26.7.11-rc1")));
        assert!(!is_upgrade("v26.7.11-rc1", Some("v26.7.11")));
        assert!(is_upgrade("v26.7.11-rc2", Some("v26.7.11-rc1")));
        assert!(is_upgrade("v26.7.12-rc1", Some("v26.7.11")));
        assert!(!supports_tun_routing("v26.7.11-rc1"));
        assert!(supports_tun_routing("v26.7.12-rc1"));
    }

    fn temp_leftovers(dir: &Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".tmp") || n.ends_with(".part"))
            .collect()
    }

    fn make_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let opts = zip::write::SimpleFileOptions::default();
        for (name, body) in entries {
            w.start_file(*name, opts).unwrap();
            w.write_all(body).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    fn release_zip() -> Vec<u8> {
        make_zip(&[
            ("xray", b"#!/bin/sh\nexit 0\n"),
            ("geoip.dat", b"new-ip"),
            ("geosite.dat", b"new-site"),
            ("LICENSE", b"x"),
        ])
    }

    /// Serves fixed bodies by path; anything else answers 500.
    async fn file_server(routes: Vec<(&'static str, Vec<u8>)>) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let routes = std::sync::Arc::new(routes);
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let routes = routes.clone();
                tokio::spawn(async move {
                    let mut req = Vec::new();
                    let mut buf = [0u8; 4096];
                    while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => req.extend_from_slice(&buf[..n]),
                        }
                    }
                    let req = String::from_utf8_lossy(&req);
                    let path = req.split_whitespace().nth(1).unwrap_or("");
                    let body = routes.iter().find(|(p, _)| *p == path).map(|(_, b)| b);
                    let (head, body): (String, &[u8]) = match body {
                        Some(b) => (
                            format!(
                                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                                b.len()
                            ),
                            b,
                        ),
                        None => (
                            "HTTP/1.1 500 Oops\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                                .into(),
                            &[],
                        ),
                    };
                    let _ = sock.write_all(head.as_bytes()).await;
                    let _ = sock.write_all(body).await;
                });
            }
        });
        base
    }

    fn dgst_for(bytes: &[u8]) -> Vec<u8> {
        format!(
            "MD5= 00\nSHA2-256= {}\n",
            hex::encode(Sha256::digest(bytes))
        )
        .into_bytes()
    }

    #[tokio::test]
    async fn install_end_to_end_leaves_no_temp_files() {
        let zip = release_zip();
        let base = file_server(vec![("/dgst", dgst_for(&zip)), ("/zip", zip.clone())]).await;
        let dir = tempfile::tempdir().unwrap();
        let core = dir.path().join("core");
        // Leftovers of an older version are cleaned up.
        std::fs::create_dir_all(&core).unwrap();
        std::fs::write(core.join("download.zip.part"), b"old").unwrap();
        std::fs::write(core.join("xray.tmp"), b"old").unwrap();

        let mgr = CoreManager::new(core.clone(), "test");
        let release = Release {
            version: "v1.2.3-rc1".into(),
            zip_url: format!("{base}/zip"),
            dgst_url: format!("{base}/dgst"),
        };
        let mut seen = Vec::new();
        mgr.install(&release, |p| seen.push(p)).await.unwrap();

        assert!(mgr.is_installed());
        assert_eq!(mgr.installed_version().as_deref(), Some("v1.2.3-rc1"));
        assert_eq!(std::fs::read(core.join("geoip.dat")).unwrap(), b"new-ip");
        assert!(
            temp_leftovers(&core).is_empty(),
            "{:?}",
            temp_leftovers(&core)
        );
        assert!(!core.join("LICENSE").exists());
        // Geo files already there are the daily ones, newer than the archive's.
        std::fs::write(core.join("geoip.dat"), b"daily").unwrap();
        mgr.install(&release, |_| {}).await.unwrap();
        assert_eq!(std::fs::read(core.join("geoip.dat")).unwrap(), b"daily");
        assert!(seen.contains(&Progress::Downloading {
            received: zip.len() as u64,
            total: Some(zip.len() as u64)
        }));
        let tail: Vec<_> = seen.iter().rev().take(3).rev().cloned().collect();
        assert_eq!(
            tail,
            vec![
                Progress::Verifying,
                Progress::Extracting,
                Progress::Done {
                    version: "v1.2.3-rc1".into()
                }
            ]
        );
    }

    #[tokio::test]
    async fn failed_installs_keep_the_old_core_and_clean_up() {
        let good = release_zip();
        let partial = make_zip(&[("geoip.dat", b"new-ip"), ("geosite.dat", b"new-site")]);
        let half = make_zip(&[("xray", b"#!/bin/sh\n"), ("geoip.dat", b"new-ip")]);
        let base = file_server(vec![
            ("/bad-dgst", dgst_for(b"something else")),
            ("/good-dgst", dgst_for(&good)),
            ("/good", good),
            ("/partial-dgst", dgst_for(&partial)),
            ("/partial", partial),
            ("/half-dgst", dgst_for(&half)),
            ("/half", half),
            ("/no-dgst", b"MD5= 00\n".to_vec()),
        ])
        .await;
        let dir = tempfile::tempdir().unwrap();
        fake_installed_core(dir.path(), "v1.0.0");
        let mgr = CoreManager::new(dir.path().to_path_buf(), "test");
        let rel = |zip: &str, dgst: &str| Release {
            version: "v2.0.0".into(),
            zip_url: format!("{base}/{zip}"),
            dgst_url: format!("{base}/{dgst}"),
        };

        // Checksum mismatch.
        let err = mgr.install(&rel("good", "bad-dgst"), |_| {}).await;
        assert!(matches!(err, Err(Error::Checksum { .. })), "{err:?}");
        let err = mgr.install(&rel("good", "no-dgst"), |_| {}).await;
        assert!(matches!(err, Err(Error::MalformedDigest(_))), "{err:?}");
        // Archive without xray.
        let err = mgr.install(&rel("partial", "partial-dgst"), |_| {}).await;
        assert!(matches!(err, Err(Error::Zip(_))), "{err:?}");
        // Archive without a geo file that is not installed either: nothing is
        // replaced, not even xray.
        std::fs::remove_file(dir.path().join("geosite.dat")).unwrap();
        let err = mgr.install(&rel("half", "half-dgst"), |_| {}).await;
        assert!(matches!(err, Err(Error::Zip(_))), "{err:?}");
        std::fs::write(dir.path().join("geosite.dat"), b"x").unwrap();
        // Download fails halfway (500).
        assert!(
            mgr.install(&rel("missing", "good-dgst"), |_| {})
                .await
                .is_err()
        );

        for f in ["xray", "geoip.dat", "geosite.dat"] {
            assert_eq!(std::fs::read(dir.path().join(f)).unwrap(), b"x", "{f}");
        }
        assert_eq!(mgr.installed_version().as_deref(), Some("v1.0.0"));
        assert!(
            temp_leftovers(dir.path()).is_empty(),
            "{:?}",
            temp_leftovers(dir.path())
        );
    }

    #[test]
    fn extract_ignores_zip_slip_entries() {
        let dir = tempfile::tempdir().unwrap();
        let core = dir.path().join("a/core");
        std::fs::create_dir_all(&core).unwrap();
        let zip_path = dir.path().join("x.zip");
        std::fs::write(
            &zip_path,
            make_zip(&[
                ("../evil", b"pwned"),
                ("../../evil2", b"pwned"),
                ("sub/../../evil3", b"pwned"),
                ("xray", b"bin"),
                ("geoip.dat", b"ip"),
                ("geosite.dat", b"site"),
            ]),
        )
        .unwrap();
        extract(&zip_path, &core, &CORE_FILES, MAX_ENTRY_SIZE).unwrap();
        assert!(!dir.path().join("a/evil").exists());
        assert!(!dir.path().join("evil2").exists());
        assert!(!dir.path().join("a/evil3").exists());
        let names: Vec<_> = std::fs::read_dir(&core)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(names.len(), 3, "{names:?}");
    }

    #[test]
    fn extract_rejects_oversized_entries() {
        let dir = tempfile::tempdir().unwrap();
        let zip_path = dir.path().join("x.zip");
        std::fs::write(
            &zip_path,
            make_zip(&[
                ("xray", b"bin"),
                ("geoip.dat", &[7u8; 4096]),
                ("geosite.dat", b"site"),
            ]),
        )
        .unwrap();
        let core = dir.path().join("core");
        std::fs::create_dir_all(&core).unwrap();
        let err = extract(&zip_path, &core, &CORE_FILES, 1024).unwrap_err();
        assert!(matches!(err, Error::TooLarge { max: 1024, .. }), "{err}");
        assert!(!core.join("xray").exists(), "nothing replaced");
        assert!(temp_leftovers(&core).is_empty());
        // Corrupt archive: clean error, no panic.
        std::fs::write(&zip_path, b"PK\x03\x04garbage").unwrap();
        assert!(extract(&zip_path, &core, &CORE_FILES, MAX_ENTRY_SIZE).is_err());
    }

    #[tokio::test]
    async fn geo_failure_backs_off_and_success_clears_it() {
        let dir = tempfile::tempdir().unwrap();
        let broken = file_server(vec![]).await;
        let mgr = CoreManager::new(dir.path().to_path_buf(), "test")
            .with_geo_base(&broken)
            .with_releases_api(&broken, Duration::from_secs(5));
        assert!(mgr.geo_needs_update());
        assert!(mgr.update_geo().await.is_err());
        assert!(!mgr.geo_needs_update(), "retry postponed after failure");

        // An hour later it is due again.
        let retry = dir.path().join(GEO_RETRY_STAMP);
        make_older(&retry, GEO_RETRY_INTERVAL + Duration::from_secs(5));
        assert!(mgr.geo_needs_update());

        let ip = b"geoip-bytes".to_vec();
        let site = b"geosite-bytes".to_vec();
        let sum =
            |b: &[u8], n: &str| format!("{}  {n}\n", hex::encode(Sha256::digest(b))).into_bytes();
        let good = file_server(vec![
            ("/geoip.dat.sha256sum", sum(&ip, "geoip.dat")),
            ("/geoip.dat", ip.clone()),
            ("/geosite.dat.sha256sum", sum(&site, "geosite.dat")),
            ("/geosite.dat", site.clone()),
        ])
        .await;
        let mgr = mgr.with_geo_base(&good);
        mgr.update_geo().await.unwrap();
        assert!(!retry.exists());
        assert!(!mgr.geo_needs_update());
        assert_eq!(std::fs::read(dir.path().join("geoip.dat")).unwrap(), ip);
        assert_eq!(std::fs::read(dir.path().join("geosite.dat")).unwrap(), site);
        assert!(temp_leftovers(dir.path()).is_empty());
    }

    #[test]
    fn stale_temp_files_are_removed_fresh_foreign_ones_kept() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        for n in [
            "download.zip.part",
            "geosite.dat.tmp",
            ".xray.4000000.1.tmp",
            ".geoip.dat.4000001.0.tmp",
            ".other.4000000.1.tmp",
        ] {
            std::fs::write(d.join(n), b"").unwrap();
        }
        let old = STALE_TEMP_AGE + Duration::from_secs(60);
        make_older(&d.join(".xray.4000000.1.tmp"), old);
        make_older(&d.join(".other.4000000.1.tmp"), old);
        remove_legacy_temps(d);
        let mut left = temp_leftovers(d);
        left.sort();
        // Fresh temp of another (possibly running) install stays; files
        // that are not ours stay.
        assert_eq!(
            left,
            vec![".geoip.dat.4000001.0.tmp", ".other.4000000.1.tmp"]
        );
    }

    #[tokio::test]
    async fn missing_geo_file_fetched_alone() {
        let dir = tempfile::tempdir().unwrap();
        fake_installed_core(dir.path(), "v26.9.9");
        std::fs::remove_file(dir.path().join("geosite.dat")).unwrap();
        // The release list would fail too, so asking for it is an error.
        let broken = file_server(vec![]).await;
        let mgr = CoreManager::new(dir.path().to_path_buf(), "test")
            .with_geo_base(&broken)
            .with_releases_api(&broken, Duration::from_secs(5));
        let err = mgr.ensure_installed(|_| {}).await.unwrap_err();
        assert!(
            matches!(
                err,
                Error::GeoMissing {
                    file: "geosite.dat",
                    ..
                }
            ),
            "{err:?}"
        );

        let sum = hex::encode(Sha256::digest(b"daily")).into_bytes();
        let good = file_server(vec![
            ("/geosite.dat.sha256sum", sum),
            ("/geosite.dat", b"daily".to_vec()),
        ])
        .await;
        let mgr = mgr.with_geo_base(&good);
        // Left by a download that a kill interrupted.
        let leftover = dir.path().join(".geoip.dat.4000000.0.tmp");
        let old = SystemTime::now() - 2 * STALE_TEMP_AGE;
        std::fs::File::create(&leftover)
            .and_then(|f| f.set_modified(old))
            .unwrap();
        assert_eq!(mgr.ensure_installed(|_| {}).await.unwrap(), "v26.9.9");
        assert!(!leftover.exists());
        assert_eq!(
            std::fs::read(dir.path().join("geosite.dat")).unwrap(),
            b"daily"
        );
        for kept in ["xray", "geoip.dat"] {
            assert_eq!(std::fs::read(dir.path().join(kept)).unwrap(), b"x");
        }
        assert!(mgr.geo_needs_update(), "the other file was not refreshed");
    }

    #[tokio::test]
    async fn altered_geo_file_refused() {
        let dir = tempfile::tempdir().unwrap();
        fake_installed_core(dir.path(), "v1.0.0");
        let sum = hex::encode(Sha256::digest(b"published")).into_bytes();
        let base = file_server(vec![
            ("/geoip.dat.sha256sum", sum),
            ("/geoip.dat", b"altered".to_vec()),
        ])
        .await;
        let mgr = CoreManager::new(dir.path().to_path_buf(), "test").with_geo_base(&base);
        let err = mgr.update_geo().await;
        assert!(matches!(err, Err(Error::Checksum { .. })), "{err:?}");
        assert_eq!(std::fs::read(dir.path().join("geoip.dat")).unwrap(), b"x");
        assert!(temp_leftovers(dir.path()).is_empty());
    }

    #[tokio::test]
    async fn download_stops_at_the_cap() {
        let dir = tempfile::tempdir().unwrap();
        let base = file_server(vec![("/f", vec![7; 1000])]).await;
        let mgr = CoreManager::new(dir.path().to_path_buf(), "test");
        for (max, ok) in [(1000, true), (999, false)] {
            let (tmp, file) = TempFile::create(dir.path(), "f", 0o600).unwrap();
            let got = mgr
                .download(&format!("{base}/f"), max, &tmp, file, |_, _| {})
                .await;
            assert_eq!(got.is_ok(), ok, "{got:?}");
            assert!(ok || matches!(got, Err(Error::TooLarge { max: 999, .. })));
        }
    }

    /// A core whose `-test` runs `check` with the configuration in `$c`.
    fn core_script(check: &str) -> Vec<u8> {
        format!("#!/bin/sh\n[ \"$2\" = -test ] || exit 0\nc=\"$4\"\n{check}\n").into_bytes()
    }

    const ACCEPTS: &str = "exit 0";
    const REFUSES: &str = "echo 'unknown field'; exit 23";

    /// Installs `check` as v26.9.9 and publishes `next` as `version`.
    async fn upgradable(
        check: &str,
        version: &str,
        next: &str,
    ) -> (tempfile::TempDir, CoreManager, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let zip = make_zip(&[
            ("xray", &core_script(check)),
            ("geoip.dat", b"daily"),
            ("geosite.dat", b"daily"),
        ]);
        let mgr = CoreManager::new(dir.path().join("core"), "test");
        let base = file_server(vec![("/dgst", dgst_for(&zip)), ("/zip", zip)]).await;
        let release = Release {
            version: "v26.9.9".into(),
            zip_url: format!("{base}/zip"),
            dgst_url: format!("{base}/dgst"),
        };
        mgr.install(&release, |_| {}).await.unwrap();
        let config = dir.path().join("config.json");
        std::fs::write(&config, r#"{"inbounds":[{"protocol":"mixed"}]}"#).unwrap();
        let mgr = published(mgr, version, Some(next)).await;
        (dir, mgr, config)
    }

    /// Makes `version` the newest release; without `next` its download fails.
    async fn published(mgr: CoreManager, version: &str, next: Option<&str>) -> CoreManager {
        let files = next.map_or_else(Vec::new, |next| {
            let zip = make_zip(&[
                ("xray", &core_script(next)),
                ("geoip.dat", b"archive"),
                ("geosite.dat", b"archive"),
            ]);
            vec![("/dgst", dgst_for(&zip)), ("/zip", zip)]
        });
        let base = file_server(files).await;
        let asset = asset_name().unwrap();
        let list = serde_json::json!([{ "tag_name": version, "assets": [
            { "name": asset, "browser_download_url": format!("{base}/zip") },
            { "name": format!("{asset}.dgst"), "browser_download_url": format!("{base}/dgst") },
        ]}]);
        let api = file_server(vec![(
            "/releases?per_page=10",
            list.to_string().into_bytes(),
        )])
        .await;
        for stamp in [CORE_STAMP, CORE_RETRY_STAMP] {
            let _ = std::fs::remove_file(mgr.dir().join(stamp));
        }
        mgr.with_releases_api(&format!("{api}/releases"), Duration::from_secs(5))
    }

    #[tokio::test]
    async fn upgrade_waits_for_the_next_connection() {
        let (_dir, mgr, config) = upgradable(ACCEPTS, "v26.10.1", "exit 0 # new").await;
        let old = std::fs::read(mgr.xray_path()).unwrap();
        assert_eq!(mgr.adopt_upgrade(&config).await.unwrap(), None);
        assert_eq!(
            mgr.prepare_upgrade().await.unwrap().as_deref(),
            Some("v26.10.1")
        );
        assert_eq!(std::fs::read(mgr.xray_path()).unwrap(), old);
        assert_eq!(mgr.installed_version().unwrap(), "v26.9.9");
        assert_eq!(
            mgr.prepare_upgrade().await.unwrap(),
            None,
            "checked once a day"
        );

        assert_eq!(
            mgr.adopt_upgrade(&config).await.unwrap(),
            Some(Adoption::Adopted("v26.10.1".into()))
        );
        assert_eq!(
            std::fs::read(mgr.xray_path()).unwrap(),
            core_script("exit 0 # new")
        );
        assert_eq!(mgr.installed_version().unwrap(), "v26.10.1");
        for geo in GEO_FILES {
            assert_eq!(std::fs::read(mgr.dir().join(geo)).unwrap(), b"daily");
        }
        assert_eq!(mgr.adopt_upgrade(&config).await.unwrap(), None);
    }

    #[tokio::test]
    async fn refused_core_never_downloaded_again() {
        let (_dir, mgr, config) = upgradable(ACCEPTS, "v26.12.22", REFUSES).await;
        mgr.prepare_upgrade().await.unwrap();
        let outcome = mgr.adopt_upgrade(&config).await.unwrap();
        assert!(
            matches!(&outcome, Some(Adoption::Refused { version, output })
                if version == "v26.12.22" && output.contains("unknown field")),
            "{outcome:?}"
        );
        assert_eq!(
            std::fs::read(mgr.xray_path()).unwrap(),
            core_script(ACCEPTS)
        );
        assert_eq!(mgr.installed_version().unwrap(), "v26.9.9");

        // The download would fail, so an attempt would be an error.
        let mgr = published(mgr, "v26.12.22", None).await;
        assert_eq!(mgr.prepare_upgrade().await.unwrap(), None);
        let mgr = published(mgr, "v26.12.23", Some(ACCEPTS)).await;
        assert_eq!(
            mgr.prepare_upgrade().await.unwrap().as_deref(),
            Some("v26.12.23")
        );
    }

    #[tokio::test]
    async fn broken_config_blames_no_core() {
        let (_dir, mgr, config) = upgradable(REFUSES, "v26.10.1", REFUSES).await;
        mgr.prepare_upgrade().await.unwrap();
        assert_eq!(mgr.adopt_upgrade(&config).await.unwrap(), None);
        assert_eq!(mgr.staged_version().as_deref(), Some("v26.10.1"));
        assert_eq!(mgr.installed_version().unwrap(), "v26.9.9");
    }

    #[tokio::test]
    async fn unfinished_test_blames_no_core() {
        for (next, hangs) in [
            ("kill -9 $$", false),
            ("echo 'fatal error: out of memory'; exit 2", false),
            ("exec sleep 30", true),
        ] {
            let (_dir, mut mgr, config) = upgradable(ACCEPTS, "v26.10.1", next).await;
            mgr.test_limit = if hangs {
                Duration::from_millis(500)
            } else {
                TEST_LIMIT
            };
            mgr.prepare_upgrade().await.unwrap();
            let outcome = tokio::time::timeout(Duration::from_secs(10), mgr.adopt_upgrade(&config))
                .await
                .expect("the test has a limit");
            assert!(
                matches!(
                    outcome,
                    Err(Error::CoreExited { .. } | Error::StartTimeout(_))
                ),
                "{next}: {outcome:?}"
            );
            assert_eq!(mgr.staged_version().as_deref(), Some("v26.10.1"), "{next}");
            assert!(!mgr.dir().join(REFUSED_FILE).exists(), "{next}");
            assert_eq!(mgr.installed_version().unwrap(), "v26.9.9");
        }
    }

    #[tokio::test]
    async fn interrupted_upgrades_recover() {
        let (_dir, mgr, config) = upgradable(ACCEPTS, "v26.10.1", ACCEPTS).await;
        let next = mgr.next_dir();
        // Killed while staging: the binary is there, its version is not.
        mgr.prepare_upgrade().await.unwrap();
        std::fs::remove_file(next.join("VERSION")).unwrap();
        assert_eq!(mgr.adopt_upgrade(&config).await.unwrap(), None);
        assert_eq!(mgr.installed_version().unwrap(), "v26.9.9");
        // Killed while adopting: the binary moved, its version did not.
        std::fs::remove_file(next.join("xray")).unwrap();
        std::fs::write(next.join("VERSION"), "v26.10.1\n").unwrap();
        mgr.adopt_upgrade(&config).await.unwrap();
        assert_eq!(mgr.installed_version().unwrap(), "v26.10.1");
    }

    #[tokio::test]
    async fn download_in_progress_left_alone() {
        let (_dir, mgr, config) = upgradable(ACCEPTS, "v26.10.1", ACCEPTS).await;
        let lock = mgr.lock_next().unwrap().expect("free");
        assert_eq!(mgr.prepare_upgrade().await.unwrap(), None);
        assert!(mgr.core_needs_check());
        drop(lock);
        mgr.prepare_upgrade().await.unwrap().expect("downloaded");
        let _lock = mgr.lock_next().unwrap().expect("free");
        assert_eq!(mgr.adopt_upgrade(&config).await.unwrap(), None);
    }

    #[tokio::test]
    async fn tunnel_needs_a_capable_core() {
        for (newest, next, ok) in [
            ("v26.7.11", ACCEPTS, true),
            ("v26.6.27", ACCEPTS, false),
            ("v26.7.11", REFUSES, false),
        ] {
            let (_dir, mgr, config) = upgradable(ACCEPTS, newest, next).await;
            std::fs::write(mgr.dir().join("VERSION"), "v26.3.27\n").unwrap();
            let got = mgr.ensure_tun_capable(&config, |_| {}).await;
            match (newest, next) {
                _ if ok => assert_eq!(got.unwrap(), (newest.to_owned(), true)),
                (_, REFUSES) => assert!(matches!(got, Err(Error::ConfigRejected(_))), "{got:?}"),
                _ => assert!(matches!(got, Err(Error::Tun(_))), "{got:?}"),
            }
            let installed = if ok { newest } else { "v26.3.27" };
            assert_eq!(mgr.installed_version().unwrap(), installed);
        }
    }

    #[tokio::test]
    async fn tunnel_tries_a_refused_core_again() {
        let next = "grep -q custom \"$c\" && exit 23; exit 0";
        let (_dir, mgr, config) = upgradable(ACCEPTS, "v26.7.11", next).await;
        std::fs::write(mgr.dir().join("VERSION"), "v26.3.27\n").unwrap();
        std::fs::write(&config, r#"{"custom":1}"#).unwrap();
        mgr.prepare_upgrade().await.unwrap();
        let outcome = mgr.adopt_upgrade(&config).await.unwrap();
        assert!(matches!(outcome, Some(Adoption::Refused { .. })));
        std::fs::write(&config, "{}").unwrap();
        let got = mgr.ensure_tun_capable(&config, |_| {}).await.unwrap();
        assert_eq!(got, ("v26.7.11".to_owned(), true));
    }

    #[tokio::test]
    async fn older_core_never_adopted() {
        let (_dir, mgr, config) = upgradable(ACCEPTS, "v26.9.8", ACCEPTS).await;
        assert_eq!(mgr.prepare_upgrade().await.unwrap(), None);
        assert_eq!(mgr.staged_version(), None);
        // Staged when it was newer; another copy of the app upgraded since.
        let next = mgr.next_dir();
        std::fs::write(next.join("xray"), core_script(ACCEPTS)).unwrap();
        std::fs::write(next.join("VERSION"), "v26.9.8\n").unwrap();
        assert_eq!(mgr.adopt_upgrade(&config).await.unwrap(), None);
        assert_eq!(mgr.staged_version(), None);
        assert_eq!(mgr.installed_version().unwrap(), "v26.9.9");
    }

    #[tokio::test]
    async fn core_closed_to_other_accounts() {
        use std::os::unix::fs::PermissionsExt;
        if !crate::paths::under_umask_022("core_manager::tests::core_closed_to_other_accounts") {
            return;
        }
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let (_dir, mgr, _config) = upgradable(ACCEPTS, "v26.10.1", ACCEPTS).await;
        mgr.prepare_upgrade().await.unwrap();
        let next = mgr.next_dir();
        for path in [mgr.dir(), &mgr.xray_path(), &next, &next.join("xray")] {
            assert_eq!(mode(path), 0o700, "{}", path.display());
        }
        // Installed by a version that left it open.
        for path in [mgr.dir(), &mgr.xray_path()] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        mgr.ensure_installed(|_| {}).await.unwrap();
        for path in [mgr.dir(), &mgr.xray_path()] {
            assert_eq!(mode(path), 0o700, "{}", path.display());
        }
    }
}
