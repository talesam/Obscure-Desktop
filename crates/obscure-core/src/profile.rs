//! Persistent user data: servers, selection and connection preferences.
//! Stored as JSON in `~/.config/obscure/profiles.json` with a `version`
//! field for future migrations.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::links::{Auth, Security, Server, Transport, clean_name, name_or_default};
use crate::subscription::{Fetched, UserInfo};

pub const CURRENT_VERSION: u32 = 1;

/// How connecting should affect the rest of the system.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ApplyMode {
    /// Only the local proxy on 127.0.0.1 is started; nothing else changes.
    LocalOnly,
    /// Local proxy + desktop system proxy settings (GNOME/KDE). No root.
    #[default]
    SystemProxy,
    /// TUN device: all traffic. Requires the privileged helper (phase 4).
    Tunnel,
}

/// Where a custom rule sends matching traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleTarget {
    Proxy,
    Direct,
    Block,
}

/// A user rule: a domain, an IP/CIDR, or a `geosite:`/`geoip:` category.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteRule {
    pub pattern: String,
    pub target: RuleTarget,
}

/// Which traffic goes through the proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RoutePreset {
    /// Everything except private networks.
    All,
    /// Private → direct, ads → block, rest → proxy.
    #[default]
    Smart,
    /// Only user-listed domains → proxy.
    OnlyListed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerEntry {
    pub id: String,
    /// Subscription this server belongs to, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// ISO 3166-1 alpha-2 of the server's IP, looked up offline.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    /// Name the subscription gives this server, set once the user renames
    /// it: `server.name` then holds the user's name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listed_name: Option<String>,
    #[serde(flatten)]
    pub server: Server,
}

impl ServerEntry {
    pub fn new(server: Server) -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            group: None,
            country: None,
            listed_name: None,
            server,
        }
    }

    /// The server as the subscription lists it.
    fn listed(&self) -> Server {
        let name = self.listed_name.as_ref().unwrap_or(&self.server.name);
        Server {
            name: name.clone(),
            ..self.server.clone()
        }
    }
}

/// The server without its name, to compare what it connects to.
fn unnamed(server: &Server) -> Server {
    Server {
        name: String::new(),
        ..server.clone()
    }
}

/// The name, address and credentials alone: without transport, security and
/// the protocol's own settings.
fn account(server: &Server) -> Server {
    let mut account = Server {
        transport: Transport::PLAIN_TCP,
        security: Security::None,
        ..server.clone()
    };
    match &mut account.auth {
        Auth::Vless { flow, .. } => *flow = None,
        Auth::Vmess {
            alter_id, security, ..
        } => {
            *alter_id = 0;
            security.clear();
        }
        Auth::Shadowsocks { method, .. } => method.clear(),
        Auth::Wireguard {
            address,
            reserved,
            mtu,
            ..
        } => {
            address.clear();
            reserved.clear();
            *mtu = None;
        }
        Auth::Trojan { .. } | Auth::UserPass { .. } => {}
    }
    account
}

/// A subscription: a URL that yields a group of servers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Subscription {
    pub id: String,
    pub url: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_info: Option<UserInfo>,
    /// Unix timestamp of the last successful update.
    #[serde(default)]
    pub last_update: u64,
    /// Refresh interval in seconds (from the server or the default).
    #[serde(default = "default_update_interval")]
    pub update_interval: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_page_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub support_url: Option<String>,
}

pub const DEFAULT_UPDATE_INTERVAL: u64 = 24 * 3600;

fn default_update_interval() -> u64 {
    DEFAULT_UPDATE_INTERVAL
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl Subscription {
    pub fn needs_update(&self) -> bool {
        now().saturating_sub(self.last_update) >= self.update_interval
    }
}

/// Returns `true` if the text is an `http(s)://` URL (a subscription).
pub fn looks_like_subscription_url(text: &str) -> bool {
    let t = text.trim();
    (t.starts_with("http://") || t.starts_with("https://")) && !t.contains(char::is_whitespace)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profiles {
    #[serde(default)]
    pub version: u32,
    /// Entries that cannot be used (unreadable, or a protocol with another
    /// protocol's credentials after a hand edit) are dropped on load.
    #[serde(default, deserialize_with = "lenient_list")]
    pub servers: Vec<ServerEntry>,
    #[serde(default, deserialize_with = "lenient_list")]
    pub subscriptions: Vec<Subscription>,
    #[serde(default)]
    pub selected: Option<String>,
    /// Connect to the server with the lowest latency instead of `selected`.
    #[serde(default)]
    pub auto_select: bool,
    #[serde(default)]
    pub apply_mode: ApplyMode,
    #[serde(default)]
    pub route_preset: RoutePreset,
    #[serde(default = "default_local_port")]
    pub local_port: u16,
    /// Domains routed through the proxy in `OnlyListed` mode.
    #[serde(default, deserialize_with = "lenient_list")]
    pub listed_domains: Vec<String>,
    /// DNS-over-HTTPS server used for remote resolution.
    #[serde(default = "default_dns")]
    pub dns: String,
    /// Follow Xray pre-releases instead of stable.
    #[serde(default)]
    pub prerelease: bool,
    /// User rules evaluated before the preset.
    #[serde(default, deserialize_with = "lenient_list")]
    pub custom_rules: Vec<RouteRule>,
    /// Raw Xray JSON that replaces the generated configuration when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_override: Option<String>,
    /// Set after [`LoadProblem::NotSaving`].
    #[serde(skip)]
    refuses_saves: bool,
}

/// What [`Profiles::load_or_recover`] could not read, for the user to know.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadProblem {
    /// The whole file: it was moved aside and the profile is empty.
    MovedAside,
    /// Some entries or settings: the file was copied first.
    PartlyRead,
    /// Neither a move nor a copy worked: [`Profiles::save`] refuses to
    /// replace the file.
    NotSaving,
}

/// Reads a list entry by entry, so one bad entry (hand-edited, or written by
/// a newer version) costs only itself.
fn lenient_list<'de, D, T>(d: D) -> std::result::Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    let raw = Vec::<serde_json::Value>::deserialize(d)?;
    Ok(raw
        .into_iter()
        .enumerate()
        .filter_map(|(i, value)| {
            let entry = serde_json::from_value(value).ok();
            if entry.is_none() {
                // The serde message may quote field values (credentials).
                let kind = std::any::type_name::<T>();
                tracing::warn!("profiles: leaving out unreadable {kind} #{i}");
            }
            entry
        })
        .collect())
}

pub const DEFAULT_DNS: &str = "https://1.1.1.1/dns-query";

fn default_dns() -> String {
    DEFAULT_DNS.to_owned()
}

fn default_local_port() -> u16 {
    crate::DEFAULT_LOCAL_PORT
}

impl Default for Profiles {
    fn default() -> Self {
        Self {
            version: CURRENT_VERSION,
            servers: Vec::new(),
            subscriptions: Vec::new(),
            selected: None,
            auto_select: false,
            apply_mode: ApplyMode::default(),
            route_preset: RoutePreset::default(),
            local_port: default_local_port(),
            listed_domains: Vec::new(),
            dns: default_dns(),
            prerelease: false,
            custom_rules: Vec::new(),
            config_override: None,
            refuses_saves: false,
        }
    }
}

impl Profiles {
    /// The profile, and whether something in it could not be used.
    fn parse(bytes: &[u8]) -> Result<(Self, bool)> {
        let json = serde_json::Value::Object(serde_json::from_slice(bytes)?);
        let whole = Self::deserialize(&json);
        let mut partly_read = whole.is_err();
        let mut profiles = whole.or_else(|_| Self::from_readable_fields(json.clone()))?;
        profiles.servers.retain(|entry| {
            entry
                .server
                .validate()
                .inspect_err(|e| tracing::warn!("profiles: leaving out server {}: {e}", entry.id))
                .is_ok()
        });
        // The settings read by `lenient_list`.
        partly_read |= [
            ("servers", profiles.servers.len()),
            ("subscriptions", profiles.subscriptions.len()),
            ("listed_domains", profiles.listed_domains.len()),
            ("custom_rules", profiles.custom_rules.len()),
        ]
        .iter()
        .any(|(key, kept)| json[*key].as_array().is_some_and(|l| l.len() > *kept));
        profiles.migrate();
        Ok((profiles, partly_read))
    }

    /// Reads each setting on its own; one that cannot be read keeps its
    /// default.
    fn from_readable_fields(json: serde_json::Value) -> serde_json::Result<Self> {
        let mut readable = json;
        if let Some(fields) = readable.as_object_mut() {
            fields.retain(|key, value| {
                let alone = Self::deserialize(&serde_json::json!({ key: value }));
                if alone.is_err() {
                    tracing::warn!("profiles: cannot read `{key}`, using its default");
                }
                alone.is_ok()
            });
        }
        serde_json::from_value(readable)
    }

    /// Loads from `path`; a missing file yields the default (empty) profile.
    /// Never loses the user's data: a file that cannot be read in full is
    /// first kept as `<name>.corrupt-<unix time>`, and when that
    /// fails too the profile refuses to be saved.
    pub fn load_or_recover(path: &Path) -> (Self, Option<LoadProblem>) {
        let failure = match std::fs::read(path) {
            Ok(bytes) => match Self::parse(&bytes) {
                Ok((profiles, false)) => return (profiles, None),
                Ok((profiles, true)) => return profiles.keep_original(path, &bytes),
                Err(e) => e,
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (Self::default(), None),
            Err(e) => Error::io(path, e),
        };
        tracing::error!("cannot load {}: {failure}", path.display());
        let backup = backup_path(path);
        match std::fs::rename(path, &backup) {
            Ok(()) => (Self::default(), Some(LoadProblem::MovedAside)),
            Err(e) => {
                tracing::error!("cannot move {} aside: {e}", path.display());
                Self::default().refusing_saves()
            }
        }
    }

    /// Copies the file aside, then rewrites it without what could not be
    /// read, so the next start does not copy it again.
    fn keep_original(self, path: &Path, original: &[u8]) -> (Self, Option<LoadProblem>) {
        let backup = backup_path(path);
        if let Err(e) = crate::paths::write_private(&backup, original) {
            tracing::error!("cannot copy {} aside: {e}", path.display());
            return self.refusing_saves();
        }
        if let Err(e) = self.save(path) {
            tracing::warn!("cannot rewrite the profiles: {e}");
        }
        (self, Some(LoadProblem::PartlyRead))
    }

    fn refusing_saves(mut self) -> (Self, Option<LoadProblem>) {
        self.refuses_saves = true;
        (self, Some(LoadProblem::NotSaving))
    }

    /// Atomically writes to `path` (unique temp file + rename, mode 0600:
    /// the file holds credentials and subscription tokens).
    ///
    /// # Errors
    ///
    /// As [`crate::paths::write_private`]; [`Error::Io`] after
    /// [`LoadProblem::NotSaving`].
    pub fn save(&self, path: &Path) -> Result<()> {
        if self.refuses_saves {
            let reason = "the file holds data that could not be read or copied";
            return Err(Error::io(path, std::io::Error::other(reason)));
        }
        let json = serde_json::to_vec_pretty(self)?;
        crate::paths::write_private(path, &json)
    }

    fn migrate(&mut self) {
        // Future versions bump CURRENT_VERSION and transform fields here.
        if self.version > CURRENT_VERSION {
            // Written by a newer Obscure: keep the number so the file is not
            // passed off as old data when saved again.
            tracing::warn!(
                "profiles file has version {}, newer than {CURRENT_VERSION}; unknown fields are ignored",
                self.version
            );
        } else {
            self.version = CURRENT_VERSION;
        }
        for entry in &mut self.servers {
            let server = &mut entry.server;
            server.repair_hosts();
            for name in [Some(&mut server.name), entry.listed_name.as_mut()]
                .into_iter()
                .flatten()
            {
                *name = name_or_default(name, &server.address, server.port);
            }
        }
        for sub in &mut self.subscriptions {
            sub.name = clean_name(&sub.name).unwrap_or_else(|| default_subscription_name(&sub.url));
        }
        // Servers whose subscription no longer exists stand on their own.
        let ids: HashSet<&str> = self.subscriptions.iter().map(|s| s.id.as_str()).collect();
        for entry in &mut self.servers {
            if entry.group.as_deref().is_some_and(|g| !ids.contains(g)) {
                entry.group = None;
                entry.listed_name = None;
            }
        }
        if let Some(sel) = &self.selected
            && !self.servers.iter().any(|s| &s.id == sel)
        {
            self.selected = None;
        }
    }

    /// Adds servers, skipping exact duplicates. Returns how many were added.
    /// The first added server becomes selected if nothing was.
    pub fn add_servers(&mut self, servers: impl IntoIterator<Item = Server>) -> usize {
        let mut added = 0;
        let mut known: HashSet<Server> = self.servers.iter().map(|e| e.server.clone()).collect();
        for server in servers {
            if known.contains(&server) {
                continue;
            }
            known.insert(server.clone());
            let entry = ServerEntry::new(server);
            if self.selected.is_none() {
                self.selected = Some(entry.id.clone());
            }
            self.servers.push(entry);
            added += 1;
        }
        added
    }

    /// Adds a subscription from a successful fetch, or updates the one that
    /// already has this address. Servers are tagged with the subscription id,
    /// which is returned.
    pub fn add_subscription(&mut self, url: &str, fetched: &Fetched) -> String {
        let known = self
            .subscriptions
            .iter()
            .find(|s| s.url == url || Some(&s.url) == fetched.new_url.as_ref())
            .map(|s| s.id.clone());
        if let Some(id) = known {
            self.update_subscription(&id, fetched);
            return id;
        }
        let id = uuid::Uuid::new_v4().to_string();
        let name = fetched
            .title
            .clone()
            .unwrap_or_else(|| default_subscription_name(url));
        self.subscriptions.push(Subscription {
            id: id.clone(),
            url: fetched.new_url.clone().unwrap_or_else(|| url.to_owned()),
            name,
            user_info: fetched.user_info,
            last_update: now(),
            update_interval: fetched
                .update_interval
                .map(|d| d.as_secs())
                .unwrap_or(DEFAULT_UPDATE_INTERVAL),
            web_page_url: fetched.web_page_url.clone(),
            support_url: fetched.support_url.clone(),
        });
        self.replace_group_servers(&id, &fetched.servers);
        id
    }

    /// Applies a fresh fetch to an existing subscription: metadata is
    /// refreshed and the server list replaced. A server whose name or
    /// settings changed keeps its id, country and selection, and the user's
    /// name for it.
    pub fn update_subscription(&mut self, id: &str, fetched: &Fetched) -> bool {
        let Some(sub) = self.subscriptions.iter_mut().find(|s| s.id == id) else {
            return false;
        };
        if let Some(t) = &fetched.title {
            sub.name = t.clone();
        }
        if let Some(u) = &fetched.new_url {
            sub.url = u.clone();
        }
        sub.user_info = fetched.user_info.or(sub.user_info);
        sub.last_update = now();
        if let Some(d) = fetched.update_interval {
            sub.update_interval = d.as_secs();
        }
        sub.web_page_url = fetched.web_page_url.clone().or(sub.web_page_url.take());
        sub.support_url = fetched.support_url.clone().or(sub.support_url.take());
        self.replace_group_servers(id, &fetched.servers);
        true
    }

    /// Replaces the servers of `group` with `servers`, in the same place of
    /// the list. Exact duplicates are dropped, and each previous entry is
    /// carried over to at most one new server, so ids stay unique.
    fn replace_group_servers(&mut self, group: &str, servers: &[Server]) {
        let selected = self.selected_entry().map(|e| unnamed(&e.server));
        let place = self
            .servers
            .iter()
            .position(|e| e.group.as_deref() == Some(group));
        let (previous, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut self.servers)
            .into_iter()
            .partition(|e| e.group.as_deref() == Some(group));
        self.servers = kept;
        let after = self.servers.split_off(place.unwrap_or(self.servers.len()));

        let mut listed = HashSet::with_capacity(servers.len());
        let fresh: Vec<&Server> = servers.iter().filter(|s| listed.insert(*s)).collect();
        let carried = carry_over(previous, &fresh);
        for (server, previous) in fresh.into_iter().zip(carried) {
            let mut entry = ServerEntry::new(server.clone());
            entry.group = Some(group.to_owned());
            if let Some(previous) = previous {
                entry.id = previous.id;
                entry.country = previous.country;
                if previous.listed_name.is_some() {
                    let listed = std::mem::replace(&mut entry.server.name, previous.server.name);
                    entry.listed_name = Some(listed);
                }
            }
            self.servers.push(entry);
        }
        self.servers.extend(after);

        if self.selected_entry().is_some() {
            return;
        }
        // A lost selection was in this group: another entry for the same
        // server replaces it, else the first one of the group.
        let in_group = || {
            self.servers
                .iter()
                .filter(|e| e.group.as_deref() == Some(group))
        };
        self.selected = selected
            .and_then(|lost| {
                in_group()
                    .find(|e| unnamed(&e.server) == lost)
                    .or_else(|| in_group().next())
            })
            .or_else(|| self.servers.first())
            .map(|e| e.id.clone());
    }

    pub fn remove_subscription(&mut self, id: &str) -> bool {
        let before = self.subscriptions.len();
        self.subscriptions.retain(|s| s.id != id);
        if self.subscriptions.len() == before {
            return false;
        }
        self.servers.retain(|e| e.group.as_deref() != Some(id));
        if self.selected_entry().is_none() {
            self.selected = self.servers.first().map(|e| e.id.clone());
        }
        true
    }

    pub fn subscription(&self, id: &str) -> Option<&Subscription> {
        self.subscriptions.iter().find(|s| s.id == id)
    }

    pub fn servers_in_group(&self, id: &str) -> usize {
        self.servers
            .iter()
            .filter(|e| e.group.as_deref() == Some(id))
            .count()
    }

    pub fn remove(&mut self, id: &str) -> Option<ServerEntry> {
        let pos = self.servers.iter().position(|e| e.id == id)?;
        let removed = self.servers.remove(pos);
        if self.selected.as_deref() == Some(id) {
            self.selected = self.servers.first().map(|e| e.id.clone());
        }
        Some(removed)
    }

    /// Renames a server; returns `false` if it does not exist or the name is blank.
    pub fn rename(&mut self, id: &str, name: &str) -> bool {
        let Some(name) = clean_name(name) else {
            return false;
        };
        match self.servers.iter_mut().find(|e| e.id == id) {
            Some(e) => {
                let previous = std::mem::replace(&mut e.server.name, name);
                if e.group.is_some() {
                    let listed = e.listed_name.take().unwrap_or(previous);
                    e.listed_name = Some(listed).filter(|l| *l != e.server.name);
                }
                true
            }
            None => false,
        }
    }

    pub fn set_country(&mut self, id: &str, country: Option<String>) -> bool {
        match self.servers.iter_mut().find(|e| e.id == id) {
            Some(e) => {
                e.country = country;
                true
            }
            None => false,
        }
    }

    pub fn get(&self, id: &str) -> Option<&ServerEntry> {
        self.servers.iter().find(|e| e.id == id)
    }

    pub fn selected_entry(&self) -> Option<&ServerEntry> {
        self.selected.as_deref().and_then(|id| self.get(id))
    }
}

/// An unused name next to `path` for a copy of it.
fn backup_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".corrupt-{}", now()));
    while path.with_file_name(&name).symlink_metadata().is_ok() {
        name.push("-1");
    }
    path.with_file_name(name)
}

/// Finds the previous entry of each server in `fresh`, no entry twice: the
/// identical one, else the only one of its name and account, else the next
/// one that connects the same under another name.
fn carry_over(previous: Vec<ServerEntry>, fresh: &[&Server]) -> Vec<Option<ServerEntry>> {
    let mut seen = HashSet::new();
    let mut previous: Vec<Option<ServerEntry>> = previous
        .into_iter()
        .filter(|e| seen.insert(e.id.clone()))
        .map(Some)
        .collect();
    let listed: Vec<Server> = previous.iter().flatten().map(ServerEntry::listed).collect();
    let mut carried: Vec<Option<ServerEntry>> = fresh.iter().map(|_| None).collect();
    type Key = fn(&Server) -> Server;
    let passes: [(Key, bool); 3] = [(Server::clone, false), (account, true), (unnamed, false)];
    for (key, must_be_unique) in passes {
        let mut groups: HashMap<Server, (Vec<usize>, Vec<usize>)> = HashMap::new();
        for (i, server) in listed.iter().enumerate() {
            groups.entry(key(server)).or_default().0.push(i);
        }
        for (i, server) in fresh.iter().enumerate() {
            groups.entry(key(server)).or_default().1.push(i);
        }
        for (mut old, mut new) in groups.into_values() {
            if must_be_unique && (old.len(), new.len()) != (1, 1) {
                continue;
            }
            old.retain(|&i| previous[i].is_some());
            new.retain(|&i| carried[i].is_none());
            for (old, new) in old.into_iter().zip(new) {
                carried[new] = previous[old].take();
            }
        }
    }
    carried
}

fn default_subscription_name(url: &str) -> String {
    let host = url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned));
    clean_name(host.as_deref().unwrap_or(url)).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::links::{MAX_NAME_CHARS, parse_link};

    fn load(path: &Path) -> Profiles {
        Profiles::load_or_recover(path).0
    }

    fn files_in(dir: &Path) -> Vec<PathBuf> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect()
    }

    fn backup_in(dir: &Path) -> PathBuf {
        let is_backup = |f: &PathBuf| {
            let name = f.file_name().unwrap().to_str().unwrap();
            name.starts_with("profiles.json.corrupt-")
        };
        files_in(dir).into_iter().find(is_backup).expect("a backup")
    }

    #[test]
    fn corrupt_file_is_moved_aside_not_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profiles.json");
        std::fs::write(&path, b"{\"servers\": [{\"kind\": \"from-the-future\"").unwrap();
        let (p, problem) = Profiles::load_or_recover(&path);
        assert!(p.servers.is_empty());
        assert_eq!(problem, Some(LoadProblem::MovedAside));
        assert!(!path.exists());
        assert_eq!(
            std::fs::read(backup_in(dir.path())).unwrap(),
            b"{\"servers\": [{\"kind\": \"from-the-future\""
        );
        // Missing file: plain default, nothing to report.
        let (_, none) = Profiles::load_or_recover(&path);
        assert!(none.is_none());
    }

    #[test]
    fn known_address_updates_its_group() {
        let mut p = Profiles::default();
        let id = p.add_subscription("https://x.example/sub", &fetched(&[1, 2]));
        let mut moved = fetched(&[2, 3]);
        moved.new_url = Some("https://new.example/sub".into());
        assert_eq!(p.add_subscription("https://x.example/sub", &moved), id);
        assert_eq!(p.subscriptions.len(), 1);
        assert_eq!(p.servers_in_group(&id), 2);
        // The old address still leads to the same place.
        assert_eq!(p.add_subscription("https://x.example/sub", &moved), id);
        assert_ne!(
            p.add_subscription("https://x.example/other", &fetched(&[1])),
            id
        );
    }

    #[test]
    fn refreshed_group_keeps_its_place() {
        let mut p = Profiles::default();
        let first = p.add_subscription("https://a.example/sub", &fetched(&[1, 2]));
        let second = p.add_subscription("https://b.example/sub", &fetched(&[3]));
        p.update_subscription(&first, &fetched(&[2, 4, 5]));
        let groups: Vec<_> = p.servers.iter().filter_map(|e| e.group.clone()).collect();
        assert_eq!(groups, [&first, &first, &first, &second].map(String::clone));
    }

    fn fetched(names: &[u16]) -> Fetched {
        Fetched {
            servers: names.iter().map(|n| sample(*n)).collect(),
            failed: vec![],
            user_info: Some(UserInfo {
                upload: Some(1),
                download: Some(2),
                total: Some(10),
                expire: None,
            }),
            title: Some("Panel".into()),
            update_interval: Some(std::time::Duration::from_secs(3600)),
            web_page_url: None,
            support_url: None,
            new_url: None,
        }
    }

    #[test]
    fn subscription_lifecycle_keeps_selection() {
        let mut p = Profiles::default();
        p.add_servers([sample(1)]);
        let id = p.add_subscription("https://x.example/sub", &fetched(&[10, 11, 12]));
        assert_eq!(p.servers.len(), 4);
        assert_eq!(p.servers_in_group(&id), 3);
        assert_eq!(p.subscription(&id).unwrap().name, "Panel");
        assert_eq!(p.subscription(&id).unwrap().update_interval, 3600);
        assert!(!p.subscription(&id).unwrap().needs_update());

        // Select a subscription server, then update: 11 stays, 10 goes, 13 arrives.
        let sel = p
            .servers
            .iter()
            .find(|e| e.server.name == "S11")
            .unwrap()
            .id
            .clone();
        p.selected = Some(sel.clone());
        assert!(p.update_subscription(&id, &fetched(&[11, 12, 13])));
        assert_eq!(p.servers_in_group(&id), 3);
        assert_eq!(
            p.selected.as_deref(),
            Some(sel.as_str()),
            "id of unchanged server is stable"
        );
        assert!(p.servers.iter().all(|e| e.server.name != "S10"));

        // Removing the subscription removes its servers and fixes selection.
        assert!(p.remove_subscription(&id));
        assert_eq!(p.servers.len(), 1);
        assert_eq!(p.selected, Some(p.servers[0].id.clone()));
        assert!(!p.remove_subscription(&id));
    }

    #[test]
    fn subscription_url_detection_and_host_name() {
        assert!(looks_like_subscription_url(
            " https://x.example/sub?token=1 "
        ));
        assert!(!looks_like_subscription_url("vless://x@h:1"));
        assert!(!looks_like_subscription_url("https://x.example/a b"));
        let mut p = Profiles::default();
        let mut f = fetched(&[1]);
        f.title = None;
        let id = p.add_subscription("https://panel.example.org/sub", &f);
        assert_eq!(p.subscription(&id).unwrap().name, "panel.example.org");
    }

    #[test]
    fn orphan_group_servers_are_kept() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("p.json");
        let mut p = Profiles::default();
        p.add_subscription("https://x.example/s", &fetched(&[1, 2]));
        p.selected = Some(p.servers[1].id.clone());
        assert!(p.rename(&p.servers[1].id.clone(), "Mine"));
        p.subscriptions.clear();
        p.save(&path).unwrap();
        let loaded = load(&path);
        assert_eq!(ids(&loaded), ids(&p));
        assert_eq!(loaded.selected, p.selected);
        assert_eq!(loaded.servers[1].server.name, "Mine");
        assert!(loaded.servers.iter().all(|e| e.group.is_none()));
    }

    fn sample(n: u16) -> Server {
        parse_link(&format!(
            "vless://2b1e4a3c-6f7d-4e8a-9b0c-1d2e3f4a5b6c@h{n}.example:{n}?security=none#S{n}"
        ))
        .unwrap()
    }

    #[test]
    fn roundtrip_and_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub/profiles.json");
        let loaded = load(&path);
        assert_eq!(loaded, Profiles::default());
        assert_eq!(loaded.apply_mode, ApplyMode::SystemProxy);

        let mut p = Profiles::default();
        assert_eq!(p.add_servers([sample(1), sample(2), sample(1)]), 2);
        assert_eq!(p.servers.len(), 2);
        assert_eq!(p.selected, Some(p.servers[0].id.clone()));
        p.save(&path).unwrap();

        let again = load(&path);
        assert_eq!(again, p);
        assert!(!path.with_extension("tmp").exists());
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn remove_moves_selection() {
        let mut p = Profiles::default();
        p.add_servers([sample(1), sample(2)]);
        let first = p.servers[0].id.clone();
        p.remove(&first).unwrap();
        assert_eq!(p.selected, Some(p.servers[0].id.clone()));
        p.remove(&p.servers[0].id.clone()).unwrap();
        assert_eq!(p.selected, None);
    }

    #[test]
    fn dangling_selection_is_cleared_on_load() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profiles.json");
        std::fs::write(&path, r#"{"version":1,"servers":[],"selected":"nope"}"#).unwrap();
        let p = load(&path);
        assert_eq!(p.selected, None);
        assert_eq!(p.local_port, 2080);
        assert_eq!(p.dns, DEFAULT_DNS);
        assert!(!p.prerelease);
    }

    #[test]
    fn identical_subscription_servers_get_unique_ids() {
        let mut p = Profiles::default();
        // The panel lists the same server twice.
        let id = p.add_subscription("https://x.example/sub", &fetched(&[1, 1, 2]));
        assert_eq!(p.servers_in_group(&id), 2, "duplicates are dropped");
        // Old data may already hold duplicates; an update must not hand the
        // same id to several entries.
        let dup = p.servers[0].clone();
        p.servers.push(dup);
        assert!(p.update_subscription(&id, &fetched(&[1, 2, 2, 3])));
        let ids: HashSet<&str> = p.servers.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids.len(), p.servers.len(), "ids must be unique");
        assert_eq!(p.servers_in_group(&id), 3);
    }

    #[test]
    fn newer_file_version_is_not_downgraded() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profiles.json");
        std::fs::write(&path, r#"{"version":7,"servers":[],"future_field":1}"#).unwrap();
        let p = load(&path);
        assert_eq!(p.version, 7);
        p.save(&path).unwrap();
        assert_eq!(load(&path).version, 7);
        // Older files are brought up to date.
        std::fs::write(&path, r#"{"version":0}"#).unwrap();
        assert_eq!(load(&path).version, CURRENT_VERSION);
    }

    #[test]
    fn saved_profiles_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profiles.json");
        Profiles::default().save(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn invalid_server_entries_are_dropped_on_load() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profiles.json");
        let mut p = Profiles::default();
        p.add_servers([sample(1), sample(2)]);
        let good = p.servers[0].id.clone();
        let bad = p.servers[1].id.clone();
        p.selected = Some(bad);
        p.save(&path).unwrap();
        // Hand edits: the second server gets Shadowsocks credentials, and an
        // entry with an unknown transport is appended.
        let mut json: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        json["servers"][1]["auth"] =
            serde_json::json!({ "kind": "shadowsocks", "method": "aes-256-gcm", "password": "x" });
        let mut alien = json["servers"][0].clone();
        alien["id"] = "alien".into();
        alien["transport"] = serde_json::json!({ "kind": "quic" });
        json["servers"].as_array_mut().unwrap().push(alien);
        json["servers"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!(42));
        std::fs::write(&path, serde_json::to_vec(&json).unwrap()).unwrap();

        let loaded = load(&path);
        assert_eq!(loaded.servers.len(), 1);
        assert_eq!(loaded.servers[0].id, good);
        assert_eq!(
            loaded.selected, None,
            "selection of a dropped entry is cleared"
        );
        // The kept server still builds a config.
        let cfg = crate::config::build(&crate::config::ConfigOptions::new(
            &loaded.servers[0].server,
        ));
        assert_eq!(cfg["outbounds"][0]["protocol"], "vless");
    }

    #[test]
    fn rename_validates() {
        let mut p = Profiles::default();
        p.add_servers([sample(1)]);
        let id = p.servers[0].id.clone();
        assert!(!p.rename(&id, "   "));
        assert!(p.rename(&id, "  New name "));
        assert_eq!(p.servers[0].server.name, "New name");
        assert!(!p.rename("nope", "x"));
    }

    #[test]
    fn saved_names_are_cleaned() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profiles.json");
        let mut p = Profiles::default();
        p.add_subscription("https://panel.example/sub", &fetched(&[1, 2]));
        p.servers[0].server.name = "x".repeat(2500);
        p.servers[1].server.name = "\n".into();
        p.servers[1].listed_name = Some(format!("a\u{200b}{}", "b".repeat(2500)));
        p.subscriptions[0].name = format!("\u{7}{}", "y".repeat(2500));
        p.save(&path).unwrap();
        let p = load(&path);
        assert_eq!(p.servers[0].server.name, "x".repeat(MAX_NAME_CHARS));
        assert_eq!(p.servers[1].server.name, "h2.example:2");
        let listed = format!("a{}", "b".repeat(MAX_NAME_CHARS - 1));
        assert_eq!(p.servers[1].listed_name, Some(listed));
        assert_eq!(p.subscriptions[0].name, "y".repeat(MAX_NAME_CHARS));

        let mut p = p;
        let id = p.servers[0].id.clone();
        assert!(p.rename(&id, &"z\n".repeat(2500)));
        assert_eq!(p.servers[0].server.name, "z".repeat(MAX_NAME_CHARS));
        assert!(!p.rename(&id, "\u{202e}\n"));
    }

    /// Servers named by the pairs, one endpoint per number.
    fn panel(servers: &[(&str, u16)]) -> Fetched {
        Fetched {
            servers: servers
                .iter()
                .map(|(name, n)| Server {
                    name: (*name).to_owned(),
                    ..sample(*n)
                })
                .collect(),
            ..fetched(&[])
        }
    }

    fn ids(p: &Profiles) -> Vec<String> {
        p.servers.iter().map(|e| e.id.clone()).collect()
    }

    #[test]
    fn renamed_by_panel_keeps_identity() {
        let mut p = Profiles::default();
        p.add_servers([sample(1)]);
        let sub = p.add_subscription(
            "https://x.example/sub",
            &panel(&[("10 GB", 7), ("3 days", 7), ("Rio", 7), ("Oslo", 8)]),
        );
        let before = ids(&p);
        p.selected = Some(before[4].clone());
        p.set_country(&before[4], Some("NO".into()));
        p.update_subscription(
            &sub,
            &panel(&[("9 GB", 7), ("2 days", 7), ("Rio", 7), ("Oslo 9 GB", 8)]),
        );
        assert_eq!(ids(&p), before);
        assert_eq!(p.selected.as_ref(), Some(&before[4]));
        assert_eq!(p.servers[4].country.as_deref(), Some("NO"));
        assert_eq!(p.servers[4].server.name, "Oslo 9 GB");
    }

    #[test]
    fn user_name_survives_refresh() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profiles.json");
        let mut p = Profiles::default();
        let sub = p.add_subscription(
            "https://x.example/sub",
            &panel(&[("A", 7), ("B", 7), ("C", 8)]),
        );
        let before = ids(&p);
        assert!(p.rename(&before[1], "Mine"));
        assert!(p.rename(&before[2], "Other"));
        p.save(&path).unwrap();
        let mut p = load(&path);
        // Reordered, then renamed by the panel as well.
        p.update_subscription(&sub, &panel(&[("B", 7), ("A", 7), ("C 9 GB", 8)]));
        let names = |p: &Profiles| -> Vec<(String, String)> {
            p.servers
                .iter()
                .map(|e| (e.id.clone(), e.server.name.clone()))
                .collect()
        };
        let expected = vec![
            (before[1].clone(), "Mine".to_owned()),
            (before[0].clone(), "A".to_owned()),
            (before[2].clone(), "Other".to_owned()),
        ];
        assert_eq!(names(&p), expected);
        p.update_subscription(&sub, &panel(&[("B", 7), ("A", 7), ("C 8 GB", 8)]));
        assert_eq!(names(&p), expected);
        // Back to the panel's name: it follows the panel again.
        assert!(p.rename(&before[2], "C 8 GB"));
        p.update_subscription(&sub, &panel(&[("C 7 GB", 8)]));
        assert_eq!(p.servers[0].server.name, "C 7 GB");
    }

    #[test]
    fn lost_selection_stays_in_group() {
        let mut p = Profiles::default();
        p.add_servers([sample(1)]);
        let sub = p.add_subscription(
            "https://x.example/sub",
            &panel(&[("A", 7), ("B", 8), ("B2", 8)]),
        );
        p.selected = Some(p.servers[3].id.clone());
        // One entry of the same server left: it takes the selection.
        p.update_subscription(&sub, &panel(&[("A", 7), ("B", 8)]));
        assert_eq!(p.selected_entry().unwrap().server.name, "B");
        // The server is gone: the first one of the group does.
        p.update_subscription(&sub, &panel(&[("A", 7), ("D", 9)]));
        assert_eq!(p.selected_entry().unwrap().server.name, "A");
    }

    #[test]
    fn unreadable_file_is_moved_aside() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profiles.json");
        // Reading a directory fails with an error other than "not found",
        // for root as well.
        std::fs::create_dir(&path).unwrap();
        let (p, problem) = Profiles::load_or_recover(&path);
        assert_eq!(problem, Some(LoadProblem::MovedAside));
        assert!(backup_in(dir.path()).is_dir());
        p.save(&path).unwrap();
    }

    #[test]
    fn unbacked_file_is_never_overwritten() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profiles.json");
        let lock = |mode| {
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(mode)).unwrap();
        };
        for contents in ["{", r#"{"version":1,"servers":[42]}"#] {
            std::fs::write(&path, contents).unwrap();
            lock(0o500);
            if std::fs::write(dir.path().join("probe"), "").is_ok() {
                eprintln!("skipping: running as root");
                return;
            }
            let (p, problem) = Profiles::load_or_recover(&path);
            lock(0o700);
            assert_eq!(problem, Some(LoadProblem::NotSaving));
            assert!(p.save(&path).is_err());
            assert_eq!(std::fs::read_to_string(&path).unwrap(), contents);
        }
    }

    #[test]
    fn dropped_entries_leave_a_copy() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profiles.json");
        let mut p = Profiles::default();
        p.add_servers([sample(1)]);
        let mut json = serde_json::to_value(&p).unwrap();
        json["servers"].as_array_mut().unwrap().push(42.into());
        let original = json.to_string();
        std::fs::write(&path, &original).unwrap();

        let (loaded, problem) = Profiles::load_or_recover(&path);
        assert_eq!(loaded.servers, p.servers);
        assert_eq!(problem, Some(LoadProblem::PartlyRead));
        let copy = backup_in(dir.path());
        assert_eq!(std::fs::read_to_string(&copy).unwrap(), original);
        let mode = std::fs::metadata(&copy).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        // The next start neither reports it again nor makes another copy.
        assert_eq!(Profiles::load_or_recover(&path), (loaded, None));
        assert_eq!(files_in(dir.path()).len(), 2);

        // A second loss within the same second keeps the first copy.
        std::fs::write(&path, "{").unwrap();
        Profiles::load_or_recover(&path);
        assert_eq!(files_in(dir.path()).len(), 2);
        assert_eq!(std::fs::read_to_string(&copy).unwrap(), original);
    }

    /// `profiles-v1.json` was written by the first version from the links in
    /// `subscription.txt`, without the settings its parser did not read.
    #[test]
    fn first_version_keeps_identity() {
        let links = include_str!("../tests/data/subscription.txt");
        let (servers, failed) = crate::links::parse_many(links);
        assert!(failed.is_empty(), "{failed:?}");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profiles.json");
        std::fs::write(&path, include_str!("../tests/data/profiles-v1.json")).unwrap();
        let (saved, problem) = Profiles::load_or_recover(&path);
        assert_eq!(problem, None);
        assert_eq!(saved.servers.len(), servers.len());
        let repaired = saved.servers.last().map(|e| &e.server);
        assert_eq!(repaired, servers.last(), "repaired on load");

        let before = ids(&saved);
        let sub = saved.subscriptions[0].id.clone();
        for (i, id) in before.iter().enumerate() {
            let mut p = saved.clone();
            p.selected = Some(id.clone());
            assert!(p.rename(id, "Mine"));
            let refresh = Fetched {
                servers: servers.clone(),
                ..fetched(&[])
            };
            p.update_subscription(&sub, &refresh);
            assert_eq!(ids(&p), before);
            assert_eq!(p.selected.as_ref(), Some(id));
            assert_eq!(p.servers[i].server.name, "Mine");
            assert_eq!(p.servers[i].listed(), servers[i]);
        }
    }

    /// Servers of one account behind one address, as CDN lists hold them.
    fn cdn(queries: &[&str]) -> Fetched {
        let link = |query: &&str| {
            parse_link(&format!(
                "vless://2b1e4a3c-6f7d-4e8a-9b0c-1d2e3f4a5b6c@cdn.example:443?{query}"
            ))
            .unwrap()
        };
        Fetched {
            servers: queries.iter().map(link).collect(),
            ..fetched(&[])
        }
    }

    #[test]
    fn changed_settings_keep_identity() {
        let mut p = Profiles::default();
        let sub = p.add_subscription(
            "https://x.example/sub",
            &cdn(&["type=ws&path=/a#A", "type=ws&path=/b#B"]),
        );
        let before = ids(&p);
        p.selected = Some(before[1].clone());
        p.rename(&before[1], "Mine");
        for changed in [
            ["type=ws&path=/a2#A", "type=ws&path=/b2#B"],
            // The settings of one pass to the other: the names decide.
            ["type=ws&path=/b2#A", "type=ws&path=/a2#B"],
            ["type=tcp#A", "type=tcp&flow=xtls-rprx-vision#B"],
        ] {
            p.update_subscription(&sub, &cdn(&changed));
            assert_eq!(ids(&p), before, "{changed:?}");
            assert_eq!(p.selected.as_ref(), Some(&before[1]));
            assert_eq!(p.servers[1].server.name, "Mine");
        }
    }

    #[test]
    fn other_servers_get_new_identity() {
        for (old, new) in [
            // Removed, and another one of the same account added.
            (vec!["sni=br.example#Brazil"], vec!["sni=us.example#USA"]),
            // The name repeats on one side: the first is identical, so the
            // second must not pass for it.
            (
                vec!["sni=a.example#A", "sni=b.example#A"],
                vec!["sni=a.example#A", "sni=c.example#A"],
            ),
            (
                vec!["sni=a.example#A"],
                vec!["sni=b.example#A", "sni=c.example#A"],
            ),
        ] {
            let tls = |queries: &[&str]| {
                let queries: Vec<String> = queries
                    .iter()
                    .map(|q| format!("security=tls&{q}"))
                    .collect();
                cdn(&queries.iter().map(String::as_str).collect::<Vec<_>>())
            };
            let mut p = Profiles::default();
            let sub = p.add_subscription("https://x.example/sub", &tls(&old));
            let last = p.servers.last().unwrap().id.clone();
            p.rename(&last, "Mine");
            p.update_subscription(&sub, &tls(&new));
            assert!(!ids(&p).contains(&last), "{old:?} {new:?}");
            assert!(p.servers.iter().all(|e| e.server.name != "Mine"));
        }
    }

    #[test]
    fn settings_are_no_credentials() {
        for (old, new) in [
            (
                "vless://u@h.example:1#N",
                "vless://u@h.example:1?flow=xtls-rprx-vision#N",
            ),
            (
                "vmess://u@h.example:1?encryption=auto&aid=4#N",
                "vmess://u@h.example:1?encryption=zero#N",
            ),
            (
                "wireguard://k@h.example:1?publickey=p#N",
                "wireguard://k@h.example:1?publickey=p&address=10.0.0.2/32&reserved=1,2,3&mtu=1280#N",
            ),
        ] {
            let fetch = |link| Fetched {
                servers: vec![parse_link(link).unwrap()],
                ..fetched(&[])
            };
            let mut p = Profiles::default();
            let sub = p.add_subscription("https://x.example/sub", &fetch(old));
            let before = ids(&p);
            p.update_subscription(&sub, &fetch(new));
            assert_eq!(ids(&p), before, "{new}");
        }
    }

    #[test]
    fn unrepairable_address_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profiles.json");
        let mut p = Profiles::default();
        p.add_servers([sample(1)]);
        p.servers[0].server.address = "fe80::1%25eth0".into();
        p.save(&path).unwrap();
        assert_eq!(Profiles::load_or_recover(&path), (p, None));
    }

    #[test]
    fn unreadable_settings_take_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profiles.json");
        let mut p = Profiles::default();
        p.add_servers([sample(1)]);
        let sub = p.add_subscription("https://x.example/sub", &fetched(&[2]));
        p.dns = "https://dns.example/dns-query".into();
        p.auto_select = true;
        p.local_port = 3000;
        let block = RouteRule {
            pattern: "ads.example".into(),
            target: RuleTarget::Block,
        };
        p.custom_rules = vec![block.clone()];
        let good = serde_json::to_value(&p).unwrap();

        let mut mode = good.clone();
        mode["apply_mode"] = "teleport".into();
        let mut port = good.clone();
        port["local_port"] = 70000.into();
        let mut rule = good.clone();
        let odd = serde_json::json!({ "pattern": "x.example", "target": "mirror" });
        rule["custom_rules"].as_array_mut().unwrap().push(odd);
        let mut subscription = good.clone();
        subscription["subscriptions"][0]["url"] = 7.into();
        let mut servers = good;
        servers["servers"] = serde_json::json!({});

        let with_port = |local_port| Profiles {
            local_port,
            ..p.clone()
        };
        let mut ungrouped = with_port(3000);
        ungrouped.subscriptions.clear();
        ungrouped.servers[1].group = None;
        let mut empty = with_port(3000);
        empty.servers.clear();
        empty.selected = None;
        for (json, expected) in [
            (mode, with_port(3000)),
            (port, with_port(crate::DEFAULT_LOCAL_PORT)),
            (rule, with_port(3000)),
            (subscription, ungrouped),
            (servers, empty),
        ] {
            let original = json.to_string();
            std::fs::write(&path, &original).unwrap();
            let (loaded, problem) = Profiles::load_or_recover(&path);
            assert_eq!(loaded, expected, "{original}");
            assert_eq!(problem, Some(LoadProblem::PartlyRead), "{original}");
            assert!(
                files_in(dir.path())
                    .iter()
                    .any(|f| std::fs::read_to_string(f).unwrap() == original)
            );
            assert_eq!(Profiles::load_or_recover(&path), (loaded, None));
        }
        assert_eq!(p.servers_in_group(&sub), 1);
        assert_eq!(p.custom_rules, [block]);
    }

    #[test]
    fn json_without_object_is_moved_aside() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profiles.json");
        for contents in ["[]", "7", "null", "\"x\""] {
            std::fs::write(&path, contents).unwrap();
            let (p, problem) = Profiles::load_or_recover(&path);
            assert_eq!(p, Profiles::default());
            assert_eq!(problem, Some(LoadProblem::MovedAside), "{contents}");
            assert!(!path.exists());
        }
    }
}
