//! Tunnel-mode plumbing: does the Xray binary have the file capabilities it
//! needs to open a TUN device, and can it have them at all (a `nosuid`
//! mount ignores file capabilities)?

use std::ffi::{CString, c_char, c_void};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use futures_util::stream::FuturesUnordered;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::error::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapStatus {
    /// All required capabilities are set.
    Granted,
    /// Missing or incomplete capabilities.
    Missing,
    /// Could not determine (missing or unreadable file…).
    Unknown,
}

unsafe extern "C" {
    fn getxattr(path: *const c_char, name: *const c_char, value: *mut c_void, size: usize)
    -> isize;
}

/// Reads the file capabilities of `xray`.
pub fn capabilities(xray: &Path) -> CapStatus {
    const ENODATA: i32 = 61;
    let Ok(path) = CString::new(xray.as_os_str().as_bytes()) else {
        return CapStatus::Unknown;
    };
    let mut raw = [0u8; 64];
    // SAFETY: both strings are NUL-terminated and `raw` is writable for the
    // length passed.
    let len = unsafe {
        getxattr(
            path.as_ptr(),
            c"security.capability".as_ptr(),
            raw.as_mut_ptr().cast(),
            raw.len(),
        )
    };
    match usize::try_from(len) {
        Ok(len) => parse_capability(&raw[..len]),
        Err(_) if std::io::Error::last_os_error().raw_os_error() == Some(ENODATA) => {
            CapStatus::Missing
        }
        Err(_) => CapStatus::Unknown,
    }
}

/// Reads a `vfs_cap_data` revision 2, the layout the helper writes. Revision
/// 3 is only seen for a grant made in another user namespace, which the
/// kernel ignores here.
fn parse_capability(raw: &[u8]) -> CapStatus {
    const REVISION_2_EFFECTIVE: u32 = 0x0200_0001;
    const NET_ADMIN_AND_RAW: u32 = 1 << 12 | 1 << 13;
    let word = |i: usize| {
        raw.get(i..i + 4)
            .and_then(|b| b.try_into().ok())
            .map(u32::from_le_bytes)
    };
    match (raw.len(), word(0), word(4)) {
        (20, Some(REVISION_2_EFFECTIVE), Some(permitted))
            if permitted & NET_ADMIN_AND_RAW == NET_ADMIN_AND_RAW =>
        {
            CapStatus::Granted
        }
        _ => CapStatus::Missing,
    }
}

/// `true` when the filesystem holding `path` is mounted `nosuid`; file
/// capabilities are ignored there, so `setcap` cannot help.
pub fn is_nosuid(path: &Path) -> bool {
    let Ok(mounts) = std::fs::read_to_string("/proc/self/mounts") else {
        return false;
    };
    is_nosuid_in(path, &mounts)
}

/// Of several mounts on one point the last is the visible one.
pub fn is_nosuid_in(path: &Path, mounts: &str) -> bool {
    let path = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let mut best: Option<(PathBuf, bool)> = None;
    for line in mounts.lines() {
        let mut parts = line.split_whitespace();
        let (Some(_dev), Some(mount), Some(_fs), Some(opts)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let mount = PathBuf::from(mount.replace("\\040", " "));
        if path.starts_with(&mount)
            && best
                .as_ref()
                .is_none_or(|(m, _)| mount.as_os_str().len() >= m.as_os_str().len())
        {
            let nosuid = opts.split(',').any(|o| o == "nosuid");
            best = Some((mount, nosuid));
        }
    }
    best.map(|(_, n)| n).unwrap_or(false)
}

/// `true` when the kernel has an IPv4 default route through `iface`
/// (parsed from `/proc/net/route`, no privileges needed).
pub fn has_default_route(iface: &str) -> bool {
    std::fs::read_to_string("/proc/net/route")
        .map(|t| has_default_route_in(iface, &t))
        .unwrap_or(false)
}

pub fn has_default_route_in(iface: &str, table: &str) -> bool {
    table.lines().skip(1).any(|line| {
        let mut f = line.split_whitespace();
        matches!((f.next(), f.next()), (Some(i), Some("00000000")) if i == iface)
    })
}

/// Public TLS servers of separate operators; one of them answering is enough.
pub const PROBES: [SocketAddr; 2] = [
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443),
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 443),
];

/// Longest wait for one round of probes.
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// `true` when `server` sends anything back to a TLS greeting. Xray completes
/// the TCP handshake of a tunneled connection by itself, so only received
/// bytes prove that the far end was reached. The certificate is not looked at.
async fn answers(server: SocketAddr) -> bool {
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    let mut hello = Vec::new();
    if rustls::ClientConnection::new(Arc::new(config), server.ip().into())
        .map_err(std::io::Error::other)
        .and_then(|mut tls| tls.write_tls(&mut hello))
        .is_err()
    {
        return false;
    }
    let Ok(mut stream) = tokio::net::TcpStream::connect(server).await else {
        return false;
    };
    stream.write_all(&hello).await.is_ok() && stream.read_u8().await.is_ok()
}

/// `true` as soon as one of `probes` answers.
async fn any_answers(probes: &[SocketAddr], timeout: Duration) -> bool {
    let answered = probes
        .iter()
        .map(|p| answers(*p))
        .collect::<FuturesUnordered<_>>()
        .any(std::future::ready);
    tokio::time::timeout(timeout, answered)
        .await
        .unwrap_or(false)
}

/// Waits until the tunnel is really usable: the default route points at
/// `iface` and one of `probes` answers through it. Returns
/// `Err(StartTimeout)` if that does not happen within `timeout`.
///
/// # Errors
///
/// [`Error::StartTimeout`], saying whether the route or the traffic is missing.
pub async fn wait_until_routed(
    iface: &str,
    probes: &[SocketAddr],
    timeout: Duration,
) -> Result<()> {
    crate::init_crypto();
    let deadline = tokio::time::Instant::now() + timeout;
    let mut routed = false;
    loop {
        if !routed {
            routed = has_default_route(iface);
        }
        if routed && any_answers(probes, PROBE_TIMEOUT).await {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(Error::StartTimeout(format!(
                "tunnel {iface}: {}",
                if routed {
                    "route present but no traffic passes"
                } else {
                    "no default route"
                }
            )));
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// Builds the privileged command that grants the capabilities through
/// polkit: `pkexec <helper> grant-tun <xray>`. The helper only accepts a
/// canonical path (no symlink anywhere), so `$HOME` behind a symlink such as
/// `/home -> /var/home` is resolved here.
pub fn grant_command(helper: &Path, xray: &Path) -> Command {
    // `OBSCURE_PKEXEC` lets tests replace pkexec with a stub.
    let pkexec = std::env::var("OBSCURE_PKEXEC").unwrap_or_else(|_| "pkexec".into());
    let xray = std::fs::canonicalize(xray).unwrap_or_else(|_| xray.to_path_buf());
    let mut cmd = Command::new(pkexec);
    cmd.arg(helper).arg("grant-tun").arg(xray);
    cmd
}

/// Runs the grant command asynchronously and re-checks the capabilities.
///
/// # Errors
///
/// [`Error::TunDismissed`] when the user closes the prompt; [`Error::Tun`] on a
/// `nosuid` filesystem or when the helper fails.
pub async fn grant(helper: &Path, xray: &Path) -> Result<CapStatus> {
    if is_nosuid(xray) {
        return Err(Error::Tun(format!(
            "{} is on a nosuid filesystem; file capabilities are ignored there",
            xray.display()
        )));
    }
    let mut cmd = tokio::process::Command::from(grant_command(helper, xray));
    // Cancelling the connection drops this future: close the prompt too.
    cmd.kill_on_drop(true);
    let out = cmd.output().await.map_err(|e| Error::io(helper, e))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        // pkexec: 126 = dismissed, 127 = not authorised.
        return Err(match out.status.code() {
            Some(126) => Error::TunDismissed,
            _ => Error::Tun(if stderr.is_empty() {
                format!("pkexec exited with {}", out.status)
            } else {
                stderr
            }),
        });
    }
    Ok(capabilities(xray))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_values() {
        // What `setcap cap_net_admin,cap_net_raw,cap_net_bind_service+ep` writes.
        let granted = [
            1, 0, 0, 2, 0, 0x34, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        assert_eq!(parse_capability(&granted), CapStatus::Granted);
        let with = |at: usize, byte: u8| {
            let mut raw = granted;
            raw[at] = byte;
            raw
        };
        let mut other_namespace = with(3, 3).to_vec();
        other_namespace.extend(1000u32.to_le_bytes());
        for (case, raw) in [
            ("no net_raw", with(5, 0x14).to_vec()),
            ("no net_admin", with(5, 0x24).to_vec()),
            ("not effective", with(0, 0).to_vec()),
            ("another user namespace", other_namespace),
            ("truncated", granted[..12].to_vec()),
            ("empty", Vec::new()),
        ] {
            assert_eq!(parse_capability(&raw), CapStatus::Missing, "{case}");
        }
    }

    #[test]
    fn capability_status_of_files() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("xray");
        assert_eq!(capabilities(&file), CapStatus::Unknown);
        std::fs::write(&file, b"x").unwrap();
        assert_eq!(capabilities(&file), CapStatus::Missing);
    }

    #[test]
    fn nosuid_detection_uses_longest_mount() {
        let mounts = "\
/dev/a / btrfs rw,relatime 0 0
/dev/b /home btrfs rw,noatime 0 0
tmpfs /home/u/.local/share/flatpak tmpfs rw,nosuid,nodev 0 0
/dev/c /mnt/with\\040space ext4 rw,nosuid 0 0
";
        assert!(!is_nosuid_in(
            Path::new("/home/u/.local/share/obscure/core/xray"),
            mounts
        ));
        assert!(is_nosuid_in(
            Path::new("/home/u/.local/share/flatpak/app/xray"),
            mounts
        ));
        assert!(is_nosuid_in(Path::new("/mnt/with space/xray"), mounts));
        assert!(!is_nosuid_in(Path::new("/usr/bin/xray"), mounts));
        let stacked = "/dev/a /home ext4 rw 0 0\n/dev/b /home ext4 rw,nosuid 0 0\n";
        assert!(is_nosuid_in(Path::new("/home/u/xray"), stacked));
    }

    #[test]
    fn default_route_parsing() {
        let table = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
obscure0\t00000000\t00000000\t0001\t0\t0\t1\t00000000\t0\t0\t0
wlp2s0\t00000000\t0144A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0
wlp2s0\t0044A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0
";
        assert!(has_default_route_in("obscure0", table));
        assert!(has_default_route_in("wlp2s0", table));
        assert!(!has_default_route_in("tun9", table));
        assert!(!has_default_route_in("obscure0", "Iface\tDestination\n"));
    }

    #[tokio::test]
    async fn wait_until_routed_times_out_without_route() {
        let err = wait_until_routed("nonexistent0", &[], Duration::from_millis(600))
            .await
            .unwrap_err();
        assert!(matches!(err, Error::StartTimeout(ref m) if m.contains("no default route")));
    }

    #[tokio::test]
    async fn accepted_connection_is_no_answer() {
        crate::init_crypto();
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let silent_addr = silent.local_addr().unwrap();
        assert!(!any_answers(&[silent_addr], Duration::from_millis(300)).await);

        let talking = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let talking_addr = talking.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = talking.accept().await.unwrap();
            // A TLS handshake record is what opens a greeting.
            assert_eq!(sock.read_u8().await.unwrap(), 0x16);
            sock.write_all(b"\x15").await.unwrap();
        });
        assert!(any_answers(&[silent_addr, talking_addr], Duration::from_secs(5)).await);
    }

    #[test]
    fn grant_command_shape() {
        let cmd = grant_command(
            Path::new("/usr/lib/obscure/obscure-helper"),
            Path::new("/x/xray"),
        );
        assert_eq!(cmd.get_program(), "pkexec");
        let args: Vec<_> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args,
            ["/usr/lib/obscure/obscure-helper", "grant-tun", "/x/xray"]
        );
    }

    #[test]
    fn grant_command_resolves_symlinked_home() {
        let dir = tempfile::tempdir().unwrap();
        let real = std::fs::canonicalize(dir.path()).unwrap().join("var-home");
        let core = real.join("obscure/core");
        std::fs::create_dir_all(&core).unwrap();
        std::fs::write(core.join("xray"), b"x").unwrap();
        let home = dir.path().join("home");
        std::os::unix::fs::symlink(&real, &home).unwrap();
        let cmd = grant_command(Path::new("/h"), &home.join("obscure/core/xray"));
        let last = cmd.get_args().last().unwrap().to_owned();
        assert_eq!(Path::new(&last), core.join("xray"));
    }
}
