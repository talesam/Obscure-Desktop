//! Tunnel-mode plumbing: does the Xray binary have the file capabilities it
//! needs to open a TUN device, and can it have them at all (a `nosuid`
//! mount ignores file capabilities)?

use std::ffi::{CString, c_char, c_int, c_void};
use std::fs::File;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use crate::error::{Error, Result};
use crate::probe::TUNNEL_TARGETS;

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
    fn socket(domain: c_int, kind: c_int, protocol: c_int) -> c_int;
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

/// The interface the kernel sends traffic for `to` through, by its index, after
/// every rule, table and metric. Other VPNs win over the tunnel in any of them.
fn outgoing_interface(to: Ipv4Addr) -> Option<u32> {
    const AF_NETLINK: c_int = 16;
    const SOCK_RAW_CLOEXEC: c_int = 0o2_000_003;
    const RTM_NEWROUTE: u16 = 24;
    const RTM_GETROUTE: u16 = 26;
    const NLM_F_REQUEST: u16 = 1;
    const AF_INET: u8 = 2;
    const RTA_DST: u16 = 1;

    // SAFETY: takes no pointers.
    let fd = unsafe { socket(AF_NETLINK, SOCK_RAW_CLOEXEC, 0) };
    if fd < 0 {
        return None;
    }
    // SAFETY: the kernel just handed out `fd`, and nothing else has it.
    let mut kernel = File::from(unsafe { OwnedFd::from_raw_fd(fd) });

    let mut request = Vec::with_capacity(36);
    // nlmsghdr: length, type, flags, sequence, port.
    request.extend(36u32.to_ne_bytes());
    request.extend(RTM_GETROUTE.to_ne_bytes());
    request.extend(NLM_F_REQUEST.to_ne_bytes());
    request.extend([0; 8]);
    // rtmsg: family, bits of the destination, and the rest left to the kernel.
    request.extend([AF_INET, 32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    // rtattr: length, type, value.
    request.extend(8u16.to_ne_bytes());
    request.extend(RTA_DST.to_ne_bytes());
    request.extend(to.octets());
    kernel.write_all(&request).ok()?;
    // The kernel answered before the write returned.
    let mut answer = [0; 4096];
    let len = kernel.read(&mut answer).ok()?;
    let answer = answer.get(..len)?;
    (answer.get(4..6)? == RTM_NEWROUTE.to_ne_bytes())
        .then(|| answer.get(28..).and_then(output_interface))
        .flatten()
}

/// Finds `RTA_OIF` among the attributes of a route.
fn output_interface(mut attributes: &[u8]) -> Option<u32> {
    const RTA_OIF: u16 = 4;
    loop {
        let (head, _) = attributes.split_first_chunk::<4>()?;
        let len = usize::from(u16::from_ne_bytes([head[0], head[1]]));
        if u16::from_ne_bytes([head[2], head[3]]) == RTA_OIF {
            let index = attributes.get(4..len)?.try_into().ok()?;
            return Some(u32::from_ne_bytes(index));
        }
        attributes = attributes.get(len.max(4).next_multiple_of(4)..)?;
    }
}

/// `true` when the IPv4 traffic to the internet leaves through `iface`.
fn gets_the_traffic(iface: &str) -> bool {
    let index = std::fs::read_to_string(format!("/sys/class/net/{iface}/ifindex"))
        .ok()
        .and_then(|index| index.trim().parse().ok());
    // One of them may have a route of its own.
    index.is_some()
        && TUNNEL_TARGETS.iter().any(|target| match target.ip() {
            IpAddr::V4(address) => outgoing_interface(address) == index,
            IpAddr::V6(_) => false,
        })
}

/// Waits until the traffic goes through `iface`, for which Xray sets up a route
/// right after it starts.
///
/// # Errors
///
/// [`Error::StartTimeout`] when that does not happen within `timeout`.
pub async fn wait_until_routed(iface: &str, timeout: Duration) -> Result<()> {
    let deadline = tokio::time::Instant::now() + timeout;
    while !gets_the_traffic(iface) {
        if tokio::time::Instant::now() >= deadline {
            return Err(Error::StartTimeout(format!(
                "tunnel {iface}: the traffic takes another route"
            )));
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    Ok(())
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
    fn kernel_names_the_interface() {
        let loopback = std::fs::read_to_string("/sys/class/net/lo/ifindex").unwrap();
        assert_eq!(
            outgoing_interface(Ipv4Addr::LOCALHOST),
            loopback.trim().parse().ok()
        );
        // Only this computer is there.
        assert!(!gets_the_traffic("lo"));
    }

    #[test]
    fn cut_attributes_are_refused() {
        // A table (RTA_TABLE, 15) before the interface 7.
        let route = [
            [8u16, 15, 254, 0].map(u16::to_ne_bytes).concat(),
            [8u16, 4].map(u16::to_ne_bytes).concat(),
            7u32.to_ne_bytes().to_vec(),
        ]
        .concat();
        assert_eq!(output_interface(&route), Some(7));
        for len in 0..route.len() {
            assert_eq!(output_interface(&route[..len]), None, "{len}");
        }
        for len in 0..8u16 {
            let head = [len, 4].map(u16::to_ne_bytes).concat();
            assert_eq!(output_interface(&head), None, "{len}");
        }
    }

    #[tokio::test]
    async fn wait_until_routed_times_out_without_route() {
        let err = wait_until_routed("nonexistent0", Duration::from_millis(600))
            .await
            .unwrap_err();
        assert!(matches!(err, Error::StartTimeout(ref m) if m.starts_with("tunnel nonexistent0")));
    }

    #[test]
    fn grant_command_shape() {
        let cmd = grant_command(
            Path::new("/usr/lib/obscure/obscure-helper"),
            Path::new("/x/xray"),
        );
        // A run of the tests may put a stub in its place.
        let pkexec = std::env::var("OBSCURE_PKEXEC").unwrap_or_else(|_| "pkexec".into());
        assert_eq!(cmd.get_program(), pkexec.as_str());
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
