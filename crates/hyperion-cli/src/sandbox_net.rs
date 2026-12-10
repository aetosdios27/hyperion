//! `--strict` network isolation (v0.4): the agent runs in a fresh user + network + PID
//! namespace whose only interface is `lo`, so no external address is routable at all.
//! Hyperion's own listeners are re-exposed inside the namespace on their exact address by a
//! forwarder (the namespace's PID 1) that relays each connection to a per-run UNIX socket
//! served by the parent `hyperion run`.
//!
//! Landlock's TCP rule (port-only, address-agnostic) stays on as defence in depth.
//!
//! Everything here is safe Rust: `unshare` via `nix`, uid/gid maps via `/proc/self/*_map`,
//! `lo` up via a hand-built `RTM_NEWLINK` netlink request over a `rustix` socket.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Result, bail};

/// Test hook: when truthy, unprivileged user namespaces are treated as unavailable. It can
/// only make Hyperion refuse more, never isolate less.
pub const SIMULATE_NO_USERNS_ENV: &str = "HYPERION_STRICT_SIMULATE_NO_USERNS";
/// Hidden subcommand that only checks network isolation works here (exit 0) or not (125).
pub const PROBE_NETNS_SUBCOMMAND: &str = "__sandbox-probe-netns";
/// Upper bound on concurrently relayed connections per forwarder process.
pub const MAX_FORWARD_CONNECTIONS: usize = 256;
/// `sun_path` is 108 bytes including the NUL terminator.
pub const MAX_UNIX_SOCKET_PATH: usize = 107;

/// The per-listener UNIX socket path inside a run's forward directory, e.g.
/// `127.0.0.1_8080.sock` or `___1__8080.sock` for `[::1]:8080`.
pub fn forward_socket_path(dir: &Path, addr: SocketAddr) -> PathBuf {
    let name: String = addr
        .to_string()
        .chars()
        .map(|c| if matches!(c, ':' | '[' | ']') { '_' } else { c })
        .collect();
    dir.join(format!("{name}.sock"))
}

/// The address the parent relay dials for a forwarded listener: the listener itself, or
/// the loopback of the same family when it listens on the unspecified address.
pub fn dial_addr(addr: SocketAddr) -> SocketAddr {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    match addr.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => {
            SocketAddr::new(Ipv4Addr::LOCALHOST.into(), addr.port())
        }
        IpAddr::V6(ip) if ip.is_unspecified() => {
            SocketAddr::new(Ipv6Addr::LOCALHOST.into(), addr.port())
        }
        _ => addr,
    }
}

/// Validates a netlink ACK for request `seq`: it must come from the kernel (`sender_pid`
/// 0), be an `NLMSG_ERROR` carrying our sequence number, and report success.
pub fn parse_netlink_ack(reply: &[u8], seq: u32, sender_pid: u32) -> Result<()> {
    const NLMSG_ERROR: u16 = 2;
    if sender_pid != 0 {
        bail!("netlink reply not from the kernel");
    }
    let field = |range: std::ops::Range<usize>| {
        reply
            .get(range)
            .ok_or_else(|| anyhow::anyhow!("short netlink reply"))
    };
    let len = field(0..4).map(|b| u32::from_ne_bytes([b[0], b[1], b[2], b[3]]))?;
    let ty = field(4..6).map(|b| u16::from_ne_bytes([b[0], b[1]]))?;
    let got_seq = field(8..12).map(|b| u32::from_ne_bytes([b[0], b[1], b[2], b[3]]))?;
    let code = field(16..20).map(|b| i32::from_ne_bytes([b[0], b[1], b[2], b[3]]))?;
    if usize::try_from(len).map_or(true, |l| l < 20 || l > reply.len()) {
        bail!("malformed netlink reply");
    }
    if ty != NLMSG_ERROR {
        bail!("unexpected netlink reply type {ty}");
    }
    if got_seq != seq {
        bail!("netlink reply for another request (seq {got_seq})");
    }
    if code != 0 {
        bail!(
            "RTM_NEWLINK failed: {}",
            std::io::Error::from_raw_os_error(code.saturating_neg())
        );
    }
    Ok(())
}

/// Validates that a forward socket path fits in `sun_path` (fail closed otherwise).
pub fn check_socket_path(path: &Path) -> Result<()> {
    if path.as_os_str().len() > MAX_UNIX_SOCKET_PATH {
        bail!(
            "strict sandbox: forward socket path {} is longer than {MAX_UNIX_SOCKET_PATH} bytes; \
             use a shorter HYPERION_HOME",
            path.display()
        );
    }
    Ok(())
}

/// The name to `bind` / `connect` a forward socket by. On Linux it goes through an open
/// descriptor of the forward directory (`/proc/self/fd/<n>/<addr>.sock`), so it fits
/// `sun_path` however deep `HYPERION_HOME` is, while the socket itself stays inside that
/// directory (hidden from the agent). The path is only valid while this value is alive.
#[cfg(unix)]
pub struct ForwardSocket {
    path: PathBuf,
    #[cfg(target_os = "linux")]
    _dir: std::os::fd::OwnedFd,
}

#[cfg(unix)]
impl ForwardSocket {
    pub fn open(dir: &Path, addr: SocketAddr) -> Result<Self> {
        #[cfg(target_os = "linux")]
        let (fd, base) = {
            use std::os::fd::AsRawFd;

            use rustix::fs::{Mode, OFlags};
            let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            let fd = rustix::fs::open(dir, flags, Mode::empty()).map_err(|e| {
                anyhow::anyhow!(
                    "strict sandbox: cannot open the forward socket directory {}: {e}",
                    dir.display()
                )
            })?;
            let base = PathBuf::from(format!("/proc/self/fd/{}", fd.as_raw_fd()));
            (fd, base)
        };
        #[cfg(not(target_os = "linux"))]
        let base = dir.to_path_buf();
        let path = forward_socket_path(&base, addr);
        check_socket_path(&path)?;
        Ok(Self {
            path,
            #[cfg(target_os = "linux")]
            _dir: fd,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Human explanation of why unprivileged user namespaces are unavailable, from sysctls.
pub fn userns_diagnosis() -> Option<String> {
    let read = |p: &str| std::fs::read_to_string(p).ok().map(|s| s.trim().to_owned());
    if read("/proc/sys/kernel/unprivileged_userns_clone").as_deref() == Some("0") {
        return Some("sysctl kernel.unprivileged_userns_clone=0".to_owned());
    }
    if read("/proc/sys/user/max_user_namespaces").as_deref() == Some("0") {
        return Some("sysctl user.max_user_namespaces=0".to_owned());
    }
    if read("/proc/sys/kernel/apparmor_restrict_unprivileged_userns").as_deref() == Some("1") {
        return Some(
            "AppArmor restricts unprivileged user namespaces \
             (kernel.apparmor_restrict_unprivileged_userns=1)"
                .to_owned(),
        );
    }
    None
}

fn simulated_unavailable() -> bool {
    std::env::var(SIMULATE_NO_USERNS_ENV)
        .is_ok_and(|v| matches!(v.trim(), "1" | "true" | "yes" | "on"))
}

/// Parent-side check (`hyperion run --strict`, `hyp doctor`): runs this binary's
/// [`PROBE_NETNS_SUBCOMMAND`] in a child (namespaces must be created single-threaded) and
/// reports whether isolation works. Bounded by a timeout; any failure is an `Err`.
pub fn probe_network_isolation() -> Result<()> {
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::time::Duration;

    if simulated_unavailable() {
        bail!(
            "unprivileged user namespaces are unavailable (simulated by {SIMULATE_NO_USERNS_ENV})"
        );
    }
    let exe = std::env::current_exe()
        .map_err(|e| anyhow::anyhow!("cannot locate the hyperion binary: {e}"))?;
    let mut child = Command::new(exe)
        .arg(PROBE_NETNS_SUBCOMMAND)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| anyhow::anyhow!("cannot run the network isolation probe: {e}"))?;
    let mut stderr = child.stderr.take();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut msg = String::new();
        if let Some(err) = stderr.as_mut() {
            let _ = err.take(4096).read_to_string(&mut msg);
        }
        let _ = tx.send(msg);
    });
    let msg = match rx.recv_timeout(Duration::from_secs(10)) {
        Ok(msg) => msg,
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            bail!("the network isolation probe timed out");
        }
    };
    let status = child
        .wait()
        .map_err(|e| anyhow::anyhow!("network isolation probe failed: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        let msg = msg.trim();
        let msg = msg.strip_prefix("hyperion: ").unwrap_or(msg);
        bail!(
            "{}",
            if msg.is_empty() {
                "network isolation probe failed"
            } else {
                msg
            }
        )
    }
}

#[cfg(target_os = "linux")]
pub use linux::{isolate_network, probe_netns_main, start_forwarders};

#[cfg(target_os = "linux")]
mod linux {
    use std::io::{Read, Write};
    use std::net::{Shutdown, TcpListener, TcpStream};
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::process::ExitCode;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use anyhow::{Result, anyhow, bail};

    use super::{
        ForwardSocket, MAX_FORWARD_CONNECTIONS, parse_netlink_ack, simulated_unavailable,
        userns_diagnosis,
    };

    const RTM_NEWLINK: u16 = 16;
    const NLM_F_REQUEST: u16 = 0x1;
    const NLM_F_ACK: u16 = 0x4;
    const IFF_UP: u32 = 0x1;
    const NETLINK_SEQ: u32 = 1;

    fn userns_error(step: &str, err: impl std::fmt::Display) -> anyhow::Error {
        match userns_diagnosis() {
            Some(cause) => anyhow!(
                "strict sandbox: cannot isolate the network ({step}: {err}); \
                 unprivileged user namespaces are unavailable: {cause}"
            ),
            None => anyhow!(
                "strict sandbox: cannot isolate the network ({step}: {err}); \
                 unprivileged user namespaces are unavailable or restricted here"
            ),
        }
    }

    /// Moves the calling (single-threaded) process into a new user + network namespace,
    /// keeps its uid/gid, makes every mount private to a new mount namespace, and brings
    /// `lo` up. After this, only loopback is routable. Its
    /// children are born into a new PID namespace (the first one becomes its init), and
    /// the caller can no longer create threads.
    pub fn isolate_network() -> Result<()> {
        use nix::sched::{CloneFlags, unshare};
        if simulated_unavailable() {
            return Err(userns_error(
                "unshare",
                format!("simulated by {}", super::SIMULATE_NO_USERNS_ENV),
            ));
        }
        let uid = rustix::process::getuid().as_raw();
        let gid = rustix::process::getgid().as_raw();
        unshare(
            CloneFlags::CLONE_NEWUSER
                | CloneFlags::CLONE_NEWNET
                | CloneFlags::CLONE_NEWPID
                | CloneFlags::CLONE_NEWNS,
        )
        .map_err(|e| userns_error("unshare", e))?;
        std::fs::write("/proc/self/setgroups", "deny").map_err(|e| userns_error("setgroups", e))?;
        std::fs::write("/proc/self/uid_map", format!("{uid} {uid} 1"))
            .map_err(|e| userns_error("uid_map", e))?;
        std::fs::write("/proc/self/gid_map", format!("{gid} {gid} 1"))
            .map_err(|e| userns_error("gid_map", e))?;
        // Private mount namespace: masks mounted later never propagate to the host.
        nix::mount::mount(
            None::<&str>,
            "/",
            None::<&str>,
            nix::mount::MsFlags::MS_REC | nix::mount::MsFlags::MS_PRIVATE,
            None::<&str>,
        )
        .map_err(|e| userns_error("private mounts", e))?;
        bring_loopback_up().map_err(|e| userns_error("loopback", e))
    }

    fn bring_loopback_up() -> Result<()> {
        use rustix::net::netlink::SocketAddrNetlink;
        use rustix::net::sockopt::{Timeout, set_socket_timeout};
        use rustix::net::{
            AddressFamily, RecvFlags, SendFlags, SocketType, recvfrom, sendto, socket,
        };

        let inet = socket(AddressFamily::INET, SocketType::DGRAM, None)?;
        let index = rustix::net::netdevice::name_to_index(&inet, "lo")?;
        let index = i32::try_from(index).map_err(|_| anyhow!("invalid lo ifindex"))?;

        let nl = socket(AddressFamily::NETLINK, SocketType::RAW, None)?;
        let mut msg = Vec::with_capacity(32);
        msg.extend_from_slice(&32u32.to_ne_bytes()); // nlmsg_len
        msg.extend_from_slice(&RTM_NEWLINK.to_ne_bytes()); // nlmsg_type
        msg.extend_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes()); // nlmsg_flags
        msg.extend_from_slice(&NETLINK_SEQ.to_ne_bytes()); // nlmsg_seq
        msg.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_pid
        msg.push(0); // ifi_family = AF_UNSPEC
        msg.push(0); // pad
        msg.extend_from_slice(&0u16.to_ne_bytes()); // ifi_type
        msg.extend_from_slice(&index.to_ne_bytes()); // ifi_index
        msg.extend_from_slice(&IFF_UP.to_ne_bytes()); // ifi_flags
        msg.extend_from_slice(&IFF_UP.to_ne_bytes()); // ifi_change
        sendto(&nl, &msg, SendFlags::empty(), &SocketAddrNetlink::new(0, 0))?;

        set_socket_timeout(&nl, Timeout::Recv, Some(std::time::Duration::from_secs(5)))?;
        let mut buf = [0u8; 512];
        let (n, _, from) = recvfrom(&nl, &mut buf, RecvFlags::empty())?;
        let sender = from
            .and_then(|a| SocketAddrNetlink::try_from(a).ok())
            .map(|a| a.pid())
            .ok_or_else(|| anyhow!("netlink reply without a kernel sender"))?;
        let reply = buf.get(..n).ok_or_else(|| anyhow!("short netlink reply"))?;
        parse_netlink_ack(reply, NETLINK_SEQ, sender)
    }

    /// Binds every listener address (in the current, isolated namespace) and relays each
    /// accepted connection to its socket in `dir`. Threads end with the process.
    pub fn start_forwarders(
        dir: Option<&Path>,
        addrs: &std::collections::BTreeSet<std::net::SocketAddr>,
    ) -> Result<()> {
        if addrs.is_empty() {
            return Ok(());
        }
        let Some(dir) = dir else {
            bail!("strict sandbox: forwarded listeners require a forward directory");
        };
        let active = Arc::new(AtomicUsize::new(0));
        for addr in addrs {
            let sock = ForwardSocket::open(dir, *addr)?;
            let listener = TcpListener::bind(addr)
                .map_err(|e| anyhow!("strict sandbox: cannot bind forwarder on {addr}: {e}"))?;
            let active = Arc::clone(&active);
            std::thread::Builder::new()
                .name(format!("hyperion-fwd-{}", addr.port()))
                .spawn(move || accept_loop(&listener, &sock, &active))
                .map_err(|e| anyhow!("strict sandbox: cannot start forwarder: {e}"))?;
        }
        Ok(())
    }

    fn accept_loop(listener: &TcpListener, sock: &ForwardSocket, active: &Arc<AtomicUsize>) {
        for conn in listener.incoming() {
            let Ok(tcp) = conn else { continue };
            if active.fetch_add(1, Ordering::SeqCst) >= MAX_FORWARD_CONNECTIONS {
                active.fetch_sub(1, Ordering::SeqCst);
                let _ = tcp.shutdown(Shutdown::Both);
                continue;
            }
            // The accept loop never returns, so its directory descriptor outlives this name.
            let sock = sock.path().to_path_buf();
            let active_conn = Arc::clone(active);
            let spawned = std::thread::Builder::new()
                .name("hyperion-fwd-conn".to_owned())
                .spawn(move || {
                    relay(tcp, &sock);
                    active_conn.fetch_sub(1, Ordering::SeqCst);
                });
            if spawned.is_err() {
                active.fetch_sub(1, Ordering::SeqCst);
            }
        }
    }

    fn relay(tcp: TcpStream, sock: &Path) {
        let Ok(unix) = UnixStream::connect(sock) else {
            let _ = tcp.shutdown(Shutdown::Both);
            return;
        };
        let (Ok(mut tcp_r), Ok(mut unix_w)) = (tcp.try_clone(), unix.try_clone()) else {
            return;
        };
        let upstream = std::thread::spawn(move || {
            pump(&mut tcp_r, &mut unix_w);
            let _ = unix_w.shutdown(Shutdown::Write);
        });
        let (mut unix_r, mut tcp_w) = (unix, tcp);
        pump(&mut unix_r, &mut tcp_w);
        let _ = tcp_w.shutdown(Shutdown::Write);
        let _ = upstream.join();
    }

    fn pump(from: &mut impl Read, to: &mut impl Write) {
        let mut buf = [0u8; 16 * 1024];
        loop {
            match from.read(&mut buf) {
                Ok(0) | Err(_) => return,
                Ok(n) => {
                    if buf.get(..n).is_none_or(|b| to.write_all(b).is_err()) {
                        return;
                    }
                }
            }
        }
    }

    /// `__sandbox-probe-netns`: isolate and prove loopback works, then exit.
    pub fn probe_netns_main() -> ExitCode {
        let result = isolate_network().and_then(|()| {
            let l = TcpListener::bind("127.0.0.1:0")?;
            TcpStream::connect(l.local_addr()?)?;
            Ok(())
        });
        match result {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("hyperion: {err:#}");
                ExitCode::from(crate::sandbox::SANDBOX_SETUP_FAILED_EXIT)
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub fn probe_netns_main() -> std::process::ExitCode {
    eprintln!("hyperion: --strict is unsupported on this platform");
    std::process::ExitCode::from(crate::sandbox::SANDBOX_SETUP_FAILED_EXIT)
}
