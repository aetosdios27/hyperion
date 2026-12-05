//! `--strict` network isolation (v0.4): the agent runs in a fresh user + network namespace
//! whose only interface is `lo`, so no external address is routable at all. Hyperion's own
//! listeners are re-exposed inside the namespace on `127.0.0.1:<same port>` by a forwarder
//! that relays each connection to a per-run UNIX socket served by the parent `hyperion run`.
//!
//! Landlock's TCP rule (port-only, address-agnostic) stays on as defence in depth.
//!
//! Everything here is safe Rust: `unshare` via `nix`, uid/gid maps via `/proc/self/*_map`,
//! `lo` up via a hand-built `RTM_NEWLINK` netlink request over a `rustix` socket.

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

/// The per-port UNIX socket path inside a run's forward directory.
pub fn forward_socket_path(dir: &Path, port: u16) -> PathBuf {
    dir.join(format!("{port}.sock"))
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
        MAX_FORWARD_CONNECTIONS, check_socket_path, forward_socket_path, simulated_unavailable,
        userns_diagnosis,
    };

    const RTM_NEWLINK: u16 = 16;
    const NLM_F_REQUEST: u16 = 0x1;
    const NLM_F_ACK: u16 = 0x4;
    const NLMSG_ERROR: u16 = 2;
    const IFF_UP: u32 = 0x1;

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
    /// keeps its uid/gid, and brings `lo` up. After this, only loopback is routable.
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
        unshare(CloneFlags::CLONE_NEWUSER | CloneFlags::CLONE_NEWNET)
            .map_err(|e| userns_error("unshare", e))?;
        std::fs::write("/proc/self/setgroups", "deny").map_err(|e| userns_error("setgroups", e))?;
        std::fs::write("/proc/self/uid_map", format!("{uid} {uid} 1"))
            .map_err(|e| userns_error("uid_map", e))?;
        std::fs::write("/proc/self/gid_map", format!("{gid} {gid} 1"))
            .map_err(|e| userns_error("gid_map", e))?;
        bring_loopback_up().map_err(|e| userns_error("loopback", e))
    }

    fn bring_loopback_up() -> Result<()> {
        use rustix::net::netlink::SocketAddrNetlink;
        use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketType, recv, sendto, socket};

        let inet = socket(AddressFamily::INET, SocketType::DGRAM, None)?;
        let index = rustix::net::netdevice::name_to_index(&inet, "lo")?;
        let index = i32::try_from(index).map_err(|_| anyhow!("invalid lo ifindex"))?;

        let nl = socket(AddressFamily::NETLINK, SocketType::RAW, None)?;
        let mut msg = Vec::with_capacity(32);
        msg.extend_from_slice(&32u32.to_ne_bytes()); // nlmsg_len
        msg.extend_from_slice(&RTM_NEWLINK.to_ne_bytes()); // nlmsg_type
        msg.extend_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes()); // nlmsg_flags
        msg.extend_from_slice(&1u32.to_ne_bytes()); // nlmsg_seq
        msg.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_pid
        msg.push(0); // ifi_family = AF_UNSPEC
        msg.push(0); // pad
        msg.extend_from_slice(&0u16.to_ne_bytes()); // ifi_type
        msg.extend_from_slice(&index.to_ne_bytes()); // ifi_index
        msg.extend_from_slice(&IFF_UP.to_ne_bytes()); // ifi_flags
        msg.extend_from_slice(&IFF_UP.to_ne_bytes()); // ifi_change
        sendto(&nl, &msg, SendFlags::empty(), &SocketAddrNetlink::new(0, 0))?;

        let mut buf = [0u8; 512];
        let (n, _) = recv(&nl, &mut buf, RecvFlags::empty())?;
        let reply = buf.get(..n).ok_or_else(|| anyhow!("short netlink reply"))?;
        let ty = reply
            .get(4..6)
            .map(|b| u16::from_ne_bytes([b[0], b[1]]))
            .ok_or_else(|| anyhow!("short netlink reply"))?;
        let code = reply
            .get(16..20)
            .map(|b| i32::from_ne_bytes([b[0], b[1], b[2], b[3]]))
            .ok_or_else(|| anyhow!("short netlink reply"))?;
        if ty != NLMSG_ERROR {
            bail!("unexpected netlink reply type {ty}");
        }
        if code != 0 {
            bail!(
                "RTM_NEWLINK failed: {}",
                std::io::Error::from_raw_os_error(code.saturating_neg())
            );
        }
        Ok(())
    }

    /// Binds `127.0.0.1:<port>` for every port (in the current, isolated namespace) and
    /// relays each accepted connection to `<dir>/<port>.sock`. Threads end with the process.
    pub fn start_forwarders(
        dir: Option<&Path>,
        ports: &std::collections::BTreeSet<u16>,
    ) -> Result<()> {
        if ports.is_empty() {
            return Ok(());
        }
        let Some(dir) = dir else {
            bail!("strict sandbox: allowed ports require a forward directory");
        };
        let active = Arc::new(AtomicUsize::new(0));
        for port in ports {
            let sock = forward_socket_path(dir, *port);
            check_socket_path(&sock)?;
            let listener = TcpListener::bind(("127.0.0.1", *port)).map_err(|e| {
                anyhow!("strict sandbox: cannot bind forwarder on port {port}: {e}")
            })?;
            let active = Arc::clone(&active);
            std::thread::Builder::new()
                .name(format!("hyperion-fwd-{port}"))
                .spawn(move || accept_loop(&listener, &sock, &active))
                .map_err(|e| anyhow!("strict sandbox: cannot start forwarder: {e}"))?;
        }
        Ok(())
    }

    fn accept_loop(listener: &TcpListener, sock: &Path, active: &Arc<AtomicUsize>) {
        for conn in listener.incoming() {
            let Ok(tcp) = conn else { continue };
            if active.fetch_add(1, Ordering::SeqCst) >= MAX_FORWARD_CONNECTIONS {
                active.fetch_sub(1, Ordering::SeqCst);
                let _ = tcp.shutdown(Shutdown::Both);
                continue;
            }
            let sock = sock.to_path_buf();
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
