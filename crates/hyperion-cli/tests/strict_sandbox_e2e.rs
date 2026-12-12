#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]
//! v0.4 `hyperion run --strict` end-to-end tests.
//!
//! The sandboxed "agent" is this test binary itself, re-run with `HYP_STRICT_PROBE=1` so
//! that only [`zz_strict_probe_child`] does anything: it tries the connects / reads / writes
//! named in its environment and prints one `PROBE <name>=<ok|denied>` line per attempt.

use std::fs;
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Command, Output};
use std::time::Duration;

use hyperion_cli::popup::NO_POPUP_ENV;
use hyperion_cli::sandbox::{
    SANDBOX_EXEC_SUBCOMMAND, SANDBOX_SETUP_FAILED_EXIT, SIMULATE_UNSUPPORTED_ENV, probe_support,
};
use hyperion_cli::sandbox_net::{
    PROBE_NETNS_SUBCOMMAND, SIMULATE_NO_USERNS_ENV, forward_socket_path,
};
use hyperion_cli::storage::{DISABLE_KEYRING_ENV, NO_ENV_FILE_ENV};
use hyperion_core::{TRUSTED_POLICIES_FILENAME, TrustedPolicies, policy_digest};
use tempfile::tempdir;

/// Probe parameters are named `XDG_HYP_PROBE_*` because `--strict` strips other inherited
/// variables whose value looks random, as a temp-directory path sometimes does.
const PROBE_ENV: &str = "HYP_STRICT_PROBE";
const MASKED_DOTENV: [&str; 6] = [
    "sub/.env.production",
    "apps/web/.env.local",
    ".envrc",
    "sub/.ENV",
    "docker/prod.env",
    ".env/lib/.env.local",
];
const READABLE_DOTENV: [&str; 2] = ["sub/.env.example", "node_modules/pkg/.env"];
const DOTENV_CONTENT: &[u8] = b"APP_MODE=fixture\n";

fn hyperion_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hyperion")
}

fn cli_cmd(home: &Path, cwd: &Path) -> Command {
    let mut cmd = Command::new(hyperion_bin());
    cmd.current_dir(cwd);
    cmd.env("HYPERION_HOME", home);
    cmd.env(DISABLE_KEYRING_ENV, "1");
    cmd.env(NO_POPUP_ENV, "1");
    cmd.env(NO_ENV_FILE_ENV, "1");
    cmd.env_remove(SIMULATE_UNSUPPORTED_ENV);
    cmd.env_remove(SIMULATE_NO_USERNS_ENV);
    cmd
}

/// The probe command line: this test binary, filtered to the probe "test".
fn probe_argv() -> Vec<String> {
    vec![
        std::env::current_exe()
            .expect("test exe")
            .to_str()
            .expect("utf-8 test exe path")
            .to_owned(),
        "--exact".to_owned(),
        "zz_strict_probe_child".to_owned(),
        "--nocapture".to_owned(),
        "--test-threads=1".to_owned(),
    ]
}

fn landlock_or_skip(test: &str) -> bool {
    strict_or_skip(test)
}

/// `true` when both Landlock and unprivileged user/network namespaces work here.
fn strict_or_skip(test: &str) -> bool {
    if let Err(err) = probe_support() {
        eprintln!("SKIP {test}: Landlock unsupported here: {err:#}");
        return false;
    }
    let netns = Command::new(hyperion_bin())
        .arg(PROBE_NETNS_SUBCOMMAND)
        .env_remove(SIMULATE_NO_USERNS_ENV)
        .output()
        .expect("netns probe");
    if !netns.status.success() {
        eprintln!(
            "SKIP {test}: network namespaces unavailable: {}",
            String::from_utf8_lossy(&netns.stderr)
        );
        return false;
    }
    true
}

#[test]
fn run_strict_reaches_ghost_redis_through_the_forwarder() {
    if !strict_or_skip("run_strict_reaches_ghost_redis_through_the_forwarder") {
        return;
    }
    let home = tempdir().expect("home");
    let work = tempdir().expect("work");
    let set = cli_cmd(home.path(), work.path())
        .args([
            "secret",
            "set",
            "REDIS_URL",
            "--value",
            "redis://app:real-password@127.0.0.1:1/0",
        ])
        .output()
        .expect("secret set");
    assert!(
        set.status.success(),
        "{}",
        String::from_utf8_lossy(&set.stderr)
    );

    let out = cli_cmd(home.path(), work.path())
        .args([
            "run",
            "--no-pty",
            "--strict",
            "-s",
            "REDIS_URL=REDIS_URL",
            "--",
        ])
        .args(probe_argv())
        .env(PROBE_ENV, "1")
        .env("XDG_HYP_PROBE_REDIS_ENV", "REDIS_URL")
        .output()
        .expect("run --strict");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(probe_result(&out, "ghost_redis"), "ok");
    assert!(!String::from_utf8_lossy(&out.stdout).contains("real-password"));
}

#[test]
fn run_strict_refuses_the_ssh_agent_proxy_before_spawning() {
    use std::os::unix::net::UnixListener;
    if !strict_or_skip("run_strict_refuses_the_ssh_agent_proxy_before_spawning") {
        return;
    }
    let home = tempdir().expect("home");
    let work = tempdir().expect("work");
    // A bound socket is enough: the run must refuse before any agent traffic.
    let real = work.path().join("real-agent.sock");
    let _agent = UnixListener::bind(&real).expect("bind fake agent");
    let marker = work.path().join("spawned");

    let out = cli_cmd(home.path(), work.path())
        .env("SSH_AUTH_SOCK", &real)
        .args(["run", "--no-pty", "--strict", "--ssh-agent", "--", "touch"])
        .arg(&marker)
        .output()
        .expect("run --strict --ssh-agent");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--strict cannot be combined with the ssh-agent proxy"),
        "{stderr}"
    );
    assert!(!marker.exists(), "the agent must never be spawned");
}

fn probe_result(out: &Output, name: &str) -> String {
    let stdout = String::from_utf8_lossy(&out.stdout);
    let prefix = format!("PROBE {name}=");
    stdout
        .lines()
        .find_map(|l| {
            // libtest may print `test zz_strict_probe_child ... ` on the same line.
            l.find(&prefix)
                .map(|i| l[i + prefix.len()..].trim().to_owned())
        })
        .unwrap_or_else(|| {
            panic!(
                "no result for probe {name}\nstdout:\n{stdout}\nstderr:\n{}",
                String::from_utf8_lossy(&out.stderr)
            )
        })
}

fn try_connect(port: u16) -> bool {
    TcpStream::connect_timeout(&([127, 0, 0, 1], port).into(), Duration::from_secs(3)).is_ok()
}

/// Not a real test: the sandboxed child half of the e2e tests (no-op unless `HYP_STRICT_PROBE`).
#[test]
fn zz_strict_probe_child() {
    if std::env::var(PROBE_ENV).is_err() {
        return;
    }
    let report =
        |name: &str, ok: bool| println!("PROBE {name}={}", if ok { "ok" } else { "denied" });

    // The proxy: an explicit port, or the exact address in the HTTPS_PROXY Hyperion injected.
    let proxy_addr: Option<std::net::SocketAddr> = std::env::var("XDG_HYP_PROBE_ALLOW_PORT")
        .ok()
        .and_then(|p| p.parse::<u16>().ok())
        .map(|port| ([127, 0, 0, 1], port).into())
        .or_else(|| {
            std::env::var("HTTPS_PROXY").ok().and_then(|u| {
                u.trim_start_matches("http://")
                    .trim_end_matches('/')
                    .parse()
                    .ok()
            })
        });
    if let Some(addr) = proxy_addr {
        report(
            "connect_allowed",
            TcpStream::connect_timeout(&addr, Duration::from_secs(3)).is_ok(),
        );
    }
    if let Some(port) = std::env::var("XDG_HYP_PROBE_DENY_PORT")
        .ok()
        .and_then(|p| p.parse::<u16>().ok())
    {
        report("connect_denied", try_connect(port));
    }
    if let Ok(path) = std::env::var("XDG_HYP_PROBE_DENIED_FILE") {
        report("read_secret", fs::read(path).is_ok());
    }
    if let Ok(path) = std::env::var("XDG_HYP_PROBE_READ_OK_FILE") {
        report("read_ca", fs::read(path).is_ok());
    }
    if let Ok(path) = std::env::var("XDG_HYP_PROBE_POLICY_FILE") {
        report("read_policy", fs::read(&path).is_ok());
        let write = fs::OpenOptions::new().append(true).open(&path).is_ok();
        report("write_policy", write);
    }
    if let Ok(addr) = std::env::var("XDG_HYP_PROBE_EXTERNAL_ADDR")
        && let Ok(addr) = addr.parse::<std::net::SocketAddr>()
    {
        report(
            "connect_external",
            TcpStream::connect_timeout(&addr, Duration::from_secs(3)).is_ok(),
        );
    }
    if let Ok(var) = std::env::var("XDG_HYP_PROBE_PG_ENV") {
        // The Ghost DSN's loopback port; an SSLRequest is answered locally with 'N'.
        let port = std::env::var(var).ok().and_then(|dsn| {
            let rest = dsn.split("@127.0.0.1:").nth(1)?;
            rest.split('/').next()?.parse::<u16>().ok()
        });
        let ok = port.is_some_and(|port| {
            use std::io::{Read, Write};
            let Ok(mut s) =
                TcpStream::connect_timeout(&([127, 0, 0, 1], port).into(), Duration::from_secs(3))
            else {
                return false;
            };
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            let mut reply = [0u8; 1];
            s.write_all(&[0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f]).is_ok()
                && s.read_exact(&mut reply).is_ok()
                && reply[0] == b'N'
        });
        report("ghost_pg", ok);
    }
    if let Ok(var) = std::env::var("XDG_HYP_PROBE_REDIS_ENV") {
        // The Ghost Redis DSN's loopback port; an unauthenticated PING gets `-NOAUTH` from
        // Hyperion's own listener, proving the relay reached it.
        let port = std::env::var(var).ok().and_then(|dsn| {
            let rest = dsn.split("@127.0.0.1:").nth(1)?;
            rest.split('/').next()?.parse::<u16>().ok()
        });
        let ok = port.is_some_and(|port| {
            use std::io::{Read, Write};
            let Ok(mut s) =
                TcpStream::connect_timeout(&([127, 0, 0, 1], port).into(), Duration::from_secs(3))
            else {
                return false;
            };
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            let mut reply = [0u8; 7];
            s.write_all(b"*1\r\n$4\r\nPING\r\n").is_ok()
                && s.read_exact(&mut reply).is_ok()
                && &reply == b"-NOAUTH"
        });
        report("ghost_redis", ok);
    }
    if let Ok(path) = std::env::var("XDG_HYP_PROBE_LIST_DIR") {
        report("list_home", fs::read_dir(path).is_ok());
    }
    if let Ok(pid) = std::env::var("XDG_HYP_PROBE_HOST_PID") {
        let listed = fs::read_dir("/proc")
            .expect("list /proc")
            .any(|entry| entry.expect("proc entry").file_name() == pid.as_str());
        report("host_pid", listed);
        report(
            "host_cmdline",
            fs::read(format!("/proc/{pid}/cmdline")).is_ok(),
        );
        let own_pid = std::process::id().to_string();
        report(
            "proc_self",
            fs::read_link("/proc/self").expect("resolve self") == Path::new(&own_pid)
                && fs::read_link("/proc/self/fd/1").is_ok(),
        );
        // Every capability set must be empty: effective, permitted, inheritable, ambient.
        let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
        let no_caps = ["CapEff:", "CapPrm:", "CapInh:", "CapAmb:"]
            .iter()
            .all(|key| {
                status
                    .lines()
                    .find_map(|line| line.strip_prefix(key))
                    .is_some_and(|value| value.trim().chars().all(|c| c == '0'))
            });
        report("unprivileged", no_caps);
    }
    if let Ok(fd) = std::env::var("XDG_HYP_PROBE_INHERITED_FD") {
        // Present in /proc/self/fd only if the descriptor survived the exec.
        report(
            "inherited_fd",
            fs::read_link(format!("/proc/self/fd/{fd}")).is_ok(),
        );
    }
    if let Ok(desc) = std::env::var("XDG_HYP_PROBE_RING_DESC") {
        use linux_keyutils::{KeyRing, KeyRingIdentifier};
        let read = KeyRing::from_special_id(KeyRingIdentifier::User, false)
            .and_then(|ring| ring.search(&desc))
            .and_then(|key| key.read_to_vec())
            .is_ok_and(|v| v == b"strict-e2e-disposable");
        report("read_keyring", read);
        let add = KeyRing::from_special_id(KeyRingIdentifier::Session, false)
            .and_then(|ring| ring.add_key("hyperion-strict-e2e-add", b"x"))
            .is_ok();
        report("add_keyring", add);
    }
    if let Ok(path) = std::env::var("XDG_HYP_PROBE_WRITE_OK_FILE") {
        report("write_workdir", fs::write(path, "ok").is_ok());
    }
    if let Ok(dir) = std::env::var("XDG_HYP_PROBE_HANDOFF_BASE") {
        let verdict = match fs::read_dir(&dir).map(Iterator::count) {
            Ok(0) => "empty",
            Ok(_) => "visible",
            Err(_) => "denied",
        };
        println!("PROBE handoff_listing={verdict}");
    }
    if std::env::var("XDG_HYP_PROBE_UNSHARE").is_ok() {
        // unshare needs a single-threaded process: use hyperion's own namespace probe.
        let ok = Command::new(env!("CARGO_BIN_EXE_hyperion"))
            .arg(PROBE_NETNS_SUBCOMMAND)
            .env_remove(SIMULATE_NO_USERNS_ENV)
            .output()
            .is_ok_and(|o| o.status.success());
        report("unshare", ok);
    }
    if std::env::var_os("XDG_HYP_PROBE_DOTENV").is_some() {
        for path in MASKED_DOTENV {
            let verdict = match fs::read(path) {
                Ok(bytes) if bytes.is_empty() => "empty",
                Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => "denied",
                Ok(_) => "leaked",
                Err(_) => "unexpected error",
            };
            println!("PROBE {path}={verdict}");
        }
        for path in READABLE_DOTENV {
            report(
                path,
                fs::read(path).is_ok_and(|bytes| bytes == DOTENV_CONTENT),
            );
        }
    }
    if let Ok(path) = std::env::var("XDG_HYP_PROBE_MASKED_FILE") {
        let verdict = match fs::read(&path) {
            Ok(bytes) if bytes.is_empty() => "empty",
            Ok(_) => "leaked",
            Err(_) => "denied",
        };
        println!("PROBE masked_read={verdict}");
        // Writes (if the mask allows opening it) go to /dev/null, never into the real file.
        let _ = fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .and_then(|mut f| std::io::Write::write_all(&mut f, b"TAMPERED=1\n"));
    }
    if std::env::var("XDG_HYP_PROBE_SOCKETS").is_ok() {
        use rustix::net::{AddressFamily, SocketType, socket};
        const AF_VSOCK: u16 = 40;
        report(
            "vsock",
            socket(AddressFamily::from_raw(AF_VSOCK), SocketType::STREAM, None).is_ok(),
        );
        report(
            "packet",
            socket(AddressFamily::PACKET, SocketType::DGRAM, None).is_ok(),
        );
        report("socketpair", std::os::unix::net::UnixStream::pair().is_ok());
    }
    if let Ok(path) = std::env::var("XDG_HYP_PROBE_UNIX_PATH") {
        report(
            "connect_host_unix",
            std::os::unix::net::UnixStream::connect(path).is_ok(),
        );
    }
    if let Ok(var) = std::env::var("XDG_HYP_PROBE_ENV_VAR") {
        report("agent_env", std::env::var_os(var).is_some());
        report(
            "inherited_db_password",
            std::env::var_os("PGPASSWORD").is_some(),
        );
        report(
            "inherited_service_value",
            std::env::var_os("CUSTOM_SERVICE_VALUE").is_some(),
        );
    }
    if let Ok(tag) = std::env::var("XDG_HYP_PROBE_ORPHAN_TAG") {
        // A detached background process the agent leaves behind.
        let spawned = Command::new("sh")
            .args(["-c", "sleep 300; :", &tag])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .is_ok();
        report("orphan_spawned", spawned);
    }
    if let Ok(path) = std::env::var("XDG_HYP_PROBE_WAIT_FILE") {
        // Stay alive (bounded) until the test has inspected the running sandbox.
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while !Path::new(&path).exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// The host's primary non-loopback IPv4 address, if any (no packet is sent).
fn host_ip() -> Option<std::net::IpAddr> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("192.0.2.1:9").ok()?;
    let ip = sock.local_addr().ok()?.ip();
    (!ip.is_loopback() && !ip.is_unspecified()).then_some(ip)
}

/// Serves the forward socket for `127.0.0.1:<port>` like `hyperion run` does.
fn serve_forward_socket(dir: &Path, port: u16) {
    let listener = std::os::unix::net::UnixListener::bind(forward_socket_path(
        dir,
        ([127, 0, 0, 1], port).into(),
    ))
    .expect("uds");
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut unix) = conn else { return };
            std::thread::spawn(move || {
                if let Ok(mut tcp) = TcpStream::connect(("127.0.0.1", port)) {
                    let mut tcp2 = tcp.try_clone().expect("clone");
                    let mut unix2 = unix.try_clone().expect("clone");
                    std::thread::spawn(move || std::io::copy(&mut unix2, &mut tcp2));
                    let _ = std::io::copy(&mut tcp, &mut unix);
                }
            });
        }
    });
}

#[test]
fn sandbox_exec_enforces_tcp_allowlist_and_hides_data_dir() {
    if !strict_or_skip("sandbox_exec_enforces_tcp_allowlist_and_hides_data_dir") {
        return;
    }
    let home = tempdir().expect("home");
    let work = tempdir().expect("work");
    let fwd = tempdir().expect("fwd");
    fs::write(home.path().join("vault.age"), "super-secret").expect("vault");
    fs::write(home.path().join("ca.pem"), "cert").expect("ca");

    // The "proxy" listens on every address, like a remote host would on the same port.
    let allowed = TcpListener::bind("0.0.0.0:0").expect("bind allowed");
    let denied = TcpListener::bind("127.0.0.1:0").expect("bind denied");
    let allowed_port = allowed.local_addr().expect("addr").port();
    let denied_port = denied.local_addr().expect("addr").port();
    serve_forward_socket(fwd.path(), allowed_port);

    let (_env_dir, env_file) = fresh_agent_env_path();
    let mut cmd = Command::new(hyperion_bin());
    cmd.arg(SANDBOX_EXEC_SUBCOMMAND)
        .args(["--forward-dir", fwd.path().to_str().expect("utf-8")])
        .args(["--forward", &format!("127.0.0.1:{allowed_port}")])
        .args(["--hide", home.path().to_str().expect("utf-8")])
        .args([
            "--read-only",
            home.path().join("ca.pem").to_str().expect("utf-8"),
        ])
        .args(["--agent-env", env_file.to_str().expect("utf-8")])
        .arg("--")
        .args(probe_argv())
        .env(PROBE_ENV, "1")
        .env("XDG_HYP_PROBE_ALLOW_PORT", allowed_port.to_string())
        .env("XDG_HYP_PROBE_DENY_PORT", denied_port.to_string())
        .env("XDG_HYP_PROBE_DENIED_FILE", home.path().join("vault.age"))
        .env("XDG_HYP_PROBE_READ_OK_FILE", home.path().join("ca.pem"))
        .env("XDG_HYP_PROBE_WRITE_OK_FILE", work.path().join("out.txt"))
        .env("XDG_HYP_PROBE_LIST_DIR", home.path())
        .env_remove(SIMULATE_UNSUPPORTED_ENV)
        .env_remove(SIMULATE_NO_USERNS_ENV);
    let external = host_ip().map(|ip| std::net::SocketAddr::new(ip, allowed_port));
    if let Some(addr) = external {
        cmd.env("XDG_HYP_PROBE_EXTERNAL_ADDR", addr.to_string());
    }
    let out = output_with_agent_env(&mut cmd, &env_file);
    assert!(
        out.status.success(),
        "sandboxed probe failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    assert_eq!(probe_result(&out, "connect_allowed"), "ok");
    assert_eq!(probe_result(&out, "connect_denied"), "denied");
    assert_eq!(probe_result(&out, "read_secret"), "denied");
    assert_eq!(probe_result(&out, "read_ca"), "ok");
    assert_eq!(probe_result(&out, "write_workdir"), "ok");
    assert_eq!(probe_result(&out, "list_home"), "denied");
    // Sanity: outside the sandbox the denied port really is reachable.
    assert!(try_connect(denied_port));

    // A1 regression: the allowed port number on a non-loopback address must be unreachable
    // (Landlock port rules alone would allow it; the private network namespace does not).
    match external {
        Some(addr) => {
            assert!(
                TcpStream::connect_timeout(&addr, Duration::from_secs(3)).is_ok(),
                "sanity: {addr} reachable from the host"
            );
            assert_eq!(probe_result(&out, "connect_external"), "denied");
        }
        None => eprintln!("SKIP A1 external-address check: no non-loopback IPv4 address"),
    }
}

#[test]
fn run_strict_allows_proxy_only_and_protects_hyperion_home() {
    if !landlock_or_skip("run_strict_allows_proxy_only_and_protects_hyperion_home") {
        return;
    }
    // Paths that always look random, which `--strict` strips from ordinary variables.
    let random_looking = || {
        tempfile::Builder::new()
            .prefix("Kj8mP2xQ9vR4tY7wZ3nB6cF1-")
            .tempdir()
            .expect("tempdir")
    };
    let home = random_looking();
    let work = random_looking();
    let other = TcpListener::bind("127.0.0.1:0").expect("bind");
    let other_port = other.local_addr().expect("addr").port();

    // Initialize so the CA key and policy exist before the run.
    let init = cli_cmd(home.path(), work.path())
        .arg("init")
        .output()
        .expect("init");
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    let policy = home.path().join("hyperion.toml");
    let ca_key = home.path().join("ca-key.pem");
    assert!(policy.is_file() && ca_key.is_file());
    let policy_before = fs::read(&policy).expect("policy");

    let out = cli_cmd(home.path(), work.path())
        .args(["run", "--no-pty", "--strict", "--"])
        .args(probe_argv())
        .env(PROBE_ENV, "1")
        .env("XDG_HYP_PROBE_DENY_PORT", other_port.to_string())
        .env("XDG_HYP_PROBE_DENIED_FILE", &ca_key)
        .env(
            "XDG_HYP_PROBE_READ_OK_FILE",
            home.path().join("ca-bundle.pem"),
        )
        .env("XDG_HYP_PROBE_POLICY_FILE", &policy)
        .env(
            "XDG_HYP_PROBE_WRITE_OK_FILE",
            work.path().join("agent-output.txt"),
        )
        .env("XDG_HYP_PROBE_LIST_DIR", home.path())
        .output()
        .expect("hyperion run --strict");
    assert!(
        out.status.success(),
        "hyperion run --strict failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    assert_eq!(probe_result(&out, "connect_allowed"), "ok");
    assert_eq!(probe_result(&out, "connect_denied"), "denied");
    assert_eq!(probe_result(&out, "read_secret"), "denied");
    assert_eq!(probe_result(&out, "read_ca"), "ok");
    assert_eq!(probe_result(&out, "read_policy"), "denied");
    assert_eq!(probe_result(&out, "write_policy"), "denied");
    assert_eq!(probe_result(&out, "write_workdir"), "ok");
    assert_eq!(probe_result(&out, "list_home"), "denied");
    assert_eq!(fs::read(&policy).expect("policy"), policy_before);
    assert!(String::from_utf8_lossy(&out.stderr).contains("strict sandbox"));
    // Lifetime: no forwarder or supervisor for this run survives it.
    assert!(
        sandbox_processes_for(home.path()).is_empty(),
        "leftover sandbox processes: {:?}",
        sandbox_processes_for(home.path())
    );
}

#[test]
fn run_strict_masks_the_loaded_repo_policy() {
    if !strict_or_skip("run_strict_masks_the_loaded_repo_policy") {
        return;
    }
    let home = tempdir().expect("home");
    let work = tempdir().expect("work");
    let policy = work.path().join("hyperion.toml");
    let contents = b"version = 1\n";
    fs::write(&policy, contents).expect("policy");
    let mut trusted = TrustedPolicies::default();
    trusted.pin(
        &policy
            .canonicalize()
            .expect("policy path")
            .to_string_lossy(),
        &policy_digest(contents),
    );
    fs::write(
        home.path().join(TRUSTED_POLICIES_FILENAME),
        serde_json::to_vec(&trusted).expect("trust store"),
    )
    .expect("pin policy");

    let out = cli_cmd(home.path(), work.path())
        .args(["run", "--no-pty", "--strict", "--"])
        .args(probe_argv())
        .env(PROBE_ENV, "1")
        .env("XDG_HYP_PROBE_MASKED_FILE", &policy)
        .env(
            "XDG_HYP_PROBE_WRITE_OK_FILE",
            work.path().join("agent-output.txt"),
        )
        .output()
        .expect("run --strict");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(matches!(
        probe_result(&out, "masked_read").as_str(),
        "empty" | "denied"
    ));
    assert_eq!(
        fs::read(&policy).expect("policy after attempted write"),
        contents
    );
    assert_eq!(probe_result(&out, "write_workdir"), "ok");
}

#[test]
fn run_strict_refuses_to_start_when_unsupported() {
    let home = tempdir().expect("home");
    let work = tempdir().expect("work");
    let marker = work.path().join("child-ran");

    for args in [
        &["run", "--no-pty", "--strict", "--", "touch"][..],
        &["--strict", "touch"][..],
        &["-S", "touch"][..],
    ] {
        let out = cli_cmd(home.path(), work.path())
            .args(args)
            .arg(&marker)
            .env(SIMULATE_UNSUPPORTED_ENV, "1")
            .output()
            .expect("hyperion strict invocation");
        assert_eq!(
            out.status.code(),
            Some(i32::from(SANDBOX_SETUP_FAILED_EXIT)),
            "{args:?} must refuse to start with the setup-failure code"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("--strict cannot be enforced"),
            "{args:?}: {stderr}"
        );
        assert!(!marker.exists(), "{args:?} must never run unsandboxed");
    }

    for args in [&["touch"][..], &["--no-sandbox", "touch"][..]] {
        let out = cli_cmd(home.path(), work.path())
            .args(args)
            .arg(&marker)
            .env(SIMULATE_UNSUPPORTED_ENV, "1")
            .output()
            .expect("hyperion regular invocation");
        assert!(out.status.success(), "{args:?}: {:?}", out.stderr);
        fs::remove_file(&marker).expect("child ran");
    }
}

#[test]
fn sandbox_exec_fails_closed_without_running_the_command() {
    let work = tempdir().expect("work");
    let marker = work.path().join("child-ran");
    let marker_str = marker.to_str().expect("utf-8").to_owned();

    // Unsupported kernel (simulated), malformed plans and a missing `--` all refuse.
    let cases: Vec<(Vec<String>, bool)> = vec![
        (
            vec![
                "--allow-tcp-port".into(),
                "1".into(),
                "--".into(),
                "touch".into(),
                marker_str.clone(),
            ],
            true,
        ),
        (
            vec![
                "--allow-tcp-port".into(),
                "0".into(),
                "--".into(),
                "touch".into(),
                marker_str.clone(),
            ],
            false,
        ),
        (
            vec![
                "--hide".into(),
                "relative".into(),
                "--".into(),
                "touch".into(),
                marker_str.clone(),
            ],
            false,
        ),
        (vec!["touch".into(), marker_str.clone()], false),
        (
            vec![
                "--bogus".into(),
                "x".into(),
                "--".into(),
                "touch".into(),
                marker_str,
            ],
            false,
        ),
    ];
    for (args, simulate_unsupported) in cases {
        let mut cmd = Command::new(hyperion_bin());
        cmd.arg(SANDBOX_EXEC_SUBCOMMAND).args(&args);
        if simulate_unsupported {
            cmd.env(SIMULATE_UNSUPPORTED_ENV, "1");
        } else {
            cmd.env_remove(SIMULATE_UNSUPPORTED_ENV);
        }
        let out = cmd.output().expect("run sandbox-exec");
        assert_eq!(
            out.status.code(),
            Some(i32::from(SANDBOX_SETUP_FAILED_EXIT)),
            "args {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!marker.exists(), "args {args:?} ran the command");
    }
}

#[test]
fn doctor_reports_strict_support() {
    let home = tempdir().expect("home");
    let work = tempdir().expect("work");
    let out = cli_cmd(home.path(), work.path())
        .args(["doctor", "--json"])
        .output()
        .expect("doctor");
    let json: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("doctor --json output");
    let check = json["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .find(|c| c["id"] == "strict")
        .expect("strict check present");
    let msg = check["message"].as_str().expect("message");
    // Doctor needs both Landlock and unprivileged user namespaces (CI runners often lack the
    // latter under AppArmor), exactly like `strict_or_skip`.
    if strict_or_skip("doctor_reports_strict_support") {
        assert!(msg.contains("supported"), "{msg}");
    } else {
        assert!(msg.contains("unavailable"), "{msg}");
    }
}

fn probe_cmd() -> Command {
    let argv = probe_argv();
    let mut cmd = Command::new(&argv[0]);
    cmd.args(&argv[1..]).env(PROBE_ENV, "1");
    cmd
}

/// A fresh private handoff dir (under the fixed `hyperion-strict` base, as `hyperion run`
/// uses) and the agent env path inside it, for a hand-run `__sandbox-exec`.
fn fresh_agent_env_path() -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = hyperion_cli::sandbox::private_runtime_dir().expect("private runtime dir");
    let file = dir.path().join("agent.env");
    (dir, file)
}

/// Runs a hand-built `__sandbox-exec` (with `--agent-env env_file`) the way `hyperion run`
/// does: the command's full environment moves to the agent env file first.
fn output_with_agent_env(cmd: &mut Command, env_file: &Path) -> Output {
    let mut env: std::collections::BTreeMap<std::ffi::OsString, std::ffi::OsString> =
        std::env::vars_os().collect();
    for (key, value) in cmd.get_envs() {
        match value {
            Some(value) => env.insert(key.to_owned(), value.to_owned()),
            None => env.remove(key),
        };
    }
    hyperion_cli::sandbox::write_agent_env(env_file, env).expect("agent env");
    let out = cmd.output().expect("run sandbox-exec");
    let _ = fs::remove_file(env_file);
    out
}

fn sandbox_exec_probe(home: &Path, env_file: &Path) -> Command {
    let mut cmd = Command::new(hyperion_bin());
    cmd.env_remove(SIMULATE_NO_USERNS_ENV);
    cmd.arg(SANDBOX_EXEC_SUBCOMMAND)
        .args(["--hide", home.to_str().expect("utf-8")])
        .args(["--agent-env", env_file.to_str().expect("utf-8")])
        .arg("--")
        .args(probe_argv())
        .env(PROBE_ENV, "1")
        .env_remove(SIMULATE_UNSUPPORTED_ENV);
    cmd
}

#[test]
fn strict_child_cannot_use_kernel_keyrings() {
    use linux_keyutils::{KeyRing, KeyRingIdentifier};
    if !landlock_or_skip("strict_child_cannot_use_kernel_keyrings") {
        return;
    }
    let desc = format!("hyperion-strict-e2e-{}", std::process::id());
    let ring = match KeyRing::from_special_id(KeyRingIdentifier::User, false) {
        Ok(ring) => ring,
        Err(err) => {
            eprintln!("SKIP strict_child_cannot_use_kernel_keyrings: no user keyring: {err:?}");
            return;
        }
    };
    let key = ring
        .add_key(&desc, b"strict-e2e-disposable")
        .expect("add disposable key");
    let home = tempdir().expect("home");

    // Outside strict the same probe reads the key; inside strict keyctl/add_key fail.
    let open = probe_cmd()
        .env("XDG_HYP_PROBE_RING_DESC", &desc)
        .output()
        .expect("probe");
    let (_env_dir, env_file) = fresh_agent_env_path();
    let strict = output_with_agent_env(
        sandbox_exec_probe(home.path(), &env_file).env("XDG_HYP_PROBE_RING_DESC", &desc),
        &env_file,
    );
    let _ = key.invalidate();

    assert_eq!(probe_result(&open, "read_keyring"), "ok");
    assert!(
        strict.status.success(),
        "{}",
        String::from_utf8_lossy(&strict.stderr)
    );
    assert_eq!(probe_result(&strict, "read_keyring"), "denied");
    assert_eq!(probe_result(&strict, "add_keyring"), "denied");
}

#[test]
fn strict_child_sees_no_host_processes() {
    if !strict_or_skip("strict_child_sees_no_host_processes") {
        return;
    }
    let home = tempdir().expect("home");
    let work = tempdir().expect("work");
    // Keep the host process alive until wait() closes its stdin.
    let mut host = Command::new("cat")
        .stdin(std::process::Stdio::piped())
        .spawn()
        .expect("spawn host process");
    let pid = host.id().to_string();
    let open = probe_cmd()
        .env("XDG_HYP_PROBE_HOST_PID", &pid)
        .output()
        .expect("probe");
    let strict = cli_cmd(home.path(), work.path())
        .args(["run", "--no-pty", "--strict", "--"])
        .args(probe_argv())
        .env(PROBE_ENV, "1")
        .env("XDG_HYP_PROBE_HOST_PID", &pid)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run --strict");
    assert!(host.wait().expect("reap host process").success());

    let visibility = |out: &Output| {
        [
            probe_result(out, "host_pid"),
            probe_result(out, "host_cmdline"),
        ]
    };
    assert_eq!(visibility(&open), ["ok", "ok"]);
    assert!(
        strict.status.success(),
        "{}",
        String::from_utf8_lossy(&strict.stderr)
    );
    assert_eq!(visibility(&strict), ["denied", "denied"]);
    assert_eq!(probe_result(&strict, "proc_self"), "ok");
    assert_eq!(probe_result(&strict, "unprivileged"), "ok");
}

#[test]
fn strict_child_does_not_inherit_open_descriptors() {
    use std::os::fd::AsRawFd;
    if !landlock_or_skip("strict_child_does_not_inherit_open_descriptors") {
        return;
    }
    let home = tempdir().expect("home");
    let secret = home.path().join("ca-key.pem");
    fs::write(&secret, "key").expect("write");
    let file = fs::File::open(&secret).expect("open");
    // Make the descriptor inheritable, as a careless parent of `hyperion` might leave it.
    nix::fcntl::fcntl(
        file.as_raw_fd(),
        nix::fcntl::FcntlArg::F_SETFD(nix::fcntl::FdFlag::empty()),
    )
    .expect("clear cloexec");
    let fd = file.as_raw_fd().to_string();

    let open = probe_cmd()
        .env("XDG_HYP_PROBE_INHERITED_FD", &fd)
        .output()
        .expect("probe");
    let (_env_dir, env_file) = fresh_agent_env_path();
    let strict = output_with_agent_env(
        sandbox_exec_probe(home.path(), &env_file).env("XDG_HYP_PROBE_INHERITED_FD", &fd),
        &env_file,
    );
    drop(file);

    assert_eq!(probe_result(&open, "inherited_fd"), "ok");
    assert!(
        strict.status.success(),
        "{}",
        String::from_utf8_lossy(&strict.stderr)
    );
    assert_eq!(probe_result(&strict, "inherited_fd"), "denied");
}

#[test]
fn run_strict_refuses_hard_linked_protected_files() {
    if !landlock_or_skip("run_strict_refuses_hard_linked_protected_files") {
        return;
    }
    let home = tempdir().expect("home");
    let work = tempdir().expect("work");
    let init = cli_cmd(home.path(), work.path())
        .arg("init")
        .output()
        .expect("init");
    assert!(init.status.success());
    // A pre-existing hard link to the CA key under a fully granted sibling (the workdir).
    if fs::hard_link(home.path().join("ca-key.pem"), work.path().join("k")).is_err() {
        eprintln!("SKIP run_strict_refuses_hard_linked_protected_files: cannot hard link");
        return;
    }
    let marker = work.path().join("child-ran");
    let out = cli_cmd(home.path(), work.path())
        .args(["run", "--no-pty", "--strict", "--", "touch"])
        .arg(&marker)
        .output()
        .expect("run --strict");
    assert_eq!(
        out.status.code(),
        Some(i32::from(SANDBOX_SETUP_FAILED_EXIT)),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("hard links"));
    assert!(!marker.exists(), "child must never run");
}

#[test]
fn run_strict_reaches_ghost_postgres_through_the_forwarder() {
    if !strict_or_skip("run_strict_reaches_ghost_postgres_through_the_forwarder") {
        return;
    }
    let home = tempdir().expect("home");
    let work = tempdir().expect("work");
    let set = cli_cmd(home.path(), work.path())
        .args([
            "secret",
            "set",
            "DATABASE_URL",
            "--value",
            "postgres://app:real-password@127.0.0.1:1/appdb",
        ])
        .output()
        .expect("secret set");
    assert!(
        set.status.success(),
        "{}",
        String::from_utf8_lossy(&set.stderr)
    );

    let out = cli_cmd(home.path(), work.path())
        .args([
            "run",
            "--no-pty",
            "--strict",
            "-s",
            "DATABASE_URL=DATABASE_URL",
            "--",
        ])
        .args(probe_argv())
        .env(PROBE_ENV, "1")
        .env("XDG_HYP_PROBE_PG_ENV", "DATABASE_URL")
        .output()
        .expect("run --strict");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(probe_result(&out, "connect_allowed"), "ok");
    assert_eq!(probe_result(&out, "ghost_pg"), "ok");
    assert!(!String::from_utf8_lossy(&out.stdout).contains("real-password"));
}

#[test]
fn strict_refuses_with_125_when_user_namespaces_are_unavailable() {
    let home = tempdir().expect("home");
    let work = tempdir().expect("work");
    let marker = work.path().join("child-ran");

    let out = cli_cmd(home.path(), work.path())
        .args(["run", "--no-pty", "--strict", "--", "touch"])
        .arg(&marker)
        .env(SIMULATE_NO_USERNS_ENV, "1")
        .output()
        .expect("run --strict");
    assert_eq!(
        out.status.code(),
        Some(i32::from(SANDBOX_SETUP_FAILED_EXIT)),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("user namespaces"), "{stderr}");
    assert!(!marker.exists());

    // The helper itself refuses too (no silent Landlock-only fallback).
    let out = Command::new(hyperion_bin())
        .args([SANDBOX_EXEC_SUBCOMMAND, "--", "touch"])
        .arg(&marker)
        .env(SIMULATE_NO_USERNS_ENV, "1")
        .env_remove(SIMULATE_UNSUPPORTED_ENV)
        .output()
        .expect("sandbox-exec");
    if probe_support().is_ok() {
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("user namespaces"),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    assert_eq!(
        out.status.code(),
        Some(i32::from(SANDBOX_SETUP_FAILED_EXIT))
    );
    assert!(!marker.exists());
}

#[test]
fn inner_sandbox_refuses_without_its_supervisor() {
    let work = tempdir().expect("work");
    let marker = work.path().join("child-ran");
    let out = Command::new(hyperion_bin())
        .args(["__sandbox-exec-inner", "--", "touch"])
        .arg(&marker)
        .output()
        .expect("inner");
    assert_eq!(
        out.status.code(),
        Some(i32::from(SANDBOX_SETUP_FAILED_EXIT))
    );
    assert!(!marker.exists());
}

/// Live `__sandbox-*` processes whose command line mentions `home` (this run's paths).
fn sandbox_processes_for(home: &Path) -> Vec<String> {
    let needle = home.to_string_lossy().into_owned();
    let mut found = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return found;
    };
    for entry in entries.flatten() {
        let Ok(raw) = fs::read(entry.path().join("cmdline")) else {
            continue;
        };
        let cmdline = String::from_utf8_lossy(&raw).replace('\0', " ");
        if cmdline.contains("__sandbox-") && cmdline.contains(&needle) {
            found.push(cmdline);
        }
    }
    found
}

/// Every live process whose command line contains `needle`.
fn processes_matching(needle: &str) -> Vec<(u32, String)> {
    let mut found = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return found;
    };
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|p| p.parse::<u32>().ok())
        else {
            continue;
        };
        let Ok(raw) = fs::read(entry.path().join("cmdline")) else {
            continue;
        };
        let cmdline = String::from_utf8_lossy(&raw).replace('\0', " ");
        if cmdline.contains(needle) && pid != std::process::id() {
            found.push((pid, cmdline));
        }
    }
    found
}

/// Polls (bounded) until `cond` holds.
fn wait_until(mut cond: impl FnMut() -> bool) -> bool {
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while std::time::Instant::now() < deadline {
        if cond() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

/// A strict `run` of the probe that stays alive until `wait` exists; the extra libtest
/// filter `tag` (matches no test) makes the agent's command line unique.
fn spawn_waiting_run(home: &Path, work: &Path, wait: &Path, tag: &str) -> std::process::Child {
    cli_cmd(home, work)
        .args(["run", "--no-pty", "--strict", "--"])
        .args(probe_argv())
        .arg(tag)
        .env(PROBE_ENV, "1")
        .env("XDG_HYP_PROBE_WAIT_FILE", wait)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn run --strict")
}

#[test]
fn strict_allowlists_socket_families_and_blocks_host_unix_sockets() {
    if !strict_or_skip("strict_allowlists_socket_families_and_blocks_host_unix_sockets") {
        return;
    }
    let home = tempdir().expect("home");
    let work = tempdir().expect("work");
    // A host pathname socket in a fully granted directory (ssh-agent, docker.sock, ...).
    let sock = work.path().join("host.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&sock).expect("bind host socket");
    let open = probe_cmd()
        .env("XDG_HYP_PROBE_UNIX_PATH", &sock)
        .output()
        .expect("probe");
    assert_eq!(probe_result(&open, "connect_host_unix"), "ok");

    let (_env_dir, env_file) = fresh_agent_env_path();
    let out = output_with_agent_env(
        sandbox_exec_probe(home.path(), &env_file)
            .env("XDG_HYP_PROBE_SOCKETS", "1")
            .env("XDG_HYP_PROBE_UNIX_PATH", &sock),
        &env_file,
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(probe_result(&out, "vsock"), "denied");
    assert_eq!(probe_result(&out, "packet"), "denied");
    assert_eq!(probe_result(&out, "socketpair"), "ok");
    assert_eq!(probe_result(&out, "connect_host_unix"), "denied");
}

#[test]
fn strict_helpers_run_with_a_clean_env_and_only_the_agent_gets_its_env() {
    if !strict_or_skip("strict_helpers_run_with_a_clean_env_and_only_the_agent_gets_its_env") {
        return;
    }
    let home = tempdir().expect("home");
    let work = tempdir().expect("work");
    let wait = work.path().join("go");
    let child = cli_cmd(home.path(), work.path())
        .args(["run", "--no-pty", "--strict", "--"])
        .args(probe_argv())
        .env(PROBE_ENV, "1")
        .env("LD_PRELOAD", "")
        .env("GLIBC_TUNABLES", "")
        .env("XDG_HYP_PROBE_MARKER", "agent-only-marker")
        .env("XDG_HYP_PROBE_ENV_VAR", "XDG_HYP_PROBE_MARKER")
        .env("PGPASSWORD", "fixture")
        .env("CUSTOM_SERVICE_VALUE", "sk_live_fixture")
        .env("XDG_HYP_PROBE_WAIT_FILE", &wait)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn");
    let needle = home.path().to_string_lossy().into_owned();
    let helpers = |p: &(u32, String)| p.1.contains("__sandbox-") && p.1.contains(&needle);
    assert!(
        wait_until(|| processes_matching("__sandbox-")
            .iter()
            .filter(|p| helpers(p))
            .count()
            >= 2),
        "sandbox helpers never appeared"
    );
    let mut inspected = 0;
    for (pid, cmdline) in processes_matching("__sandbox-")
        .iter()
        .filter(|p| helpers(p))
    {
        let Ok(raw) = fs::read(format!("/proc/{pid}/environ")) else {
            continue;
        };
        inspected += 1;
        let environ = String::from_utf8_lossy(&raw).into_owned();
        for var in environ.split('\0').filter(|v| !v.is_empty()) {
            let key = var.split('=').next().unwrap_or_default();
            assert!(
                key == "PATH" || key.starts_with("HYPERION_STRICT_SIMULATE_"),
                "helper {cmdline} inherited {key}"
            );
        }
    }
    fs::write(&wait, "").expect("release");
    let out = child.wait_with_output().expect("wait");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(inspected >= 2, "could not inspect the helper environments");
    assert_eq!(probe_result(&out, "agent_env"), "ok");
    assert_eq!(probe_result(&out, "inherited_db_password"), "denied");
    assert_eq!(probe_result(&out, "inherited_service_value"), "denied");
    // The private env file is gone once the agent started.
    let leftovers: Vec<_> = fs::read_dir(home.path())
        .expect("home")
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("fwd-"))
        .collect();
    assert!(
        leftovers.is_empty(),
        "forward dir left behind: {leftovers:?}"
    );
}

#[test]
fn run_strict_refuses_sockets_and_protected_files_as_stdio() {
    use std::os::fd::OwnedFd;
    if !strict_or_skip("run_strict_refuses_sockets_and_protected_files_as_stdio") {
        return;
    }
    let home = tempdir().expect("home");
    let work = tempdir().expect("work");
    let marker = work.path().join("child-ran");
    let inside = fs::File::create(home.path().join("captured.log")).expect("file in home");
    let (sock, _peer) = std::os::unix::net::UnixStream::pair().expect("pair");
    let cases: Vec<(&str, std::process::Stdio)> = vec![
        ("protected file", inside.into()),
        ("socket", OwnedFd::from(sock).into()),
    ];
    for (what, stdout) in cases {
        let out = cli_cmd(home.path(), work.path())
            .args(["run", "--no-pty", "--strict", "--", "touch"])
            .arg(&marker)
            .stdin(std::process::Stdio::null())
            .stdout(stdout)
            .stderr(std::process::Stdio::piped())
            .output()
            .expect("run --strict");
        assert_eq!(
            out.status.code(),
            Some(i32::from(SANDBOX_SETUP_FAILED_EXIT)),
            "{what}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("stdout is"),
            "{what}"
        );
        assert!(!marker.exists(), "{what}: the agent ran");
    }
    // A socket as stdin (some agent harnesses) is refused with the way out.
    let (sock, _peer) = std::os::unix::net::UnixStream::pair().expect("pair");
    let out = cli_cmd(home.path(), work.path())
        .args(["run", "--no-pty", "--strict", "--", "touch"])
        .arg(&marker)
        .stdin(OwnedFd::from(sock))
        .output()
        .expect("run --strict");
    assert_eq!(
        out.status.code(),
        Some(i32::from(SANDBOX_SETUP_FAILED_EXIT))
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("stdin is a socket"), "{stderr}");
    assert!(stderr.contains("</dev/null"), "{stderr}");
    assert!(!marker.exists(), "socket stdin: the agent ran");
    // A plain file outside protected paths is fine.
    let ok = fs::File::create(work.path().join("out.log")).expect("file");
    let out = cli_cmd(home.path(), work.path())
        .args(["run", "--no-pty", "--strict", "--", "touch"])
        .arg(&marker)
        .stdin(std::process::Stdio::null())
        .stdout(ok)
        .output()
        .expect("run --strict");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(marker.exists());
}

#[test]
fn run_strict_works_when_hyperion_home_exceeds_the_unix_socket_limit() {
    if !strict_or_skip("run_strict_works_when_hyperion_home_exceeds_the_unix_socket_limit") {
        return;
    }
    let root = tempdir().expect("root");
    let home = root.path().join("a".repeat(70)).join("b".repeat(70));
    fs::create_dir_all(&home).expect("deep home");
    assert!(home.as_os_str().len() > 110);
    let work = tempdir().expect("work");
    let set = cli_cmd(&home, work.path())
        .args(["secret", "set", "REDIS_URL", "--value"])
        .arg("redis://app:real-password@127.0.0.1:1/0")
        .output()
        .expect("secret set");
    assert!(
        set.status.success(),
        "{}",
        String::from_utf8_lossy(&set.stderr)
    );
    let out = cli_cmd(&home, work.path())
        .args(["run", "--no-pty", "--strict", "-s", "REDIS_URL=REDIS_URL"])
        .arg("--")
        .args(probe_argv())
        .env(PROBE_ENV, "1")
        .env("XDG_HYP_PROBE_REDIS_ENV", "REDIS_URL")
        .env("XDG_HYP_PROBE_DENIED_FILE", home.join("ca-key.pem"))
        .env("XDG_HYP_PROBE_LIST_DIR", &home)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run --strict");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Both forwarded listeners are reachable; the deep data dir stays hidden.
    assert_eq!(probe_result(&out, "connect_allowed"), "ok");
    assert_eq!(probe_result(&out, "ghost_redis"), "ok");
    assert_eq!(probe_result(&out, "read_secret"), "denied");
    assert_eq!(probe_result(&out, "list_home"), "denied");
}

#[test]
fn run_strict_dials_the_exact_proxy_address() {
    if !strict_or_skip("run_strict_dials_the_exact_proxy_address") {
        return;
    }
    let home = tempdir().expect("home");
    let work = tempdir().expect("work");
    if TcpListener::bind("[::1]:0").is_ok() {
        let out = cli_cmd(home.path(), work.path())
            .args([
                "run",
                "--no-pty",
                "--strict",
                "--proxy-addr",
                "[::1]:0",
                "--",
            ])
            .args(probe_argv())
            .env(PROBE_ENV, "1")
            .stdin(std::process::Stdio::null())
            .output()
            .expect("run --strict");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(probe_result(&out, "connect_allowed"), "ok");
    } else {
        eprintln!("SKIP IPv6 proxy check: no ::1 here");
    }
    // A listener on a non-loopback address cannot be re-exposed faithfully: refuse.
    let marker = work.path().join("child-ran");
    let addr = host_ip().map_or_else(|| "192.0.2.1:0".to_owned(), |ip| format!("{ip}:0"));
    let out = cli_cmd(home.path(), work.path())
        .args([
            "run",
            "--no-pty",
            "--strict",
            "--proxy-addr",
            &addr,
            "--",
            "touch",
        ])
        .arg(&marker)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run --strict");
    assert_ne!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    if host_ip().is_some() {
        assert_eq!(
            out.status.code(),
            Some(i32::from(SANDBOX_SETUP_FAILED_EXIT)),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    assert!(!marker.exists());
}

#[test]
fn killing_the_forwarder_stops_the_agent_and_fails_the_run() {
    if !strict_or_skip("killing_the_forwarder_stops_the_agent_and_fails_the_run") {
        return;
    }
    let home = tempdir().expect("home");
    let work = tempdir().expect("work");
    let tag = format!("zz-agent-tag-{}", std::process::id());
    let child = spawn_waiting_run(home.path(), work.path(), &work.path().join("never"), &tag);
    let needle = home.path().to_string_lossy().into_owned();
    let forwarder = || {
        processes_matching("__sandbox-forward")
            .into_iter()
            .find(|p| p.1.contains(&needle))
    };
    assert!(wait_until(
        || forwarder().is_some() && !processes_matching(&tag).is_empty()
    ));
    let (pid, _) = forwarder().expect("forwarder");
    let pid = nix::unistd::Pid::from_raw(i32::try_from(pid).expect("pid"));
    nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGKILL).expect("kill forwarder");
    let out = child.wait_with_output().expect("wait");
    assert_ne!(out.status.code(), Some(0), "the run must fail");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("forwarder exited unexpectedly"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        wait_until(|| processes_matching(&tag).is_empty()),
        "the agent survived"
    );
}

#[test]
fn background_processes_die_with_the_strict_run() {
    if !strict_or_skip("background_processes_die_with_the_strict_run") {
        return;
    }
    let home = tempdir().expect("home");
    let work = tempdir().expect("work");
    let tag = format!("zz-orphan-{}", std::process::id());
    let out = cli_cmd(home.path(), work.path())
        .args(["run", "--no-pty", "--strict", "--"])
        .args(probe_argv())
        .env(PROBE_ENV, "1")
        .env("XDG_HYP_PROBE_ORPHAN_TAG", &tag)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run --strict");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(probe_result(&out, "orphan_spawned"), "ok");
    assert!(
        wait_until(|| processes_matching(&tag).is_empty()),
        "background process outlived the run: {:?}",
        processes_matching(&tag)
    );
}

#[test]
fn strict_refuses_malformed_auto_dotenv_before_spawning() {
    if !strict_or_skip("strict_refuses_malformed_auto_dotenv_before_spawning") {
        return;
    }
    let home = tempdir().expect("home");
    let work = tempdir().expect("work");
    fs::write(work.path().join(".env"), "missing-equals-sign\n").unwrap();
    let marker = work.path().join("spawned");
    let out = cli_cmd(home.path(), work.path())
        .env_remove(NO_ENV_FILE_ENV)
        .args(["run", "--no-pty", "--strict", "--", "touch"])
        .arg(&marker)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(SANDBOX_SETUP_FAILED_EXIT.into()));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--strict could not load ./.env"),
        "{stderr}"
    );
    assert!(stderr.contains("--no-env-file"), "{stderr}");
    assert!(!marker.exists());
}

#[test]
fn strict_masks_nested_dotenv_files() {
    if !strict_or_skip("strict_masks_nested_dotenv_files") {
        return;
    }
    let home = tempdir().unwrap();
    let work = tempdir().unwrap();
    for name in MASKED_DOTENV.into_iter().chain(READABLE_DOTENV) {
        let path = work.path().join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, DOTENV_CONTENT).unwrap();
    }
    let out = cli_cmd(home.path(), work.path())
        .args(["run", "--no-pty", "--strict", "--"])
        .args(probe_argv())
        .env(PROBE_ENV, "1")
        .env("XDG_HYP_PROBE_DOTENV", "1")
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    for path in MASKED_DOTENV {
        let read = probe_result(&out, path);
        assert!(
            matches!(read.as_str(), "empty" | "denied"),
            "{path}: {read}"
        );
    }
    for path in READABLE_DOTENV {
        assert_eq!(probe_result(&out, path), "ok", "{path}");
    }
}

#[test]
fn strict_hides_explicit_and_auto_loaded_env_files_but_keeps_the_root_usable() {
    if !strict_or_skip("strict_hides_explicit_and_auto_loaded_env_files_but_keeps_the_root_usable")
    {
        return;
    }
    let home = tempdir().expect("home");
    let work = tempdir().expect("work");
    let dotenv = work.path().join(".env");
    fs::write(&dotenv, "APP_MODE=dev-config-value\n").expect(".env");
    let extra = work.path().join("prod.env");
    fs::write(&extra, "OTHER_MODE=prod-config-value\n").expect("prod.env");

    let local = work.path().join(".env.local");
    fs::write(&local, "APP_MODE=local-value\n").expect(".env.local");
    std::os::unix::fs::symlink(&local, work.path().join(".env.development")).unwrap();
    let runs: Vec<(Vec<String>, &Path)> = vec![
        (vec![], &dotenv),
        (vec![], &local),
        (vec!["--no-env-file".into()], &local),
        (
            vec!["--env-file".into(), extra.to_string_lossy().into_owned()],
            &local,
        ),
        (
            vec!["--env-file".into(), extra.to_string_lossy().into_owned()],
            &extra,
        ),
    ];
    for (flags, masked) in runs {
        let out = cli_cmd(home.path(), work.path())
            .env_remove(NO_ENV_FILE_ENV)
            .args(["run", "--no-pty", "--strict"])
            .args(&flags)
            .arg("--")
            .args(probe_argv())
            .env(PROBE_ENV, "1")
            .env("XDG_HYP_PROBE_LIST_DIR", work.path())
            .env(
                "XDG_HYP_PROBE_WRITE_OK_FILE",
                work.path().join("new-top-level.txt"),
            )
            .env("XDG_HYP_PROBE_MASKED_FILE", masked)
            .stdin(std::process::Stdio::null())
            .output()
            .expect("run --strict");
        assert!(
            out.status.success(),
            "{flags:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            probe_result(&out, "list_home"),
            "ok",
            "{flags:?}: ls of the project root"
        );
        assert_eq!(
            probe_result(&out, "write_workdir"),
            "ok",
            "{flags:?}: top-level create"
        );
        let read = probe_result(&out, "masked_read");
        assert!(
            read == "empty" || read == "denied",
            "{flags:?}: env file {read}"
        );
        // Nothing the agent wrote reached the file (asserted after the loop).
    }
    // The masks lived only in the sandbox's mount namespace.
    assert_eq!(
        fs::read_to_string(&dotenv).expect(".env"),
        "APP_MODE=dev-config-value\n"
    );
    assert_eq!(
        fs::read_to_string(&extra).expect("prod.env"),
        "OTHER_MODE=prod-config-value\n"
    );
}

#[test]
fn strict_agent_cannot_see_other_runs_env_handoffs() {
    if !strict_or_skip("strict_agent_cannot_see_other_runs_env_handoffs") {
        return;
    }
    let home = tempdir().expect("home");
    let work = tempdir().expect("work");
    // A concurrent run's pending handoff, as `hyperion run` would stage it.
    let (decoy_dir, decoy) = fresh_agent_env_path();
    hyperion_cli::sandbox::write_agent_env(
        &decoy,
        [("OTHER_RUN_SECRET".into(), "decoy-value".into())],
    )
    .expect("decoy");
    let base = decoy_dir.path().parent().expect("base").to_path_buf();
    let out = cli_cmd(home.path(), work.path())
        .args(["run", "--no-pty", "--strict", "--"])
        .args(probe_argv())
        .env(PROBE_ENV, "1")
        .env("XDG_HYP_PROBE_HANDOFF_BASE", &base)
        .env("XDG_HYP_PROBE_MASKED_FILE", &decoy)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run --strict");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let listing = probe_result(&out, "handoff_listing");
    assert!(
        listing == "empty" || listing == "denied",
        "handoff base {listing}"
    );
    assert_eq!(
        probe_result(&out, "masked_read"),
        "denied",
        "decoy readable"
    );
    assert!(decoy.exists(), "the host handoff is untouched");
}

#[test]
fn strict_agent_cannot_create_namespaces() {
    if !strict_or_skip("strict_agent_cannot_create_namespaces") {
        return;
    }
    let home = tempdir().expect("home");
    let open = probe_cmd()
        .env("XDG_HYP_PROBE_UNSHARE", "1")
        .output()
        .expect("probe");
    assert_eq!(probe_result(&open, "unshare"), "ok");
    let (_env_dir, env_file) = fresh_agent_env_path();
    let out = output_with_agent_env(
        sandbox_exec_probe(home.path(), &env_file).env("XDG_HYP_PROBE_UNSHARE", "1"),
        &env_file,
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(probe_result(&out, "unshare"), "denied");
}
