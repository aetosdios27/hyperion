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
use hyperion_cli::sandbox_net::{PROBE_NETNS_SUBCOMMAND, SIMULATE_NO_USERNS_ENV};
use hyperion_cli::storage::{DISABLE_KEYRING_ENV, NO_ENV_FILE_ENV};
use tempfile::tempdir;

const PROBE_ENV: &str = "HYP_STRICT_PROBE";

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

    // The proxy port: explicit, or taken from the HTTPS_PROXY Hyperion injected.
    let proxy_port = std::env::var("HYP_PROBE_ALLOW_PORT").ok().or_else(|| {
        std::env::var("HTTPS_PROXY").ok().and_then(|u| {
            u.rsplit(':')
                .next()
                .map(|p| p.trim_end_matches('/').to_owned())
        })
    });
    if let Some(port) = proxy_port.and_then(|p| p.parse::<u16>().ok()) {
        report("connect_allowed", try_connect(port));
    }
    if let Some(port) = std::env::var("HYP_PROBE_DENY_PORT")
        .ok()
        .and_then(|p| p.parse::<u16>().ok())
    {
        report("connect_denied", try_connect(port));
    }
    if let Ok(path) = std::env::var("HYP_PROBE_SECRET_FILE") {
        report("read_secret", fs::read(path).is_ok());
    }
    if let Ok(path) = std::env::var("HYP_PROBE_READ_OK_FILE") {
        report("read_ca", fs::read(path).is_ok());
    }
    if let Ok(path) = std::env::var("HYP_PROBE_POLICY_FILE") {
        report("read_policy", fs::read(&path).is_ok());
        let write = fs::OpenOptions::new().append(true).open(&path).is_ok();
        report("write_policy", write);
    }
    if let Ok(addr) = std::env::var("HYP_PROBE_EXTERNAL_ADDR")
        && let Ok(addr) = addr.parse::<std::net::SocketAddr>()
    {
        report(
            "connect_external",
            TcpStream::connect_timeout(&addr, Duration::from_secs(3)).is_ok(),
        );
    }
    if let Ok(var) = std::env::var("HYP_PROBE_PG_ENV") {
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
    if let Ok(path) = std::env::var("HYP_PROBE_LIST_DIR") {
        report("list_home", fs::read_dir(path).is_ok());
    }
    if let Ok(fd) = std::env::var("HYP_PROBE_INHERITED_FD") {
        // Present in /proc/self/fd only if the descriptor survived the exec.
        report(
            "inherited_fd",
            fs::read_link(format!("/proc/self/fd/{fd}")).is_ok(),
        );
    }
    if let Ok(desc) = std::env::var("HYP_PROBE_KEY_DESC") {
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
    if let Ok(path) = std::env::var("HYP_PROBE_WRITE_OK_FILE") {
        report("write_workdir", fs::write(path, "ok").is_ok());
    }
}

/// The host's primary non-loopback IPv4 address, if any (no packet is sent).
fn host_ip() -> Option<std::net::IpAddr> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("192.0.2.1:9").ok()?;
    let ip = sock.local_addr().ok()?.ip();
    (!ip.is_loopback() && !ip.is_unspecified()).then_some(ip)
}

/// Serves `<dir>/<port>.sock` like `hyperion run` does: relays to `127.0.0.1:<port>`.
fn serve_forward_socket(dir: &Path, port: u16) {
    let listener =
        std::os::unix::net::UnixListener::bind(dir.join(format!("{port}.sock"))).expect("uds");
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

    let mut cmd = Command::new(hyperion_bin());
    cmd.arg(SANDBOX_EXEC_SUBCOMMAND)
        .args(["--forward-dir", fwd.path().to_str().expect("utf-8")])
        .args(["--allow-tcp-port", &allowed_port.to_string()])
        .args(["--hide", home.path().to_str().expect("utf-8")])
        .args([
            "--read-only",
            home.path().join("ca.pem").to_str().expect("utf-8"),
        ])
        .arg("--")
        .args(probe_argv())
        .env(PROBE_ENV, "1")
        .env("HYP_PROBE_ALLOW_PORT", allowed_port.to_string())
        .env("HYP_PROBE_DENY_PORT", denied_port.to_string())
        .env("HYP_PROBE_SECRET_FILE", home.path().join("vault.age"))
        .env("HYP_PROBE_READ_OK_FILE", home.path().join("ca.pem"))
        .env("HYP_PROBE_WRITE_OK_FILE", work.path().join("out.txt"))
        .env("HYP_PROBE_LIST_DIR", home.path())
        .env_remove(SIMULATE_UNSUPPORTED_ENV)
        .env_remove(SIMULATE_NO_USERNS_ENV);
    let external = host_ip().map(|ip| std::net::SocketAddr::new(ip, allowed_port));
    if let Some(addr) = external {
        cmd.env("HYP_PROBE_EXTERNAL_ADDR", addr.to_string());
    }
    let out = cmd.output().expect("run sandbox-exec");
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
    let home = tempdir().expect("home");
    let work = tempdir().expect("work");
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
        .env("HYP_PROBE_DENY_PORT", other_port.to_string())
        .env("HYP_PROBE_SECRET_FILE", &ca_key)
        .env("HYP_PROBE_READ_OK_FILE", home.path().join("ca-bundle.pem"))
        .env("HYP_PROBE_POLICY_FILE", &policy)
        .env(
            "HYP_PROBE_WRITE_OK_FILE",
            work.path().join("agent-output.txt"),
        )
        .env("HYP_PROBE_LIST_DIR", home.path())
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
    assert_eq!(probe_result(&out, "read_policy"), "ok");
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
fn run_strict_refuses_to_start_when_unsupported() {
    let home = tempdir().expect("home");
    let work = tempdir().expect("work");
    let marker = work.path().join("child-ran");

    let out = cli_cmd(home.path(), work.path())
        .args(["run", "--no-pty", "--strict", "--", "touch"])
        .arg(&marker)
        .env(SIMULATE_UNSUPPORTED_ENV, "1")
        .output()
        .expect("hyperion run --strict");
    assert_eq!(
        out.status.code(),
        Some(i32::from(SANDBOX_SETUP_FAILED_EXIT)),
        "must refuse to start with the setup-failure code"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--strict cannot be enforced"),
        "unexpected stderr: {stderr}"
    );
    assert!(!marker.exists(), "child must never run unsandboxed");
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
    match probe_support() {
        Ok(_) => assert!(msg.contains("supported"), "{msg}"),
        Err(_) => assert!(msg.contains("unavailable"), "{msg}"),
    }
}

fn probe_cmd() -> Command {
    let argv = probe_argv();
    let mut cmd = Command::new(&argv[0]);
    cmd.args(&argv[1..]).env(PROBE_ENV, "1");
    cmd
}

fn sandbox_exec_probe(home: &Path) -> Command {
    let mut cmd = Command::new(hyperion_bin());
    cmd.env_remove(SIMULATE_NO_USERNS_ENV);
    cmd.arg(SANDBOX_EXEC_SUBCOMMAND)
        .args(["--hide", home.to_str().expect("utf-8")])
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
        .env("HYP_PROBE_KEY_DESC", &desc)
        .output()
        .expect("probe");
    let strict = sandbox_exec_probe(home.path())
        .env("HYP_PROBE_KEY_DESC", &desc)
        .output()
        .expect("sandboxed probe");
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
        .env("HYP_PROBE_INHERITED_FD", &fd)
        .output()
        .expect("probe");
    let strict = sandbox_exec_probe(home.path())
        .env("HYP_PROBE_INHERITED_FD", &fd)
        .output()
        .expect("sandboxed probe");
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
        .env("HYP_PROBE_PG_ENV", "DATABASE_URL")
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
