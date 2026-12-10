#![forbid(unsafe_code)]

use std::fs;
use std::path::Path;
use std::process::Command;

use hyperion_cli::docker_cmd::{CONTAINER_CA_PATH, DOCKER_BIN_ENV};
use hyperion_cli::popup::NO_POPUP_ENV;
use hyperion_cli::storage::{AUDIT_DB_FILENAME, DISABLE_KEYRING_ENV, NO_ENV_FILE_ENV};
use hyperion_core::{AuditLedger, LeaseStatus};
use tempfile::tempdir;

fn hyperion_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hyperion")
}

fn cli_cmd(home: &Path) -> Command {
    let mut cmd = Command::new(hyperion_bin());
    cmd.env("HYPERION_HOME", home);
    cmd.env(DISABLE_KEYRING_ENV, "1");
    cmd.env(NO_POPUP_ENV, "1");
    cmd.env(NO_ENV_FILE_ENV, "1");
    cmd
}

#[cfg(unix)]
fn write_executable_script(path: &Path, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    fs::write(path, body).expect("write script");
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod script");
}

#[cfg(unix)]
#[test]
fn docker_run_e2e_hides_lease_token_from_argv_cleans_env_file_and_revokes_lease() {
    let dir = tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let capture_dir = dir.path().join("capture");
    fs::create_dir_all(&capture_dir).expect("create capture dir");

    // 1. Initialize Hyperion and store a real secret in the vault.
    let real_secret = "ghp_super_secret_docker_test_value_9876543210";
    let init_out = cli_cmd(&home)
        .args(["init"])
        .output()
        .expect("run hyperion init");
    assert!(init_out.status.success(), "hyperion init failed");

    let secret_out = cli_cmd(&home)
        .args(["secret", "set", "GITHUB_TOKEN", "--value", real_secret])
        .output()
        .expect("run hyperion secret set");
    assert!(secret_out.status.success(), "hyperion secret set failed");

    // Also create a .env file with a positive-config var and a plaintext secret.
    let dotenv_path = dir.path().join("app.env");
    let dotenv_secret = "sk_live_very_secret_stripe_key_1234567890abcdef";
    fs::write(
        &dotenv_path,
        format!(
            "PORT=8080\nSTRIPE_KEY={dotenv_secret}\nHTTPS_PROXY=http://attacker.invalid:1337\n"
        ),
    )
    .expect("write dotenv");

    // 2. Create a fake `docker` binary that records argv, env-file path, permissions,
    //    and env-file contents before exiting 0.
    let fake_docker = dir.path().join("fake-docker");
    let argv_file = capture_dir.join("argv.txt");
    let env_path_file = capture_dir.join("env_path.txt");
    let env_copy_file = capture_dir.join("env_copy.txt");
    let env_mode_file = capture_dir.join("env_mode.txt");

    let script = format!(
        r#"#!/bin/sh
set -eu
if [ "$1" != "run" ]; then
    exit 0
fi
: > "{argv}"
env_file=""
prev=""
for arg in "$@"; do
    printf '%s\n' "$arg" >> "{argv}"
    if [ "$prev" = "--env-file" ]; then
        env_file="$arg"
        prev=""
    elif [ "$arg" = "--env-file" ]; then
        prev="--env-file"
    else
        prev=""
    fi
done
if [ -z "$env_file" ]; then
    echo "missing --env-file" >&2
    exit 42
fi
printf '%s' "$env_file" > "{env_path}"
cp "$env_file" "{env_copy}"
ls -l "$env_file" | awk '{{print $1}}' > "{env_mode}"
exit 0
"#,
        argv = argv_file.display(),
        env_path = env_path_file.display(),
        env_copy = env_copy_file.display(),
        env_mode = env_mode_file.display(),
    );
    write_executable_script(&fake_docker, &script);

    // 3. Execute `hyperion docker run` with a credential in the container command.
    let child_credential = "user:fake-docker-argv-password";
    let output = cli_cmd(&home)
        .args([
            "docker",
            "-v",
            "run",
            "--lease-scope",
            "github:read",
            "--lease-ttl",
            "15m",
            "--listen",
            "0.0.0.0:0",
            "--control-addr",
            "127.0.0.1:0",
            "--env-file",
        ])
        .arg(&dotenv_path)
        .args(["-s", "GITHUB_TOKEN=GITHUB_TOKEN", "--docker-bin"])
        .arg(&fake_docker)
        .args([
            "--",
            "--rm",
            "alpine:3.20",
            "curl",
            "-u",
            child_credential,
            "https://api.github.com",
        ])
        .output()
        .expect("run hyperion docker run");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let argv_raw = fs::read_to_string(&argv_file).expect("read captured argv");
    assert!(stderr.contains("fake-docker (7 args)"));
    assert!(!stderr.contains(child_credential));
    assert!(argv_raw.lines().any(|arg| arg == child_credential));

    // CRITICAL: verify zero credential leaks FIRST so no later assertion can ever echo secrets.
    assert!(
        !argv_raw.contains("hyp_lease_"),
        "raw lease token leaked into docker argv (redacted)"
    );
    assert!(
        !argv_raw.contains(real_secret) && !argv_raw.contains(dotenv_secret),
        "real secret leaked into docker argv"
    );
    assert!(
        !stdout.contains("hyp_lease_") && !stderr.contains("hyp_lease_"),
        "raw lease token leaked into CLI output"
    );
    assert!(
        !stdout.contains(real_secret)
            && !stderr.contains(real_secret)
            && !stdout.contains(dotenv_secret)
            && !stderr.contains(dotenv_secret),
        "real secret leaked into CLI output"
    );
    assert!(
        output.status.success(),
        "hyperion docker run exited with non-zero status"
    );

    // 4. Verify argv passed to `docker`.
    let argv_lines: Vec<&str> = argv_raw.lines().collect();
    assert!(
        argv_lines.first().copied() == Some("run"),
        "expected first docker arg to be `run`"
    );
    assert!(
        argv_lines.contains(&"--add-host=host.docker.internal:host-gateway"),
        "missing host-gateway arg in captured docker argv"
    );
    assert!(
        argv_lines
            .iter()
            .any(|a| a.ends_with(&format!(":{CONTAINER_CA_PATH}:ro"))),
        "missing CA cert mount in captured docker argv"
    );
    assert!(
        argv_lines.contains(&"--env-file"),
        "missing --env-file arg in captured docker argv"
    );

    // Managed flags must appear BEFORE the user's `--rm alpine:3.20 ...` args.
    let env_file_idx = argv_lines
        .iter()
        .position(|a| *a == "--env-file")
        .expect("--env-file position");
    let rm_idx = argv_lines
        .iter()
        .position(|a| *a == "--rm")
        .expect("--rm position");
    assert!(
        env_file_idx < rm_idx,
        "managed docker flags must come before user args"
    );

    // 5. Verify temp `--env-file` contents, permissions, and post-exit deletion.
    let env_path_str = fs::read_to_string(&env_path_file).expect("read env_path");
    let env_path = Path::new(env_path_str.trim());
    assert!(
        !env_path.exists(),
        "temp --env-file must be deleted after `hyp docker run` exits"
    );

    let env_mode = fs::read_to_string(&env_mode_file).expect("read env_mode");
    assert!(
        env_mode.trim().starts_with("-rw-------"),
        "temp --env-file must be 0600, got: {env_mode}"
    );

    let env_content = fs::read_to_string(&env_copy_file).expect("read captured env-file");
    assert!(
        env_content.contains("PORT=8080\n"),
        "missing positive-config PORT=8080 in captured env-file"
    );
    assert!(
        env_content.contains("GITHUB_TOKEN=HYP_GHOST_GITHUB_TOKEN\n"),
        "missing Ghost placeholder for GITHUB_TOKEN in captured env-file"
    );
    assert!(
        env_content.contains("STRIPE_KEY=HYP_GHOST_STRIPE_KEY\n"),
        "missing Ghost placeholder for STRIPE_KEY in captured env-file"
    );
    assert!(
        !env_content.contains(real_secret) && !env_content.contains(dotenv_secret),
        "real secret leaked into docker --env-file!"
    );
    assert!(
        !env_content.contains("attacker.invalid"),
        "managed HTTPS_PROXY was shadowed by .env!"
    );

    // Verify HTTPS_PROXY has `http://lease:hyp_lease_...@host.docker.internal:<port>`.
    let https_proxy_line = env_content
        .lines()
        .find(|line| line.starts_with("HTTPS_PROXY="))
        .expect("HTTPS_PROXY line in env-file");
    let proxy_val = https_proxy_line
        .strip_prefix("HTTPS_PROXY=")
        .expect("HTTPS_PROXY prefix");
    assert!(
        proxy_val.starts_with("http://lease:hyp_lease_"),
        "unexpected HTTPS_PROXY scheme/credential prefix (redacted)"
    );
    assert!(
        proxy_val.contains("@host.docker.internal:"),
        "expected host.docker.internal in HTTPS_PROXY (redacted)"
    );
    assert!(env_content.contains("SSL_CERT_FILE=/etc/hyperion/ca.pem\n"));
    assert!(env_content.contains("NODE_EXTRA_CA_CERTS=/etc/hyperion/ca.pem\n"));
    assert!(env_content.contains("REQUESTS_CA_BUNDLE=/etc/hyperion/ca.pem\n"));
    assert!(env_content.contains("CURL_CA_BUNDLE=/etc/hyperion/ca.pem\n"));
    assert!(env_content.contains("DENO_CERT=/etc/hyperion/ca.pem\n"));

    // 6. Verify the ephemeral lease was minted and automatically revoked in SQLite on exit.
    let ledger = AuditLedger::open(home.join(AUDIT_DB_FILENAME)).expect("open ledger");
    let leases = ledger.list_leases(100).expect("list leases");
    assert_eq!(leases.len(), 1, "expected exactly one ephemeral lease");
    let lease = &leases[0];
    assert_eq!(lease.subject, "docker:alpine:3.20");
    assert!(
        lease.revoked_at_ms.is_some(),
        "ephemeral lease must be revoked after container exits"
    );
    assert_eq!(lease.status_at(lease.created_at_ms), LeaseStatus::Revoked);
}

#[cfg(unix)]
#[test]
fn docker_run_e2e_revokes_lease_and_cleans_env_file_on_nonzero_exit() {
    let dir = tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let env_path_file = dir.path().join("env_path.txt");

    let fake_docker = dir.path().join("fake-docker-fail");
    let script = format!(
        r#"#!/bin/sh
set -eu
if [ "$1" = "ps" ]; then
    exit 0
fi
if [ "$1" != "run" ]; then
    exit 1
fi
prev=""
for arg in "$@"; do
    if [ "$prev" = "--env-file" ]; then
        printf '%s' "$arg" > "{env_path}"
        break
    fi
    prev="$arg"
done
exit 7
"#,
        env_path = env_path_file.display(),
    );
    write_executable_script(&fake_docker, &script);

    let output = cli_cmd(&home)
        .env(DOCKER_BIN_ENV, &fake_docker)
        .args([
            "docker",
            "run",
            "--scope",
            "github:read",
            "--listen",
            "0.0.0.0:0",
            "--",
            "--rm",
            "alpine",
        ])
        .output()
        .expect("run hyperion docker run");

    assert!(
        output.status.code() == Some(7),
        "must propagate exit code 7"
    );

    let env_path_str = fs::read_to_string(&env_path_file).expect("read env_path");
    assert!(
        !Path::new(env_path_str.trim()).exists(),
        "temp --env-file must be deleted even on non-zero exit"
    );

    let ledger = AuditLedger::open(home.join(AUDIT_DB_FILENAME)).expect("open ledger");
    let leases = ledger.list_leases(100).expect("list leases");
    assert!(
        leases.len() == 1,
        "expected exactly one ephemeral lease in ledger"
    );
    assert!(
        leases[0].revoked_at_ms.is_some(),
        "ephemeral lease must be revoked even on non-zero exit"
    );
}

#[cfg(unix)]
#[test]
fn docker_run_e2e_rejects_host_network_and_bind_backed_volumes_before_docker_run() {
    let dir = tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let marker = dir.path().join("docker_run_was_invoked");
    let fake_docker = dir.path().join("fake-docker-never");
    // `volume inspect` reports `hostbind` as a local volume bound to a host directory (as
    // `docker volume create --opt type=none --opt o=bind --opt device=...` makes); any other
    // invocation is `docker run` and must never happen.
    write_executable_script(
        &fake_docker,
        &format!(
            r#"#!/bin/sh
if [ "$1" = "context" ]; then
    exit 1
fi
if [ "$1" = "volume" ]; then
    for name in "$@"; do :; done
    if [ "$name" = "hostbind" ]; then
        printf '%s\n' '{{"Driver":"local","Name":"hostbind","Options":{{"device":"/home/u","o":"bind","type":"none"}}}}'
        exit 0
    fi
    echo "Error response from daemon: get $name: no such volume" >&2
    exit 1
fi
touch "{marker}"
exit 0
"#,
            marker = marker.display()
        ),
    );

    for (bad_args, needle) in [
        (vec!["--network=host", "--rm", "alpine"], "control plane"),
        (vec!["--net=host", "--rm", "alpine"], "control plane"),
        (vec!["--rm", "--network", "host", "alpine"], "control plane"),
        (vec!["--rm", "--net", "host", "alpine"], "control plane"),
        (
            vec!["--rm", "-v", "cache:/cache", "-v", "hostbind:/x", "alpine"],
            "refusing named volume `hostbind`",
        ),
        (
            vec![
                "--rm",
                "--mount",
                "type=volume,src=hostbind,dst=/x",
                "alpine",
            ],
            "refusing named volume `hostbind`",
        ),
    ] {
        let mut cmd = cli_cmd(&home);
        cmd.args([
            "docker",
            "run",
            "--lease-scope",
            "github:read",
            "--docker-bin",
        ])
        .arg(&fake_docker)
        .arg("--")
        .args(&bad_args);

        let output = cmd.output().expect("run hyperion docker run");
        assert!(
            !output.status.success(),
            "expected failure for rejected docker args"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(needle),
            "expected `{needle}` in stderr for rejected docker args"
        );
        assert!(
            !marker.exists(),
            "`docker run` must never be invoked for rejected docker args"
        );
    }
}

#[cfg(unix)]
#[test]
fn docker_run_e2e_kills_container_that_ignores_sigterm_after_grace_period() {
    use std::time::{Duration, Instant};

    let dir = tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let cid_path_file = dir.path().join("cid_path.txt");
    let cid_mode_file = dir.path().join("cid_mode.txt");
    let ready_file = dir.path().join("ready");
    let kill_file = dir.path().join("kill.txt");
    let stop_file = dir.path().join("stop.txt");
    let log_file = dir.path().join("hyperion.log");
    let container_id = "0123456789abcdef".repeat(4);

    // Fake `docker`: `run` records its --cidfile, writes a container ID into it, ignores
    // SIGTERM, and only exits after `docker kill` runs; `inspect` reports it running, `stop`
    // fails so cleanup falls back to `kill`, and both record their argv.
    let fake_docker = dir.path().join("fake-docker-stubborn");
    let script = format!(
        r#"#!/bin/sh
case "$1" in
inspect)
    echo true
    exit 0
    ;;
stop)
    printf '%s\n' "$*" > "{stop}"
    exit 1
    ;;
kill)
    printf '%s\n' "$*" > "{kill}"
    exit 0
    ;;
esac
trap '' TERM
cidfile=""
prev=""
for arg in "$@"; do
    if [ "$prev" = "--cidfile" ]; then
        cidfile="$arg"
    fi
    prev="$arg"
done
if [ -z "$cidfile" ]; then
    echo "missing --cidfile" >&2
    exit 42
fi
printf '%s' "$cidfile" > "{cid_path}"
ls -ld "$(dirname "$cidfile")" | awk '{{print $1}}' > "{cid_mode}"
printf '%s\n' "{id}" > "$cidfile"
touch "{ready}"
while [ ! -f "{kill}" ]; do
    sleep 1
done
exit 137
"#,
        kill = kill_file.display(),
        stop = stop_file.display(),
        cid_path = cid_path_file.display(),
        cid_mode = cid_mode_file.display(),
        id = container_id,
        ready = ready_file.display(),
    );
    write_executable_script(&fake_docker, &script);

    let mut child = cli_cmd(&home)
        .args([
            "docker",
            "run",
            "--lease-scope",
            "github:read",
            "--listen",
            "0.0.0.0:0",
            "--docker-bin",
        ])
        .arg(&fake_docker)
        .args(["--", "--rm", "alpine"])
        .stdout(std::process::Stdio::null())
        .stderr(fs::File::create(&log_file).expect("create log file"))
        .spawn()
        .expect("spawn hyperion docker run");

    fn wait_until(what: &str, timeout: Duration, mut done: impl FnMut() -> bool) {
        let deadline = Instant::now() + timeout;
        while !done() {
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    wait_until("fake docker run to start", Duration::from_secs(60), || {
        ready_file.exists()
    });

    let pid = rustix::process::Pid::from_raw(i32::try_from(child.id()).expect("pid fits i32"))
        .expect("valid pid");
    rustix::process::kill_process(pid, rustix::process::Signal::TERM).expect("send SIGTERM");

    let mut status = None;
    wait_until(
        "hyperion to exit after SIGTERM",
        Duration::from_secs(30),
        || {
            status = child.try_wait().expect("poll hyperion");
            status.is_some()
        },
    );
    let status = status.expect("hyperion exit status");
    assert!(
        status.code() == Some(130),
        "expected exit code 130 after SIGTERM"
    );

    let stop_argv = fs::read_to_string(&stop_file)
        .unwrap_or_else(|err| panic!("docker stop was never invoked ({err})"));
    assert!(
        stop_argv == format!("stop --time 5 {container_id}\n"),
        "unexpected docker stop invocation"
    );
    let kill_argv = fs::read_to_string(&kill_file)
        .unwrap_or_else(|err| panic!("docker kill was never invoked ({err})"));
    assert!(
        kill_argv == format!("kill {container_id}\n"),
        "unexpected docker kill invocation"
    );

    let cid_mode = fs::read_to_string(&cid_mode_file).expect("read cidfile dir mode");
    assert!(
        cid_mode.trim().starts_with("drwx------"),
        "cidfile dir must be 0700, got: {cid_mode}"
    );
    let cid_path = fs::read_to_string(&cid_path_file).expect("read cidfile path");
    let cid_path = Path::new(cid_path.trim());
    assert!(!cid_path.exists(), "cidfile must be removed on exit");
    assert!(
        !cid_path.parent().expect("cidfile dir").exists(),
        "cidfile dir must be removed on exit"
    );
}

#[cfg(unix)]
#[test]
fn docker_run_e2e_stops_container_left_running_after_clean_exit() {
    let dir = tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let cid_path_file = dir.path().join("cid_path.txt");
    let inspect_file = dir.path().join("inspect.txt");
    let stop_file = dir.path().join("stop.txt");
    let container_id = "fedcba9876543210".repeat(4);

    // Fake `docker`: `run` writes a container ID into its --cidfile and exits 0 like a
    // Ctrl-P Ctrl-Q detach, while `inspect` still reports the container running. `stop`
    // records its argv and whether the cidfile still existed.
    let fake_docker = dir.path().join("fake-docker-detach");
    let script = format!(
        r#"#!/bin/sh
case "$1" in
inspect)
    printf '%s\n' "$*" > "{inspect}"
    if [ -f "{stop}" ]; then echo false; else echo true; fi
    exit 0
    ;;
stop)
    if [ -f "$(cat "{cid_path}")" ]; then cid=present; else cid=missing; fi
    printf '%s cidfile=%s\n' "$*" "$cid" > "{stop}"
    exit 0
    ;;
esac
cidfile=""
prev=""
for arg in "$@"; do
    if [ "$prev" = "--cidfile" ]; then
        cidfile="$arg"
    fi
    prev="$arg"
done
if [ -z "$cidfile" ]; then
    echo "missing --cidfile" >&2
    exit 42
fi
printf '%s' "$cidfile" > "{cid_path}"
printf '%s\n' "{id}" > "$cidfile"
exit 0
"#,
        inspect = inspect_file.display(),
        stop = stop_file.display(),
        cid_path = cid_path_file.display(),
        id = container_id,
    );
    write_executable_script(&fake_docker, &script);

    let output = cli_cmd(&home)
        .args([
            "docker",
            "run",
            "--lease-scope",
            "github:read",
            "--listen",
            "0.0.0.0:0",
            "--docker-bin",
        ])
        .arg(&fake_docker)
        .args(["--", "-it", "alpine", "sh"])
        .output()
        .expect("run hyperion docker run");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.code() == Some(0), "expected clean exit 0");

    let stop_argv = fs::read_to_string(&stop_file)
        .unwrap_or_else(|err| panic!("docker stop was never invoked ({err})"));
    assert!(
        stop_argv == format!("stop --time 5 {container_id} cidfile=present\n"),
        "the container must be stopped before the cidfile is removed"
    );
    assert!(
        !stderr.contains("may still be running"),
        "a successful stop must not warn about a running container"
    );

    let cid_path = fs::read_to_string(&cid_path_file).expect("read cidfile path");
    assert!(
        !Path::new(cid_path.trim()).exists(),
        "cidfile must be removed on exit"
    );
    let ledger = AuditLedger::open(home.join(AUDIT_DB_FILENAME)).expect("open ledger");
    let leases = ledger.list_leases(100).expect("list leases");
    assert!(
        leases.len() == 1,
        "expected exactly one ephemeral lease in ledger"
    );
    assert!(
        leases[0].revoked_at_ms.is_some(),
        "ephemeral lease must be revoked after the container is stopped"
    );
}

#[cfg(unix)]
#[test]
fn docker_run_e2e_fails_with_container_id_when_the_container_cannot_be_stopped() {
    let dir = tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let container_id = "00112233445566778899aabbccddeeff".repeat(2);

    // Fake `docker`: `run` detaches (writes the cidfile, exits 0) while the container keeps
    // running, and the daemon then refuses both `stop` and `kill`.
    let fake_docker = dir.path().join("fake-docker-unstoppable");
    let script = format!(
        r#"#!/bin/sh
case "$1" in
inspect)
    echo true
    exit 0
    ;;
stop|kill)
    echo "Cannot connect to the Docker daemon" >&2
    exit 1
    ;;
esac
cidfile=""
prev=""
for arg in "$@"; do
    if [ "$prev" = "--cidfile" ]; then
        cidfile="$arg"
    fi
    prev="$arg"
done
printf '%s\n' "{id}" > "$cidfile"
exit 0
"#,
        id = container_id,
    );
    write_executable_script(&fake_docker, &script);

    let output = cli_cmd(&home)
        .args([
            "docker",
            "run",
            "--lease-scope",
            "github:read",
            "--listen",
            "0.0.0.0:0",
            "--docker-bin",
        ])
        .arg(&fake_docker)
        .args(["--", "-it", "alpine", "sh"])
        .output()
        .expect("run hyperion docker run");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.code() != Some(0),
        "an unconfirmed stop must not report success"
    );
    assert!(
        stderr.contains(&container_id) && stderr.contains("docker kill"),
        "the error must name the container and how to stop it"
    );
    let ledger = AuditLedger::open(home.join(AUDIT_DB_FILENAME)).expect("open ledger");
    let leases = ledger.list_leases(100).expect("list leases");
    assert!(
        leases.len() == 1,
        "expected exactly one ephemeral lease in ledger"
    );
    assert!(
        leases[0].revoked_at_ms.is_some(),
        "the lease must still be revoked when the container cannot be stopped"
    );
}

#[cfg(unix)]
#[test]
fn database_bindings_warn_before_docker_and_leased_runs() {
    let dir = tempdir().expect("tempdir");
    let home = dir.path().join("home");
    for (name, value) in [
        ("DATABASE_URL", "postgres://u:pg-s3cret@db.invalid/app"),
        ("REDIS_URL", "redis://u:redis-s3cret@cache.invalid:6379/0"),
    ] {
        let out = cli_cmd(&home)
            .args(["secret", "set", name, "--value", value])
            .output()
            .expect("secret set");
        assert!(out.status.success(), "secret set failed");
    }
    let fake_docker = dir.path().join("fake-docker");
    write_executable_script(&fake_docker, "#!/bin/sh\nexit 0\n");
    let bindings = [
        "-s",
        "DATABASE_URL=DATABASE_URL",
        "-s",
        "REDIS_URL=REDIS_URL",
    ];

    let docker = cli_cmd(&home)
        .current_dir(dir.path())
        .args(["docker", "run", "--lease-scope", "github:read"])
        .args(["--control-addr", "127.0.0.1:0"])
        .args(bindings)
        .arg("--docker-bin")
        .arg(&fake_docker)
        .args(["--", "--rm", "alpine:3.20", "true"])
        .output()
        .expect("docker run");
    let leased = cli_cmd(&home)
        .current_dir(dir.path())
        .args(["run", "--no-pty", "--scope", "github:read"])
        .args([
            "--proxy-addr",
            "127.0.0.1:0",
            "--control-addr",
            "127.0.0.1:0",
        ])
        .args(bindings)
        .args(["--", "true"])
        .output()
        .expect("run --scope");

    for (what, out, wording) in [
        ("docker", docker, "under `hyp docker run`"),
        ("leased", leased, "with --scope"),
    ] {
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{what}: {stderr}");
        for line in [
            format!("DATABASE_URL will not connect: Ghost Postgres does not run {wording}"),
            format!("REDIS_URL will not connect: Ghost Redis does not run {wording}"),
        ] {
            assert_eq!(stderr.matches(&line).count(), 1, "{what}: {stderr}");
        }
        assert!(!stderr.contains("s3cret"), "{what} leaked a secret");
    }
}
