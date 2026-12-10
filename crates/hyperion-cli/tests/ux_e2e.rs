#![forbid(unsafe_code)]

use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

use hyperion_cli::popup::NO_POPUP_ENV;
use hyperion_cli::storage::{
    DISABLE_KEYRING_ENV, NO_ENV_FILE_ENV, VAULT_FILE_FILENAME, VAULT_KEY_FILENAME,
    load_or_create_vault_key,
};
use hyperion_core::{EncryptedFileVault, NOTIFY_SIGNING_SECRET_KEY, SecretValue, SecretVault};
use serde_json::Value;
use tempfile::tempdir;

fn hyperion_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hyperion")
}

fn cli_cmd(home: &std::path::Path) -> Command {
    let mut cmd = Command::new(hyperion_bin());
    cmd.env("HYPERION_HOME", home);
    cmd.env(DISABLE_KEYRING_ENV, "1");
    cmd.env(NO_POPUP_ENV, "1");
    cmd.env(NO_ENV_FILE_ENV, "1");
    cmd
}

#[test]
fn no_arg_and_help_render_grouped_overview() {
    let tmp = tempdir().expect("tempdir");

    for args in [&[][..], &["--help"][..], &["-h"][..]] {
        let out = cli_cmd(tmp.path())
            .args(args)
            .output()
            .expect("run hyperion");
        assert!(out.status.success(), "args {args:?} should exit 0");
        let stdout = String::from_utf8_lossy(&out.stdout);
        for section in ["USAGE", "RUN", "SECRETS", "OBSERVE", "SYSTEM", "EXAMPLES"] {
            assert!(
                stdout.contains(section),
                "expected section/command '{section}' in output:\n{stdout}"
            );
        }
        for banned in ["QUICK START", "<agent>", "claude", "Zero-trust"] {
            assert!(!stdout.contains(banned), "unexpected '{banned}':\n{stdout}");
        }
        let command_names: Vec<_> = stdout
            .split_once("\nRUN\n")
            .expect("start of command groups")
            .1
            .split_once("\nFLAGS\n")
            .expect("end of command groups")
            .0
            .lines()
            .filter(|line| line.starts_with("  "))
            .filter_map(|line| line.split_whitespace().next())
            .collect();
        assert_eq!(
            command_names,
            [
                "run", "up", "gateway", "docker", "env", "secret", "lease", "audit", "mcp",
                "doctor", "shell", "system"
            ]
        );
    }
}

#[test]
fn shell_init_combines_hook_and_completion_with_no_extra_output() {
    let tmp = tempdir().expect("tempdir");
    let output = |args: &[&str]| {
        let out = cli_cmd(tmp.path())
            .args(args)
            .output()
            .expect("shell output");
        assert!(out.status.success(), "{args:?}: {:?}", out.stderr);
        assert!(out.stderr.is_empty(), "{args:?}: {:?}", out.stderr);
        out.stdout
    };

    for shell in ["bash", "zsh", "fish"] {
        let mut expected = output(&["hook", shell]);
        assert_eq!(expected, output(&["shell", "hook", shell]));
        expected.push(b'\n');
        let completion = output(&["completion", shell]);
        assert_eq!(completion, output(&["shell", "completion", shell]));
        expected.extend(completion);
        assert_eq!(expected, output(&["shell", "init", shell]));
    }
}

#[test]
fn webhook_secret_commands_share_the_legacy_vault_entry() {
    let tmp = tempdir().expect("tempdir");
    let home = tmp.path();

    for (set, remove) in [
        (
            &["secret", "set", "--webhook", "--from-stdin"][..],
            &["notify", "rm-secret"][..],
        ),
        (
            &["notify", "set-secret", "--from-stdin"][..],
            &["secret", "rm", "--webhook"][..],
        ),
    ] {
        let mut child = cli_cmd(home)
            .args(set)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn webhook set");
        let value = "test-only-webhook-signing-input";
        writeln!(child.stdin.take().expect("child stdin"), "{value}").expect("write secret");
        let output = child.wait_with_output().expect("wait for webhook set");
        assert!(output.status.success(), "{:?}", output.stderr);
        assert!(!String::from_utf8_lossy(&output.stdout).contains(value));
        assert!(!String::from_utf8_lossy(&output.stderr).contains(value));

        let key = load_or_create_vault_key(&home.join(VAULT_KEY_FILENAME)).expect("read vault key");
        let vault = EncryptedFileVault::new(home.join(VAULT_FILE_FILENAME), *key);
        assert_eq!(
            vault
                .get(NOTIFY_SIGNING_SECRET_KEY)
                .expect("signing secret")
                .expose(),
            value
        );

        let output = cli_cmd(home).args(remove).output().expect("remove secret");
        assert!(output.status.success(), "{:?}", output.stderr);
        assert!(vault.get(NOTIFY_SIGNING_SECRET_KEY).is_err());
    }
}

#[test]
fn version_human_and_json() {
    let tmp = tempdir().expect("tempdir");

    let human = cli_cmd(tmp.path())
        .arg("version")
        .output()
        .expect("run version");
    assert!(human.status.success());
    let human_out = String::from_utf8_lossy(&human.stdout);
    assert!(human_out.contains(env!("CARGO_PKG_VERSION")));

    let json_out = cli_cmd(tmp.path())
        .args(["version", "--json"])
        .output()
        .expect("run version --json");
    assert!(json_out.status.success());
    let parsed: Value = serde_json::from_slice(&json_out.stdout).expect("valid version json");
    assert_eq!(parsed["schema_version"], 1);
    assert_eq!(parsed["version"], env!("CARGO_PKG_VERSION"));
    assert!(parsed["target"].as_str().is_some_and(|s| !s.is_empty()));
}

#[test]
fn status_on_uninitialized_dir_is_strictly_readonly() {
    let tmp = tempdir().expect("tempdir");
    let uninit = tmp.path().join("fresh-home");
    assert!(!uninit.exists());

    let out = cli_cmd(&uninit)
        .args(["status", "--json"])
        .output()
        .expect("run status --json");
    assert!(out.status.success());
    assert!(
        !uninit.exists(),
        "hyp status must not create an uninitialized data dir"
    );

    let parsed: Value = serde_json::from_slice(&out.stdout).expect("valid status json");
    assert_eq!(parsed["schema_version"], 1);
    assert_eq!(parsed["initialized"], false);
    assert_eq!(parsed["data_dir"]["exists"], false);
}

#[test]
fn status_on_initialized_dir_reports_state_and_redacts_secrets() {
    let tmp = tempdir().expect("tempdir");
    let home = tmp.path().join("home");

    let init = cli_cmd(&home).arg("init").output().expect("run init");
    assert!(init.status.success());

    let real_secret = "sk_live_SUPER_SECRET_VALUE_999";
    let signing_secret = "whsec_TOP_SECRET_HMAC_KEY_777";

    // Seed the encrypted file vault directly so this test runs identically on Windows and Unix.
    let key = [0x42u8; 32];
    fs::write(home.join(VAULT_KEY_FILENAME), key).expect("write vault key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            home.join(VAULT_KEY_FILENAME),
            fs::Permissions::from_mode(0o600),
        )
        .expect("chmod vault key");
    }
    let vault = EncryptedFileVault::new(home.join(VAULT_FILE_FILENAME), key);
    vault
        .set(
            "HYP_GHOST_STRIPE_API_KEY",
            SecretValue::new(real_secret.to_owned()),
        )
        .expect("seed ghost secret");
    vault
        .set(
            NOTIFY_SIGNING_SECRET_KEY,
            SecretValue::new(signing_secret.to_owned()),
        )
        .expect("seed signing secret");

    let secret_webhook_token = "SECRET_WEBHOOK_PATH_TOKEN_42";
    fs::write(
        home.join("hyperion.toml"),
        format!(
            r#"version = 1

[notifications]
webhook_url = "https://hooks.example.com/v1/incoming/{secret_webhook_token}?auth=bearer123"
slack_webhook_url = "https://hooks.slack.com/services/T000/B000/SLACKSECRET999"
"#
        ),
    )
    .expect("write hyperion.toml");

    let list_dir = |dir: &std::path::Path| -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .expect("read_dir")
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    };
    let entries_before = list_dir(&home);
    let db_before = fs::read(home.join("audit.db")).expect("read audit.db before status");

    let out = cli_cmd(&home)
        .args(["status", "--json"])
        .output()
        .expect("run status --json");
    assert!(out.status.success());

    let entries_after = list_dir(&home);
    assert_eq!(
        entries_before, entries_after,
        "hyp status must not create sidecar files (e.g. audit.db-wal / audit.db-shm)"
    );
    let db_after = fs::read(home.join("audit.db")).expect("read audit.db after status");
    assert_eq!(
        db_before, db_after,
        "hyp status must not modify an existing audit.db"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);

    assert!(
        !stdout.contains(real_secret),
        "real Ghost secret leaked in status output"
    );
    assert!(
        !stdout.contains(signing_secret),
        "webhook signing secret leaked in status output"
    );
    assert!(
        !stdout.contains(secret_webhook_token),
        "webhook URL path token leaked in status output"
    );
    assert!(
        !stdout.contains("SLACKSECRET999"),
        "Slack webhook secret leaked in status output"
    );

    let parsed: Value = serde_json::from_str(&stdout).expect("valid status json");
    assert_eq!(parsed["schema_version"], 1);
    assert_eq!(parsed["initialized"], true);
    assert_eq!(parsed["vault"]["ghost_secret_count"], 1);
    assert_eq!(parsed["vault"]["webhook_signing_secret_configured"], true);
    assert_eq!(
        parsed["policy"]["webhook_sink_host"],
        "https://hooks.example.com"
    );
    assert_eq!(parsed["policy"]["slack_sink_configured"], true);
}

#[test]
fn doctor_reports_failures_and_passes_after_init() {
    let tmp = tempdir().expect("tempdir");
    let home = tmp.path().join("home");

    // Before init: doctor fails with remediation hints and does not create home.
    let before = cli_cmd(&home)
        .args(["doctor", "--json"])
        .current_dir(tmp.path())
        .output()
        .expect("run doctor before init");
    assert!(
        !before.status.success(),
        "doctor should exit non-zero before init"
    );
    assert!(!home.exists(), "doctor must stay read-only");
    let before_json: Value = serde_json::from_slice(&before.stdout).expect("valid doctor json");
    assert_eq!(before_json["schema_version"], 1);
    assert_eq!(before_json["healthy"], false);
    assert!(before_json["summary"]["fail"].as_u64().unwrap_or(0) >= 2);
    let before_vault = before_json["checks"]
        .as_array()
        .expect("checks array")
        .iter()
        .find(|c| c["id"] == "vault")
        .expect("vault check present");
    assert_eq!(before_vault["status"], "warn");
    assert_eq!(before_vault["remediation"], "hyp init");

    // Initialize and re-run doctor: must be healthy.
    let init = cli_cmd(&home).arg("init").output().expect("run init");
    assert!(init.status.success());

    let after = cli_cmd(&home)
        .args(["doctor", "--json"])
        .current_dir(tmp.path())
        .output()
        .expect("run doctor after init");
    assert!(
        after.status.success(),
        "doctor should exit 0 after init: {}",
        String::from_utf8_lossy(&after.stdout)
    );
    let after_json: Value = serde_json::from_slice(&after.stdout).expect("valid doctor json");
    assert_eq!(after_json["healthy"], true);
    assert_eq!(after_json["summary"]["fail"], 0);

    // Plaintext secret in ./.env triggers warn with `hyp env ghost` fix hint and never leaks value.
    let exposed_val = "sk_live_EXPOSED_DOTENV_SECRET_123456";
    fs::write(
        tmp.path().join(".env"),
        format!("STRIPE_API_KEY={exposed_val}\n"),
    )
    .expect("write .env");
    let with_env = cli_cmd(&home)
        .args(["doctor", "--json"])
        .current_dir(tmp.path())
        .output()
        .expect("run doctor with .env");
    assert!(with_env.status.success(), "warnings alone still exit 0");
    let with_env_str = String::from_utf8_lossy(&with_env.stdout);
    assert!(
        !with_env_str.contains(exposed_val),
        "doctor must never print plaintext .env values"
    );
    let with_env_json: Value = serde_json::from_str(&with_env_str).expect("valid json");
    let dotenv_check = with_env_json["checks"]
        .as_array()
        .expect("checks array")
        .iter()
        .find(|c| c["id"] == "dotenv")
        .expect("dotenv check present");
    assert_eq!(dotenv_check["status"], "warn");
    assert_eq!(dotenv_check["remediation"], "hyp env ghost");

    // Corrupted hyperion.toml with an invalid glob containing a secret token triggers a hard
    // failure and must NEVER echo the token in diagnostics.
    let secret_glob_token = "SECRET_GLOB_TOKEN_LEAK_CHECK_888";
    fs::write(
        home.join("hyperion.toml"),
        format!(
            r#"version = 1
[[rules]]
id = "bad-glob"
action = "deny"
hosts = ["api.example.com"]
methods = ["POST"]
paths = ["/[unclosed/{secret_glob_token}"]
"#
        ),
    )
    .expect("write invalid glob policy");
    let bad_policy = cli_cmd(&home)
        .args(["doctor", "--json"])
        .current_dir(tmp.path())
        .output()
        .expect("run doctor with bad policy");
    assert!(
        !bad_policy.status.success(),
        "invalid policy must fail doctor"
    );
    let bad_policy_str = String::from_utf8_lossy(&bad_policy.stdout);
    assert!(
        !bad_policy_str.contains(secret_glob_token),
        "doctor leaked invalid glob pattern containing secret token"
    );
    let bad_json: Value = serde_json::from_str(&bad_policy_str).expect("valid json");
    assert_eq!(bad_json["healthy"], false);

    // Swapping a valid CA private key from a second initialized directory into `home` must
    // fail doctor because the certificate's public key no longer matches the private key.
    let home2 = tmp.path().join("home2");
    assert!(
        cli_cmd(&home2)
            .arg("init")
            .output()
            .expect("init home2")
            .status
            .success()
    );
    fs::copy(home2.join("ca-key.pem"), home.join("ca-key.pem")).expect("swap mismatched ca key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(home.join("ca-key.pem"), fs::Permissions::from_mode(0o600))
            .expect("chmod swapped key");
    }
    let mismatched_ca = cli_cmd(&home)
        .args(["doctor", "--json"])
        .current_dir(tmp.path())
        .output()
        .expect("run doctor with mismatched CA key");
    assert!(!mismatched_ca.status.success());
    let mismatched_json: Value = serde_json::from_slice(&mismatched_ca.stdout).expect("valid json");
    let mismatched_check = mismatched_json["checks"]
        .as_array()
        .expect("checks array")
        .iter()
        .find(|c| c["id"] == "local_ca")
        .expect("local_ca check present");
    assert_eq!(mismatched_check["status"], "fail");

    // Fake PEM markers without valid cryptographic CA material must fail doctor.
    fs::write(
        home.join("ca.pem"),
        "-----BEGIN CERTIFICATE-----\nfake\n-----END CERTIFICATE-----\n",
    )
    .expect("write fake ca.pem");
    fs::write(
        home.join("ca-key.pem"),
        "-----BEGIN PRIVATE KEY-----\nfake\n-----END PRIVATE KEY-----\n",
    )
    .expect("write fake ca-key.pem");
    let bad_ca = cli_cmd(&home)
        .args(["doctor", "--json"])
        .current_dir(tmp.path())
        .output()
        .expect("run doctor with fake CA");
    assert!(!bad_ca.status.success());
    let bad_ca_json: Value = serde_json::from_slice(&bad_ca.stdout).expect("valid json");
    let ca_check = bad_ca_json["checks"]
        .as_array()
        .expect("checks array")
        .iter()
        .find(|c| c["id"] == "local_ca")
        .expect("local_ca check present");
    assert_eq!(ca_check["status"], "fail");
}

#[test]
fn status_supports_relative_and_unicode_data_dir_without_creating_sidecars() {
    let tmp = tempdir().expect("tempdir");
    let rel = "./state-über";
    let abs = tmp.path().join("state-über");

    let init = cli_cmd(&abs).arg("init").output().expect("run init");
    assert!(init.status.success());

    let mut before_entries: Vec<String> = fs::read_dir(&abs)
        .expect("read_dir")
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    before_entries.sort();

    let mut cmd = Command::new(hyperion_bin());
    cmd.current_dir(tmp.path())
        .env(DISABLE_KEYRING_ENV, "1")
        .env(NO_POPUP_ENV, "1")
        .env(NO_ENV_FILE_ENV, "1")
        .args(["--dir", rel, "status", "--json"]);
    let out = cmd.output().expect("run status with relative unicode dir");
    assert!(
        out.status.success(),
        "status failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let parsed: Value = serde_json::from_slice(&out.stdout).expect("valid status json");
    assert_eq!(parsed["initialized"], true);
    assert_eq!(parsed["ledger"]["present"], true);
    assert_eq!(parsed["ledger"]["error"], Value::Null);
    assert_eq!(parsed["ledger"]["audit_event_count"], 0);

    let mut after_entries: Vec<String> = fs::read_dir(&abs)
        .expect("read_dir")
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    after_entries.sort();
    assert_eq!(
        before_entries, after_entries,
        "status on relative/unicode dir must not create sidecars"
    );
}

#[test]
fn completion_generates_scripts_for_major_shells() {
    let tmp = tempdir().expect("tempdir");

    for shell in ["bash", "zsh", "fish", "powershell"] {
        let out = cli_cmd(tmp.path())
            .args(["completion", shell, "--bin", "hyp"])
            .output()
            .expect("run completion");
        assert!(
            out.status.success(),
            "completion {shell} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let script = String::from_utf8_lossy(&out.stdout);
        assert!(
            script.len() > 200 && script.contains("hyp"),
            "completion {shell} output unexpectedly short"
        );
    }
}

#[cfg(unix)]
#[test]
fn doctor_fix_repairs_permissions_and_missing_bundle() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    let init = cli_cmd(&home).arg("init").output().expect("run init");
    assert!(init.status.success());

    let key_path = home.join("ca-key.pem");
    fs::set_permissions(&home, fs::Permissions::from_mode(0o755)).expect("chmod home");
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).expect("chmod key");
    fs::remove_file(home.join("ca-bundle.pem")).expect("remove bundle");

    let broken = cli_cmd(&home)
        .args(["doctor", "--json"])
        .current_dir(tmp.path())
        .output()
        .expect("run doctor");
    assert!(!broken.status.success(), "broad perms must fail doctor");

    let fixed = cli_cmd(&home)
        .args(["doctor", "--fix", "--json"])
        .current_dir(tmp.path())
        .output()
        .expect("run doctor --fix");
    let json: Value = serde_json::from_slice(&fixed.stdout).expect("valid doctor json");
    assert!(
        fixed.status.success(),
        "doctor --fix should leave a healthy install: {json}"
    );
    let fixes = json["fixes_applied"].as_array().expect("fixes_applied");
    assert!(fixes.len() >= 3, "expected perms + bundle fixes: {fixes:?}");

    let mode = |p: &std::path::Path| fs::metadata(p).expect("stat").permissions().mode() & 0o777;
    assert_eq!(mode(&home), 0o700);
    assert_eq!(mode(&key_path), 0o600);
    assert!(home.join("ca-bundle.pem").is_file());

    // Idempotent: a second --fix has nothing to do.
    let again = cli_cmd(&home)
        .args(["doctor", "--fix", "--json"])
        .current_dir(tmp.path())
        .output()
        .expect("run doctor --fix again");
    let again_json: Value = serde_json::from_slice(&again.stdout).expect("valid doctor json");
    assert!(again_json.get("fixes_applied").is_none(), "{again_json}");
}

/// Writes a root CA with rcgen's legacy default `4096-01-01` expiry, as pre-0.2 Hyperion did.
#[cfg(unix)]
fn write_legacy_ca(home: &std::path::Path) {
    let mut params = rcgen::CertificateParams::default();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let key = rcgen::KeyPair::generate().expect("keygen");
    let cert = params.self_signed(&key).expect("self-sign");
    fs::write(home.join("ca.pem"), cert.pem()).expect("write ca.pem");
    fs::write(home.join("ca-key.pem"), key.serialize_pem()).expect("write ca-key.pem");
}

#[cfg(unix)]
#[test]
fn doctor_fix_rotation_warns_on_stderr_only_for_this_data_dirs_live_daemon() {
    use hyperion_cli::storage::{acquire_daemon_liveness_lock, acquire_daemon_lock};

    let tmp = tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    let other_home = tmp.path().join("other");
    let init = cli_cmd(&home).arg("init").output().expect("run init");
    assert!(init.status.success());
    fs::create_dir_all(&other_home).expect("other data dir");

    let fix = || {
        cli_cmd(&home)
            .args(["doctor", "--fix", "--json"])
            .current_dir(tmp.path())
            .output()
            .expect("run doctor --fix")
    };
    let assert_rotated_without_warning = |case: &str| {
        write_legacy_ca(&home);
        let out = fix();
        let json: Value = serde_json::from_slice(&out.stdout).expect("stdout stays pure JSON");
        assert!(
            json.to_string().contains("rotated legacy"),
            "{case}: {json}"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.contains("restart"),
            "{case}: unexpected warning: {stderr}"
        );
    };
    let token_file = |port: u16| home.join(format!("control-{port}.token"));

    // Impostors listen on BOTH loopback families at the port named by this data dir's token.
    // The liveness check is purely local, so neither may ever receive a connection (and with
    // it the operator token).
    let v4 = std::net::TcpListener::bind("127.0.0.1:0").expect("bind v4");
    let port = v4.local_addr().expect("addr").port();
    let v6 = std::net::TcpListener::bind(("::1", port)).ok();
    v4.set_nonblocking(true).expect("nonblocking");
    if let Some(l) = &v6 {
        l.set_nonblocking(true).expect("nonblocking");
    }
    fs::write(token_file(port), "live-looking-token").expect("token");

    // 1. Token present but no daemon holds this data dir's lock (crashed, or the port now
    //    belongs to an unrelated service).
    assert_rotated_without_warning("token without live lock, impostors on v4+v6");

    // 2. A daemon from ANOTHER data dir holds its own lock for the same port.
    let other_lock = acquire_daemon_lock(&other_home, port).expect("other lock");
    let other_ca_lock =
        acquire_daemon_liveness_lock(&other_home, std::time::Duration::from_secs(1))
            .expect("other ca lock");
    assert_rotated_without_warning("daemon from another data dir");
    drop((other_lock, other_ca_lock));

    let no_connection = |l: &std::net::TcpListener| matches!(l.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock);
    assert!(
        no_connection(&v4),
        "doctor must never connect to the IPv4 listener"
    );
    if let Some(l) = &v6 {
        assert!(
            no_connection(l),
            "doctor must never connect to the IPv6 listener"
        );
    }

    // 3. This data dir's live daemon (holds the lock) on a custom port: exactly one warning
    //    line, on stderr only.
    // 3a. A daemon that is still starting (holds the data-dir CA lock, no port lock yet) is
    //     detected too, closing the load-CA-then-register race.
    let starting =
        acquire_daemon_liveness_lock(&home, std::time::Duration::from_secs(1)).expect("ca lock");
    write_legacy_ca(&home);
    let out = fix();
    let _: Value = serde_json::from_slice(&out.stdout).expect("stdout stays pure JSON");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("restart `hyp up`") && stderr.contains("starting"),
        "starting daemon must be warned about: {stderr}"
    );

    let live_lock = acquire_daemon_lock(&home, port).expect("live lock");
    // A second daemon for the same data dir + port cannot take the lock.
    assert!(acquire_daemon_lock(&home, port).is_err());
    write_legacy_ca(&home);
    let out = fix();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let json: Value = serde_json::from_slice(&out.stdout).expect("stdout stays pure JSON");
    assert!(json.to_string().contains("rotated legacy"), "{json}");
    assert!(
        !stdout.contains("restart"),
        "restart notice belongs on stderr only: {stdout}"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    let warnings: Vec<&str> = stderr
        .lines()
        .filter(|l| l.contains("restart `hyp up`"))
        .collect();
    assert_eq!(warnings.len(), 1, "exactly one restart warning: {stderr}");
    assert!(warnings[0].contains(&port.to_string()), "{stderr}");

    // 4. While the CA lock is held (e.g. a daemon reading the CA), rotation is skipped and
    //    reported instead of racing.
    let ca_lock =
        hyperion_proxy::CaLock::acquire(&home, std::time::Duration::from_secs(1)).expect("ca lock");
    write_legacy_ca(&home);
    let out = fix();
    let json: Value = serde_json::from_slice(&out.stdout).expect("stdout stays pure JSON");
    assert!(!json.to_string().contains("rotated legacy"), "{json}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("could not lock the CA"),
        "lock contention must be reported"
    );
    // 5. Plain doctor under the same contention reports an inspection failure — it must never
    //    call a healthy CA invalid or recommend deleting it.
    let out = cli_cmd(&home)
        .args(["doctor", "--json"])
        .output()
        .expect("run doctor");
    let json: Value = serde_json::from_slice(&out.stdout).expect("stdout stays pure JSON");
    let text = json.to_string();
    assert!(
        text.contains("could not inspect the local MITM CA"),
        "{json}"
    );
    assert!(
        !text.contains("rm -f"),
        "no destructive advice under contention: {json}"
    );
    drop(ca_lock);
    drop((live_lock, starting));
}

#[test]
fn doctor_deep_runs_local_wire_probe_through_ephemeral_mitm() {
    let curl_available = Command::new("curl")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());

    let tmp = tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    let init = cli_cmd(&home).arg("init").output().expect("run init");
    assert!(init.status.success());

    let out = cli_cmd(&home)
        .args(["doctor", "--deep", "--json"])
        .current_dir(tmp.path())
        .output()
        .expect("run doctor --deep");
    let json: Value = serde_json::from_slice(&out.stdout).expect("valid doctor json");
    let checks = json["checks"].as_array().expect("checks");
    let status_of = |id: &str| {
        checks
            .iter()
            .find(|c| c["id"] == id)
            .map(|c| c["status"].as_str().unwrap_or_default().to_owned())
    };

    if curl_available {
        assert_eq!(status_of("wire_curl").as_deref(), Some("ok"), "{json}");
        assert_eq!(status_of("wire_sse_flush").as_deref(), Some("ok"), "{json}");
    }
    // The probe secret must never reach output: it is swapped on the wire and scrubbed back.
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("hyp_doctor_secret_probe_999"));
}

#[test]
fn doctor_reports_wrong_type_ca_paths_without_suggesting_init() {
    let tmp = tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    let init = cli_cmd(&home).arg("init").output().expect("run init");
    assert!(init.status.success());
    let cert = home.join(hyperion_proxy::CA_CERT_FILENAME);
    std::fs::remove_file(&cert).expect("remove cert");
    std::fs::create_dir(&cert).expect("dir at cert path");

    let out = cli_cmd(&home)
        .args(["doctor", "--json"])
        .output()
        .expect("run doctor");
    let json: Value = serde_json::from_slice(&out.stdout).expect("stdout stays pure JSON");
    let text = json.to_string();
    assert!(text.contains("is not a regular file"), "{json}");
    assert!(!text.contains("rm -f"), "{json}");
    assert!(
        !text.contains("\"remediation\":\"hyp init\""),
        "init would fail on a directory: {json}"
    );
}

#[test]
fn run_missing_command_prints_friendly_examples() {
    let tmp = tempdir().expect("tempdir");

    for args in [&["run"][..], &["-S"][..]] {
        let out = cli_cmd(tmp.path())
            .args(args)
            .output()
            .expect("run hyperion");
        assert_eq!(out.status.code(), Some(2), "args {args:?} should exit 2");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("missing command to run"),
            "expected friendly error for {args:?}, got:\n{stderr}"
        );
        assert!(
            stderr.contains("npm run dev"),
            "expected concrete example for {args:?}, got:\n{stderr}"
        );
        assert!(
            !stderr.contains("<CMD>..."),
            "should not leak raw clap <CMD>... placeholder:\n{stderr}"
        );
    }
}

#[test]
fn missing_program_fails_fast_with_subcommand_suggestions() {
    let tmp = tempdir().expect("tempdir");

    for (arg, expected_suggestion) in [
        ("ghost", "hyp env ghost"),
        ("logs", "hyp audit"),
        ("doctr", "hyp doctor"),
    ] {
        let out = cli_cmd(tmp.path()).arg(arg).output().expect("run hyperion");
        assert!(!out.status.success(), "{arg} should fail");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(expected_suggestion),
            "expected suggestion '{expected_suggestion}' for '{arg}', got:\n{stderr}"
        );
        assert!(
            !stderr.contains("default preset"),
            "must not start proxy before checking command existence:\n{stderr}"
        );
    }
}

#[test]
fn doctor_checks_env_local_when_dotenv_is_absent() {
    let tmp = tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    let work = tmp.path().join("work");
    fs::create_dir_all(&work).expect("work dir");
    fs::write(
        work.join(".env.local"),
        "PGPASSWORD=super_secret_neon_password_123456\n",
    )
    .expect("write .env.local");

    let out = cli_cmd(&home)
        .args(["doctor", "--json"])
        .current_dir(&work)
        .output()
        .expect("run doctor");
    let json: Value = serde_json::from_slice(&out.stdout).expect("valid json");
    let dotenv_check = json["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .find(|c| c["id"] == "dotenv")
        .expect("dotenv check present for .env.local");
    assert_eq!(dotenv_check["status"].as_str(), Some("warn"), "{json}");
    let msg = dotenv_check["message"].as_str().unwrap_or_default();
    assert!(
        msg.contains("./.env.local"),
        "expected ./.env.local in {msg}"
    );
    assert!(
        msg.contains("1 plaintext secret"),
        "expected exposed secret count in {msg}"
    );
}

#[test]
fn doctor_inspects_each_dotenv_assignment_without_disclosing_values() {
    let tmp = tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    let work = tmp.path().join("work");
    fs::create_dir(&work).expect("work dir");
    let init = cli_cmd(&home).arg("init").output().expect("init");
    assert!(init.status.success(), "{init:?}");

    for (dotenv, expected) in [
        (
            concat!(
                "DATABASE_URL=postgres://hyp:HYP_GHOST_DATABASE_URL@127.0.0.1:5432/db\n",
                "NEON_URL=postgres://app:HYP_GHOST_NEON_URL@db.example.test/db\n",
                "REDIS_URL=redis://:HYP_GHOST_REDIS_URL@127.0.0.1:6379/0\n",
            ),
            "missing from the vault: DATABASE_URL (.env:1) → DATABASE_URL, NEON_URL (.env:2) → NEON_URL, REDIS_URL (.env:3) → REDIS_URL",
        ),
        (
            "API_KEY=real_secret\nAPI_KEY=HYP_GHOST_API_KEY\n",
            "1 plaintext secret not yet ghosted: API_KEY (.env:1)",
        ),
        (
            concat!(
                "FOO=HYP_GHOST_FOO secret_tail\n",
                "DATABASE_URL=postgres://hyp:HYP_GHOST_DATABASE_URL%20secret_tail@127.0.0.1:5432/db\n",
            ),
            "2 plaintext secrets not yet ghosted: FOO (.env:1), DATABASE_URL (.env:2)",
        ),
    ] {
        fs::write(work.join(".env"), dotenv).expect("write .env");
        for args in [&["doctor", "--json"][..], &["doctor"][..]] {
            let out = cli_cmd(&home)
                .args(args)
                .current_dir(&work)
                .output()
                .expect("run doctor");
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            if args.contains(&"--json") {
                let json: Value = serde_json::from_str(&stdout).expect("doctor JSON");
                let dotenv_check = json["checks"]
                    .as_array()
                    .expect("checks")
                    .iter()
                    .find(|check| check["id"] == "dotenv")
                    .expect("dotenv check");
                assert_eq!(dotenv_check["status"], "warn", "{dotenv_check}");
                assert!(
                    dotenv_check["message"].as_str().unwrap().contains(expected),
                    "{dotenv_check}"
                );
            }
            assert!(stdout.contains(expected), "{stdout}");
            for output in [&stdout, &stderr] {
                assert!(!output.contains("secret_tail"), "{output}");
                assert!(!output.contains("real_secret"), "{output}");
            }
        }
    }
}

#[test]
fn help_long_differs_from_compact_intro_and_covers_help_subcommand() {
    let tmp = tempdir().expect("tempdir");

    let compact = cli_cmd(tmp.path()).output().expect("run hyp");
    let short_h = cli_cmd(tmp.path()).arg("-h").output().expect("run hyp -h");
    let long_help = cli_cmd(tmp.path())
        .arg("--help")
        .output()
        .expect("run hyp --help");
    let help_sub = cli_cmd(tmp.path())
        .arg("help")
        .output()
        .expect("run hyp help");

    let compact_out = String::from_utf8_lossy(&compact.stdout);
    let short_out = String::from_utf8_lossy(&short_h.stdout);
    let long_out = String::from_utf8_lossy(&long_help.stdout);
    let sub_out = String::from_utf8_lossy(&help_sub.stdout);

    assert_eq!(compact_out, short_out);
    assert_eq!(long_out, sub_out);
    assert_ne!(
        compact_out, long_out,
        "--help must provide deeper reference than bare hyp"
    );
    assert!(!compact_out.contains("HOW IT WORKS"));
    assert!(long_out.contains("HOW IT WORKS"));
    assert!(long_out.contains("ENVIRONMENT"));
    assert!(long_out.contains("HYPERION_SURFACE"));
}

#[test]
fn missing_subcommand_and_args_print_friendly_hints_without_leaking_hidden_commands() {
    let tmp = tempdir().expect("tempdir");

    let verbose_only = cli_cmd(tmp.path()).arg("-v").output().expect("run hyp -v");
    assert_eq!(verbose_only.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&verbose_only.stderr);
    assert!(stderr.contains("missing subcommand"), "{stderr}");
    for hidden in ["notify", "adapter", "prompt", "uninstall"] {
        assert!(
            !stderr.contains(hidden),
            "must not leak hidden subcommand '{hidden}':\n{stderr}"
        );
    }

    for (args, expected) in [
        (&["shell", "init"][..], "bash, zsh, fish"),
        (&["mcp", "install"][..], "antigravity"),
        (
            &["lease", "mint"][..],
            "--subject ci-bot --scope github:read",
        ),
        (&["docker", "run"][..], "docker run --scope github:read"),
    ] {
        let out = cli_cmd(tmp.path()).args(args).output().expect("run hyp");
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains(expected),
            "expected '{expected}' for {args:?}, got:\n{err}"
        );
    }
}

#[test]
fn missing_program_detects_package_json_and_makefile_scripts() {
    let tmp = tempdir().expect("tempdir");
    let home = tmp.path().join("home");

    let js_dir = tmp.path().join("js-app");
    fs::create_dir_all(&js_dir).expect("js dir");
    fs::write(
        js_dir.join("package.json"),
        r#"{"name":"demo","scripts":{"dev":"next dev"}}"#,
    )
    .expect("package.json");
    fs::write(js_dir.join("bun.lock"), "").expect("bun.lock");

    let out = cli_cmd(&home)
        .args(["run", "dev"])
        .current_dir(&js_dir)
        .output()
        .expect("run hyp run dev");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("hyp bun run dev"),
        "expected bun script hint, got:\n{stderr}"
    );

    let make_dir = tmp.path().join("make-app");
    fs::create_dir_all(&make_dir).expect("make dir");
    fs::write(make_dir.join("Makefile"), "serve-app:\n\techo hi\n").expect("Makefile");

    let out = cli_cmd(&home)
        .args(["run", "serve-app"])
        .current_dir(&make_dir)
        .output()
        .expect("run hyp run serve-app");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("hyp make serve-app"),
        "expected Makefile target hint, got:\n{stderr}"
    );
}

#[test]
fn env_status_suggests_existing_dotenv_variant_when_default_missing() {
    let tmp = tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    let work = tmp.path().join("work");
    fs::create_dir_all(&work).expect("work dir");
    fs::write(work.join(".env.development"), "PORT=3000\n").expect("write .env.development");

    let out = cli_cmd(&home)
        .args(["env", "status"])
        .current_dir(&work)
        .output()
        .expect("run env status");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("hyp env status .env.development"),
        "expected .env.development hint, got:\n{stderr}"
    );
}
