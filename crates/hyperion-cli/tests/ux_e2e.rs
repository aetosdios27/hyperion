#![forbid(unsafe_code)]

use std::fs;
use std::process::Command;

use hyperion_cli::popup::NO_POPUP_ENV;
use hyperion_cli::storage::{
    DISABLE_KEYRING_ENV, NO_ENV_FILE_ENV, VAULT_FILE_FILENAME, VAULT_KEY_FILENAME,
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
        for section in [
            "USAGE",
            "QUICK START",
            "RUN",
            "SECRETS & POLICY",
            "APPROVALS & INTEGRATIONS",
            "SETUP & DIAGNOSTICS",
            "status",
            "doctor",
            "update",
            "completion",
        ] {
            assert!(
                stdout.contains(section),
                "expected section/command '{section}' in output:\n{stdout}"
            );
        }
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
