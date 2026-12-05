//! v0.4 policy anti-tamper: a repo-local `hyperion.toml` loads only when the user pinned its
//! exact bytes; edits (or a disagreeing `hyperion.lock`) fail closed and leave an audit row.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use hyperion_cli::popup::NO_POPUP_ENV;
use hyperion_cli::storage::{DISABLE_KEYRING_ENV, NO_ENV_FILE_ENV};
use hyperion_core::{
    AuditLedger, TRUSTED_POLICIES_FILENAME, TrustedPolicies, policy_digest, render_policy_lock,
};
use tempfile::tempdir;

fn hyp(home: &Path, cwd: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyperion"));
    cmd.current_dir(cwd)
        .env("HYPERION_HOME", home)
        .env(DISABLE_KEYRING_ENV, "1")
        .env(NO_POPUP_ENV, "1")
        .env(NO_ENV_FILE_ENV, "1")
        .env_remove("HYPERION_ACTIVE");
    cmd
}

fn run_true(home: &Path, cwd: &Path) -> Output {
    hyp(home, cwd)
        .args(["run", "--no-pty", "--", "true"])
        .output()
        .expect("run hyperion run")
}

fn pin(home: &Path, policy: &Path) {
    let mut store = TrustedPolicies::default();
    let key = fs::canonicalize(policy).expect("canonical");
    store.pin(
        &key.to_string_lossy(),
        &policy_digest(&fs::read(policy).expect("read policy")),
    );
    fs::write(
        home.join(TRUSTED_POLICIES_FILENAME),
        serde_json::to_vec(&store).expect("json"),
    )
    .expect("write trust store");
}

const POLICY: &str = r#"version = 1

[defaults]
unmatched_action = "allow"

[[rules]]
id = "freeze-deletes"
action = "freeze"
methods = ["DELETE"]
hosts = ["api.github.com"]
"#;

#[test]
fn repo_policy_loads_only_when_pinned_and_fails_closed_on_tamper() {
    let home = tempdir().expect("home");
    let repo = tempdir().expect("repo");
    let init = hyp(home.path(), repo.path())
        .arg("init")
        .output()
        .expect("init");
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    let policy = repo.path().join("hyperion.toml");
    fs::write(&policy, POLICY).expect("write policy");

    // 1. Never trusted: refuses to start.
    let out = run_true(home.path(), repo.path());
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("untrusted repo policy"), "{stderr}");
    assert!(stderr.contains("hyp policy trust"), "{stderr}");

    // 2. Pinned by the user: loads.
    pin(home.path(), &policy);
    let out = run_true(home.path(), repo.path());
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 3. An agent weakens the policy mid-session: the next run fails closed.
    fs::write(&policy, POLICY.replace("\"freeze\"", "\"allow\"")).expect("tamper");
    let out = run_true(home.path(), repo.path());
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("TAMPER WARNING"), "{stderr}");

    // 4. Original bytes back, but a forged hyperion.lock disagrees: still refused.
    fs::write(&policy, POLICY).expect("restore");
    fs::write(
        repo.path().join("hyperion.lock"),
        render_policy_lock(&policy_digest(b"something else")),
    )
    .expect("write forged lock");
    let out = run_true(home.path(), repo.path());
    assert!(!out.status.success());
    // An agreeing lock is fine.
    fs::write(
        repo.path().join("hyperion.lock"),
        render_policy_lock(&policy_digest(POLICY.as_bytes())),
    )
    .expect("write lock");
    let out = run_true(home.path(), repo.path());
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // The refusals are in the audit ledger.
    let ledger = AuditLedger::open(home.path().join("audit.db")).expect("ledger");
    let tamper_rows: Vec<_> = ledger
        .list_audit_events(100)
        .expect("events")
        .into_iter()
        .filter(|e| e.rule_id.as_deref() == Some("policy-tamper"))
        .collect();
    assert!(
        tamper_rows
            .iter()
            .any(|e| e.error.as_deref().is_some_and(|m| m.contains("TAMPERED"))),
        "{tamper_rows:?}"
    );
}

#[test]
fn policy_trust_refuses_without_a_human_terminal_or_inside_a_session() {
    let home = tempdir().expect("home");
    let repo = tempdir().expect("repo");
    fs::write(repo.path().join("hyperion.toml"), POLICY).expect("write policy");

    let out = hyp(home.path(), repo.path())
        .args(["policy", "trust"])
        .output()
        .expect("policy trust");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("interactive terminal"));

    let out = hyp(home.path(), repo.path())
        .env("HYPERION_ACTIVE", "1")
        .args(["policy", "trust"])
        .output()
        .expect("policy trust in session");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("inside a Hyperion session"));
    assert!(!home.path().join(TRUSTED_POLICIES_FILENAME).exists());

    let out = hyp(home.path(), repo.path())
        .args(["policy", "status"])
        .output()
        .expect("policy status");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("untrusted"));
}
