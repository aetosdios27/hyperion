//! `hyp policy trust|lock|status` and the repo-local policy trust gate used by the loader.
//!
//! A repo-local `./hyperion.toml` is loaded only when its exact bytes are pinned in the
//! user-owned `~/.hyperion/trusted-policies.json` (and any `hyperion.lock` agrees). Otherwise the
//! daemon refuses to start (fail closed) and records a tamper row in the audit ledger.

use std::fs;
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use hyperion_core::{
    AuditEvent, AuditLedger, LockState, MAX_POLICY_TRUST_FILE_BYTES, POLICY_LOCK_FILENAME,
    PolicyAction, PolicyTrust, TRUSTED_POLICIES_FILENAME, TrustedPolicies, digest_hex,
    parse_policy_lock, policy_digest, render_policy_lock, verify_policy_trust,
};

use crate::cli::{PolicyArgs, PolicyCommand};
use crate::storage::{AUDIT_DB_FILENAME, CONFIG_FILENAME};
use crate::term::{self, Hint};

/// Audit rule id for refused repo-local policies.
pub const POLICY_TAMPER_RULE_ID: &str = "policy-tamper";

fn read_bounded(path: &Path) -> Result<Vec<u8>> {
    let file =
        fs::File::open(path).with_context(|| format!("failed to read {}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_POLICY_TRUST_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .with_context(|| format!("failed to read {}", path.display()))?;
    if buf.len() as u64 > MAX_POLICY_TRUST_FILE_BYTES {
        bail!(
            "{} exceeds {MAX_POLICY_TRUST_FILE_BYTES} bytes",
            path.display()
        );
    }
    Ok(buf)
}

fn canonical_key(path: &Path) -> Result<String> {
    let canonical =
        fs::canonicalize(path).with_context(|| format!("failed to resolve {}", path.display()))?;
    Ok(canonical.to_string_lossy().into_owned())
}

/// Loads the trust store. Missing means empty; unreadable or malformed fails closed.
fn load_trust_store(data_dir: &Path) -> Result<TrustedPolicies> {
    let path = data_dir.join(TRUSTED_POLICIES_FILENAME);
    if !path.try_exists().unwrap_or(true) {
        return Ok(TrustedPolicies::default());
    }
    let raw = read_bounded(&path)?;
    serde_json::from_slice(&raw).with_context(|| {
        format!(
            "{} is malformed; refusing to trust any repo policy",
            path.display()
        )
    })
}

fn lock_state(policy_path: &Path) -> Result<LockState> {
    let lock_path = policy_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(POLICY_LOCK_FILENAME);
    if !lock_path
        .try_exists()
        .with_context(|| format!("failed to inspect {}", lock_path.display()))?
    {
        return Ok(LockState::Absent);
    }
    let raw = read_bounded(&lock_path)?;
    Ok(std::str::from_utf8(&raw)
        .ok()
        .and_then(parse_policy_lock)
        .map_or(LockState::Malformed, LockState::Pinned))
}

fn record_tamper(data_dir: &Path, policy_path: &Path, detail: &str) {
    let Ok(ledger) = AuditLedger::open(data_dir.join(AUDIT_DB_FILENAME)) else {
        return;
    };
    let now = term::now_ms();
    let _ = ledger.record_audit_event(&AuditEvent {
        id: format!("policy_tamper_{now}"),
        ts_ms: now,
        method: "POLICY".to_owned(),
        host: "localhost".to_owned(),
        path: policy_path.display().to_string(),
        action: PolicyAction::Deny,
        rule_id: Some(POLICY_TAMPER_RULE_ID.to_owned()),
        ghost_placeholders: Vec::new(),
        status_code: None,
        escalation_id: None,
        escalation_status: None,
        latency_ms: None,
        error: Some(detail.to_owned()),
        lease_id: None,
    });
}

/// Reads a repo-local policy and returns its contents only when it is trusted. Untrusted or
/// tampered policies fail closed with a one-line fix, and are recorded in the audit ledger.
pub fn read_trusted_repo_policy(policy_path: &Path, data_dir: &Path) -> Result<String> {
    let raw = read_bounded(policy_path)?;
    let actual = policy_digest(&raw);
    let key = canonical_key(policy_path)?;
    let store = load_trust_store(data_dir)?;
    let pinned = store.pinned(&key);
    match verify_policy_trust(&actual, pinned.as_ref(), lock_state(policy_path)?) {
        PolicyTrust::Trusted => String::from_utf8(raw)
            .with_context(|| format!("{} is not valid UTF-8", policy_path.display())),
        PolicyTrust::Untrusted => {
            record_tamper(
                data_dir,
                policy_path,
                &format!("untrusted repo policy sha256:{}", digest_hex(&actual)),
            );
            Err(Hint::new(
                format!(
                    "refusing to load untrusted repo policy {} (sha256:{})",
                    term::tilde(policy_path),
                    &digest_hex(&actual)[..12]
                ),
                "review it, then run `hyp policy trust` yourself (agents can edit repo files)",
            )
            .into())
        }
        PolicyTrust::Tampered {
            pinned_hex,
            actual_hex,
        } => {
            record_tamper(
                data_dir,
                policy_path,
                &format!(
                    "TAMPERED repo policy: pinned sha256:{pinned_hex}, found sha256:{actual_hex}"
                ),
            );
            Err(Hint::new(
                format!(
                    "TAMPER WARNING: {} (or its hyperion.lock) changed since you trusted it",
                    term::tilde(policy_path)
                ),
                "inspect the change (`git diff hyperion.toml`); re-run `hyp policy trust` only if you made it",
            )
            .into())
        }
    }
}

pub fn cmd_policy(data_dir: &Path, args: PolicyArgs) -> Result<()> {
    match args.command {
        PolicyCommand::Status { path } => policy_status(data_dir, &resolve(path)),
        PolicyCommand::Trust { path } => policy_trust(data_dir, &resolve(path), false),
        PolicyCommand::Lock { path } => policy_trust(data_dir, &resolve(path), true),
    }
}

fn resolve(path: Option<PathBuf>) -> PathBuf {
    path.unwrap_or_else(|| PathBuf::from(CONFIG_FILENAME))
}

fn policy_status(data_dir: &Path, path: &Path) -> Result<()> {
    let raw = read_bounded(path)?;
    let actual = policy_digest(&raw);
    let store = load_trust_store(data_dir)?;
    let pinned = store.pinned(&canonical_key(path)?);
    let verdict = match verify_policy_trust(&actual, pinned.as_ref(), lock_state(path)?) {
        PolicyTrust::Trusted => "trusted",
        PolicyTrust::Untrusted => "untrusted (run `hyp policy trust`)",
        PolicyTrust::Tampered { .. } => "TAMPERED (changed since trusted)",
    };
    anstream::println!("{}", term::kv("policy", term::tilde(path)));
    anstream::println!("{}", term::kv("sha256", digest_hex(&actual)));
    anstream::println!("{}", term::kv("status", verdict));
    Ok(())
}

/// Pins the policy's current digest. Requires a human at a terminal, outside any Hyperion
/// session: the whole point is that an agent cannot vouch for its own edit.
fn policy_trust(data_dir: &Path, path: &Path, write_lock: bool) -> Result<()> {
    if std::env::var_os("HYPERION_ACTIVE").is_some() {
        bail!(
            "refusing to trust a policy from inside a Hyperion session; run this in your own shell"
        );
    }
    if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
        bail!("`hyp policy trust` needs an interactive terminal so a human confirms it");
    }
    let raw = read_bounded(path)?;
    let text = std::str::from_utf8(&raw)
        .with_context(|| format!("{} is not valid UTF-8", path.display()))?;
    hyperion_core::parse_config_toml(text)
        .with_context(|| format!("{} is not a valid Hyperion policy", path.display()))?;
    let digest = policy_digest(&raw);
    anstream::eprintln!("{}", term::kv("policy", term::tilde(path)));
    anstream::eprintln!("{}", term::kv("sha256", digest_hex(&digest)));
    anstream::eprint!("  Trust exactly these bytes for this repo? Type 'trust' to confirm: ");
    let _ = io::stderr().flush();
    let mut answer = String::new();
    io::stdin().lock().read_line(&mut answer)?;
    if answer.trim() != "trust" {
        bail!("not confirmed; nothing changed");
    }

    let mut store = load_trust_store(data_dir)?;
    store.pin(&canonical_key(path)?, &digest);
    let store_path = data_dir.join(TRUSTED_POLICIES_FILENAME);
    let tmp = data_dir.join(format!(
        "{TRUSTED_POLICIES_FILENAME}.{}.tmp",
        std::process::id()
    ));
    fs::write(&tmp, serde_json::to_vec_pretty(&store)?)
        .with_context(|| format!("failed to write {}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
    }
    fs::rename(&tmp, &store_path)
        .with_context(|| format!("failed to write {}", store_path.display()))?;

    if write_lock {
        let lock_path = path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(POLICY_LOCK_FILENAME);
        fs::write(&lock_path, render_policy_lock(&digest))
            .with_context(|| format!("failed to write {}", lock_path.display()))?;
        anstream::eprintln!(
            "  wrote {} (commit it with the policy)",
            term::tilde(&lock_path)
        );
    }
    anstream::eprintln!("  trusted {}", term::tilde(path));
    Ok(())
}
