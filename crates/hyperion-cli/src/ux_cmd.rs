//! Tailscale-grade CLI UX commands: grouped root overview, `status`, `doctor`, `version`,
//! and shell `completion`.
//!
//! Security & hygiene invariants:
//! - Strictly read-only: `status` and `doctor` never create `~/.hyperion`, `vault.key`, or
//!   `audit.db` on an uninitialized directory.
//! - Secret hygiene: never prints or serializes secret values, private keys, raw webhook
//!   URLs (path/query/userinfo stripped to `scheme://host[:port]`), or raw lease tokens.
//! - Versioned machine output: every `--json` payload includes `"schema_version": 1`.

use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Result, bail};
use clap::CommandFactory;
use hyperion_core::{
    AuditLedger, GHOST_PLACEHOLDER_PREFIX, LedgerError, NOTIFY_SIGNING_SECRET_KEY, PolicyEngine,
    PolicyError, parse_config_toml, parse_dotenv,
};
use hyperion_proxy::{CA_CERT_FILENAME, CA_KEY_FILENAME, LocalCa};
use serde::Serialize;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::cli::{Cli, CompletionArgs, DoctorArgs, StatusArgs, VersionArgs};
use crate::env_cmd::{Classification, classify};
use crate::storage::{
    AUDIT_DB_FILENAME, CONFIG_FILENAME, DEFAULT_DOTENV_FILENAME, DISABLE_KEYRING_ENV,
    VAULT_FILE_FILENAME, VAULT_KEY_FILENAME, open_vault_readonly,
};
use crate::term::{self, ACCENT, BOLD, DIM, ERR, ERR_BOLD, GHOST, OK, WARN, WARN_BOLD, paint};

/// JSON schema version emitted by `status --json`, `doctor --json`, and `version --json`.
pub const CLI_JSON_SCHEMA_VERSION: u32 = 1;

const MAX_CA_CERT_READ_BYTES: u64 = 256 * 1024; // 256 KiB
const MAX_POLICY_READ_BYTES: u64 = 1024 * 1024; // 1 MiB
const MAX_DOTENV_READ_BYTES: u64 = 1024 * 1024; // 1 MiB

/// Returns the exact Cargo build target triple for this binary.
pub fn current_target_triple() -> String {
    if let Some(target) = option_env!("HYPERION_BUILD_TARGET")
        && !target.is_empty()
    {
        return target.to_owned();
    }
    format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS)
}

/// Resolves the preferred binary name (`hyp` or `hyperion`) from `argv[0]`.
pub fn display_bin_name(argv0: Option<&str>) -> &'static str {
    let Some(raw) = argv0 else {
        return "hyp";
    };
    let stem = Path::new(raw)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("hyp");
    if stem.eq_ignore_ascii_case("hyperion") {
        "hyperion"
    } else {
        "hyp"
    }
}

/// Prints the grouped, Tailscale-style root command overview when invoked with no args
/// or top-level `-h` / `--help`.
pub fn print_root_help(argv0: Option<&str>) {
    let bin = display_bin_name(argv0);
    let version = env!("CARGO_PKG_VERSION");

    anstream::println!(
        "{}  {}",
        paint(BOLD, format!("hyperion v{version}")),
        paint(
            DIM,
            "Zero-trust credentials, policy, and approvals for AI agents."
        )
    );
    anstream::println!();

    anstream::println!("{}", paint(BOLD, "USAGE"));
    anstream::println!("  {bin} [flags] <subcommand> [command flags]");
    anstream::println!(
        "  {bin} <agent-cmd>...    {}",
        paint(
            DIM,
            format!("Shorthand for \"{bin} run -- <agent-cmd>...\"")
        )
    );
    anstream::println!();

    anstream::println!("{}", paint(BOLD, "QUICK START"));
    anstream::println!(
        "  {}        {}",
        paint(GHOST, format!("{bin} <agent>")),
        "Run any agent behind Hyperion (codex, opencode, claude, python agent.py)"
    );
    anstream::println!(
        "  {}        {}",
        paint(GHOST, format!("{bin} doctor")),
        "Verify local CA, vault, policy, and integrations"
    );
    anstream::println!();

    print_group(
        "RUN",
        &[
            (
                "run",
                "Run a command inside an ephemeral proxy with Ghost Credentials",
            ),
            ("up", "Start the long-running proxy and approval dashboard"),
            (
                "docker",
                "Run a Docker container behind a lease-gated egress gateway",
            ),
            (
                "gateway",
                "Run a split-plane egress gateway for containers and sandboxes",
            ),
        ],
    );

    print_group(
        "SECRETS & POLICY",
        &[
            ("secret", "Store, list, and remove Ghost Credential secrets"),
            (
                "env",
                "Convert .env files into committable HYP_GHOST_* placeholders",
            ),
            ("lease", "Mint, list, and revoke scoped Capability Leases"),
            ("notify", "Manage the webhook HMAC signing secret"),
        ],
    );

    print_group(
        "APPROVALS & INTEGRATIONS",
        &[
            (
                "audit",
                "Inspect recorded requests and decisions from the SQLite ledger",
            ),
            (
                "prompt",
                "Open a native terminal permission card for a frozen request",
            ),
            ("mcp", "Run Hyperion's stdio MCP server"),
            (
                "adapter",
                "Detect AI harnesses and install Hyperion MCP configs",
            ),
        ],
    );

    print_group(
        "SETUP & DIAGNOSTICS",
        &[
            (
                "status",
                "Show active config, vault, CA, leases, and ledger state",
            ),
            (
                "doctor",
                "Diagnose setup, permissions, and integrations with fix hints",
            ),
            (
                "init",
                "Initialize data dir, local MITM CA, starter policy, and ledger",
            ),
            ("version", "Print Hyperion version and build target info"),
            (
                "update",
                "Check for and install the latest verified release",
            ),
            ("completion", "Generate shell tab-completion scripts"),
        ],
    );

    anstream::println!("{}", paint(BOLD, "FLAGS"));
    anstream::println!(
        "  {:<18} {}",
        "--dir <PATH>",
        "Hyperion data directory (env: HYPERION_HOME, default ~/.hyperion)"
    );
    anstream::println!(
        "  {:<18} {}",
        "-h, --help",
        format!("Show help (use \"{bin} <subcommand> --help\" for subcommand flags)")
    );
    anstream::println!("  {:<18} {}", "-V, --version", "Print version");
}

fn print_group(title: &str, entries: &[(&str, &str)]) {
    anstream::println!("{}", paint(ACCENT, title));
    for (name, desc) in entries {
        anstream::println!("  {}  {desc}", paint(BOLD, format!("{name:<12}")));
    }
    anstream::println!();
}

// ---------------------------------------------------------------------------------------
// `hyp version`
// ---------------------------------------------------------------------------------------

#[derive(Debug, Serialize)]
pub struct VersionReport {
    pub schema_version: u32,
    pub version: String,
    pub target: String,
    pub os: String,
    pub arch: String,
}

pub fn cmd_version(args: VersionArgs) -> Result<()> {
    let report = VersionReport {
        schema_version: CLI_JSON_SCHEMA_VERSION,
        version: env!("CARGO_PKG_VERSION").to_owned(),
        target: current_target_triple(),
        os: std::env::consts::OS.to_owned(),
        arch: std::env::consts::ARCH.to_owned(),
    };

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    anstream::println!(
        "{} {} {}",
        paint(BOLD, "hyperion"),
        paint(GHOST, format!("v{}", report.version)),
        paint(DIM, format!("({})", report.target))
    );
    Ok(())
}

// ---------------------------------------------------------------------------------------
// `hyp completion`
// ---------------------------------------------------------------------------------------

pub fn cmd_completion(args: CompletionArgs) -> Result<()> {
    let bin_name = args.bin_name.trim();
    if bin_name.is_empty()
        || !bin_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        bail!(
            "invalid --bin name '{}': use ASCII letters, digits, '-', '_', or '.'",
            args.bin_name
        );
    }

    let mut cmd = Cli::command();
    clap_complete::generate(args.shell, &mut cmd, bin_name, &mut io::stdout());
    Ok(())
}

// ---------------------------------------------------------------------------------------
// `hyp status`
// ---------------------------------------------------------------------------------------

#[derive(Debug, Serialize)]
pub struct StatusReport {
    pub schema_version: u32,
    pub version: String,
    pub initialized: bool,
    pub data_dir: DataDirStatus,
    pub ca: CaStatus,
    pub vault: VaultStatus,
    pub policy: PolicyStatus,
    pub ledger: LedgerStatus,
}

#[derive(Debug, Serialize)]
pub struct DataDirStatus {
    pub path: String,
    pub exists: bool,
    pub mode: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct CaStatus {
    pub cert_present: bool,
    pub key_present: bool,
    pub sha256_fingerprint: Option<String>,
    pub key_permissions_ok: Option<bool>,
}

#[derive(Debug, Serialize)]
pub struct VaultStatus {
    pub backend: String,
    pub file_present: bool,
    pub key_present: bool,
    pub ghost_secret_count: usize,
    pub ghost_secrets: Vec<String>,
    pub webhook_signing_secret_configured: bool,
    pub error: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct PolicyStatus {
    pub config_path: String,
    pub present: bool,
    pub valid: bool,
    pub rule_count: usize,
    pub default_preset_active: bool,
    pub custom_lease_scopes: Vec<String>,
    pub webhook_sink_host: Option<String>,
    pub slack_sink_configured: bool,
    pub error: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct LedgerStatus {
    pub present: bool,
    pub audit_event_count: Option<u64>,
    pub active_lease_count: Option<u64>,
    pub total_lease_count: Option<u64>,
    pub error: Option<String>,
}

pub fn collect_status(data_dir: &Path) -> StatusReport {
    let dir_exists = data_dir.is_dir();
    let dir_mode = unix_mode_string(data_dir);

    let cert_path = data_dir.join(CA_CERT_FILENAME);
    let key_path = data_dir.join(CA_KEY_FILENAME);
    let cert_present = cert_path.is_file();
    let key_present = key_path.is_file();
    let sha256_fingerprint = if cert_present {
        read_bounded_bytes(&cert_path, MAX_CA_CERT_READ_BYTES)
            .ok()
            .map(|bytes| sha256_hex(&bytes))
    } else {
        None
    };
    let key_permissions_ok = if key_present {
        unix_is_owner_only(&key_path)
    } else {
        None
    };

    let backend = if std::env::var_os(DISABLE_KEYRING_ENV).is_some() {
        "encrypted-file".to_owned()
    } else {
        "os-keyring+encrypted-file".to_owned()
    };
    let vault_file_present = data_dir.join(VAULT_FILE_FILENAME).is_file();
    let vault_key_present = data_dir.join(VAULT_KEY_FILENAME).is_file();

    let (ghost_secrets, webhook_signing_secret_configured, vault_error) =
        match open_vault_readonly(data_dir) {
            Ok(vault) => match vault.list() {
                Ok(keys) => {
                    let mut ghost: Vec<String> = keys
                        .into_iter()
                        .filter(|k| k.starts_with(GHOST_PLACEHOLDER_PREFIX))
                        .collect();
                    ghost.sort();
                    let signing = vault.get(NOTIFY_SIGNING_SECRET_KEY).is_ok();
                    (ghost, signing, None)
                }
                Err(err) => (Vec::new(), false, Some(err.to_string())),
            },
            Err(err) => (Vec::new(), false, Some(err.to_string())),
        };

    let config_path = data_dir.join(CONFIG_FILENAME);
    let policy_present = config_path.is_file();
    let policy = inspect_policy(&config_path, policy_present);

    let ledger_path = data_dir.join(AUDIT_DB_FILENAME);
    let ledger = inspect_ledger(&ledger_path);

    let initialized = dir_exists && cert_present && key_present;

    StatusReport {
        schema_version: CLI_JSON_SCHEMA_VERSION,
        version: env!("CARGO_PKG_VERSION").to_owned(),
        initialized,
        data_dir: DataDirStatus {
            path: data_dir.display().to_string(),
            exists: dir_exists,
            mode: dir_mode,
        },
        ca: CaStatus {
            cert_present,
            key_present,
            sha256_fingerprint,
            key_permissions_ok,
        },
        vault: VaultStatus {
            backend,
            file_present: vault_file_present,
            key_present: vault_key_present,
            ghost_secret_count: ghost_secrets.len(),
            ghost_secrets,
            webhook_signing_secret_configured,
            error: vault_error,
        },
        policy,
        ledger,
    }
}

pub fn cmd_status(data_dir: &Path, args: StatusArgs) -> Result<()> {
    let report = collect_status(data_dir);

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    let state_badge = if report.initialized {
        paint(OK, "ready")
    } else {
        paint(WARN, "not initialized")
    };
    anstream::println!(
        "{}",
        term::header(&format!("v{}  {state_badge}", report.version))
    );
    anstream::println!("{}", term::rule());

    let dir_display = term::tilde(data_dir);
    let dir_suffix = match (&report.data_dir.exists, &report.data_dir.mode) {
        (true, Some(mode)) => format!("{} {}", dir_display, paint(DIM, format!("({mode})"))),
        (true, None) => dir_display,
        (false, _) => format!("{dir_display} {}", paint(WARN, "(missing)")),
    };
    anstream::println!("{}", term::kv("data dir", dir_suffix));

    let ca_val = if report.ca.cert_present && report.ca.key_present {
        let fp = report
            .ca
            .sha256_fingerprint
            .as_deref()
            .map(|h| &h[..h.len().min(16)])
            .unwrap_or("unknown");
        let perm_note = match report.ca.key_permissions_ok {
            Some(false) => format!(" {}", paint(ERR, "(key permissions too open)")),
            _ => String::new(),
        };
        format!(
            "{} {}{}",
            paint(OK, "present"),
            paint(DIM, format!("sha256:{fp}")),
            perm_note
        )
    } else {
        paint(WARN, "missing (run `hyp init`)")
    };
    anstream::println!("{}", term::kv("local ca", ca_val));

    let vault_val = if let Some(err) = &report.vault.error {
        paint(ERR, format!("error: {err}"))
    } else {
        let mut parts = vec![format!(
            "{} ghost secret{}",
            report.vault.ghost_secret_count,
            if report.vault.ghost_secret_count == 1 {
                ""
            } else {
                "s"
            }
        )];
        if report.vault.webhook_signing_secret_configured {
            parts.push("webhook signing secret set".to_owned());
        }
        format!(
            "{} {}",
            parts.join(", "),
            paint(DIM, format!("({})", report.vault.backend))
        )
    };
    anstream::println!("{}", term::kv("vault", vault_val));

    if !report.vault.ghost_secrets.is_empty() {
        let names = report
            .vault
            .ghost_secrets
            .iter()
            .map(|p| paint(GHOST, term::ghost_name(p)))
            .collect::<Vec<_>>()
            .join(", ");
        anstream::println!("{}", term::kv("secrets", names));
    }

    let policy_val = if !report.policy.present {
        paint(WARN, "missing (built-in default preset applies on run)")
    } else if !report.policy.valid {
        paint(
            ERR,
            format!(
                "invalid ({})",
                report.policy.error.as_deref().unwrap_or("parse error")
            ),
        )
    } else {
        let rules_part = if report.policy.default_preset_active {
            "0 custom rules (default preset active)".to_owned()
        } else {
            format!(
                "{} rule{}",
                report.policy.rule_count,
                if report.policy.rule_count == 1 {
                    ""
                } else {
                    "s"
                }
            )
        };
        let mut extras = Vec::new();
        if !report.policy.custom_lease_scopes.is_empty() {
            extras.push(format!(
                "{} custom scope{}",
                report.policy.custom_lease_scopes.len(),
                if report.policy.custom_lease_scopes.len() == 1 {
                    ""
                } else {
                    "s"
                }
            ));
        }
        if let Some(host) = &report.policy.webhook_sink_host {
            extras.push(format!("webhook:{host}"));
        }
        if report.policy.slack_sink_configured {
            extras.push("slack".to_owned());
        }
        if extras.is_empty() {
            rules_part
        } else {
            format!(
                "{rules_part} {}",
                paint(DIM, format!("[{}]", extras.join(", ")))
            )
        }
    };
    anstream::println!("{}", term::kv("policy", policy_val));

    let ledger_val = if !report.ledger.present {
        paint(DIM, "not created yet")
    } else if let Some(err) = &report.ledger.error {
        paint(ERR, format!("error: {err}"))
    } else {
        format!(
            "{} events, {} active lease{} ({} total)",
            report.ledger.audit_event_count.unwrap_or(0),
            report.ledger.active_lease_count.unwrap_or(0),
            if report.ledger.active_lease_count.unwrap_or(0) == 1 {
                ""
            } else {
                "s"
            },
            report.ledger.total_lease_count.unwrap_or(0),
        )
    };
    anstream::println!("{}", term::kv("ledger", ledger_val));

    if !report.initialized {
        anstream::println!();
        anstream::println!(
            "  {} Run {} to initialize Hyperion.",
            paint(GHOST, "hint"),
            paint(BOLD, "hyp init")
        );
    }

    Ok(())
}

fn inspect_policy(config_path: &Path, present: bool) -> PolicyStatus {
    if !present {
        return PolicyStatus {
            config_path: config_path.display().to_string(),
            present: false,
            valid: true,
            rule_count: 0,
            default_preset_active: true,
            custom_lease_scopes: Vec::new(),
            webhook_sink_host: None,
            slack_sink_configured: false,
            error: None,
        };
    }

    let raw_bytes = match read_bounded_bytes(config_path, MAX_POLICY_READ_BYTES) {
        Ok(bytes) => bytes,
        Err(err) => {
            return PolicyStatus {
                config_path: config_path.display().to_string(),
                present: true,
                valid: false,
                rule_count: 0,
                default_preset_active: false,
                custom_lease_scopes: Vec::new(),
                webhook_sink_host: None,
                slack_sink_configured: false,
                error: Some(err),
            };
        }
    };
    let raw = match String::from_utf8(raw_bytes) {
        Ok(text) => text,
        Err(_) => {
            return PolicyStatus {
                config_path: config_path.display().to_string(),
                present: true,
                valid: false,
                rule_count: 0,
                default_preset_active: false,
                custom_lease_scopes: Vec::new(),
                webhook_sink_host: None,
                slack_sink_configured: false,
                error: Some("policy file is not valid UTF-8".to_owned()),
            };
        }
    };

    let config = match parse_config_toml(&raw) {
        Ok(cfg) => cfg,
        Err(err) => {
            return PolicyStatus {
                config_path: config_path.display().to_string(),
                present: true,
                valid: false,
                rule_count: 0,
                default_preset_active: false,
                custom_lease_scopes: Vec::new(),
                webhook_sink_host: None,
                slack_sink_configured: false,
                error: Some(sanitize_policy_error(&err)),
            };
        }
    };

    if let Err(err) = PolicyEngine::from_config(config.clone()) {
        return PolicyStatus {
            config_path: config_path.display().to_string(),
            present: true,
            valid: false,
            rule_count: config.rules.len(),
            default_preset_active: false,
            custom_lease_scopes: Vec::new(),
            webhook_sink_host: None,
            slack_sink_configured: false,
            error: Some(sanitize_policy_error(&err)),
        };
    }

    let mut scopes: Vec<String> = config.leases.scopes.keys().cloned().collect();
    scopes.sort();

    let webhook_sink_host = config
        .notifications
        .as_ref()
        .and_then(|n| n.webhook_url.as_deref())
        .and_then(redact_url_host);
    let slack_sink_configured = config
        .notifications
        .as_ref()
        .is_some_and(|n| n.slack_webhook_url.is_some());

    PolicyStatus {
        config_path: config_path.display().to_string(),
        present: true,
        valid: true,
        rule_count: config.rules.len(),
        default_preset_active: config.rules.is_empty(),
        custom_lease_scopes: scopes,
        webhook_sink_host,
        slack_sink_configured,
        error: None,
    }
}

fn inspect_ledger(ledger_path: &Path) -> LedgerStatus {
    if !ledger_path.is_file() {
        return LedgerStatus {
            present: false,
            audit_event_count: None,
            active_lease_count: None,
            total_lease_count: None,
            error: None,
        };
    }

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);

    match AuditLedger::inspect_counts_readonly(ledger_path, now_ms) {
        Ok(counts) => LedgerStatus {
            present: true,
            audit_event_count: Some(counts.audit_events),
            active_lease_count: Some(counts.active_leases),
            total_lease_count: Some(counts.total_leases),
            error: None,
        },
        Err(err) => LedgerStatus {
            present: true,
            audit_event_count: None,
            active_lease_count: None,
            total_lease_count: None,
            error: Some(sanitize_ledger_error(&err).to_owned()),
        },
    }
}

fn sanitize_policy_error(err: &PolicyError) -> String {
    match err {
        PolicyError::TomlParse(msg) => format!("invalid TOML syntax ({msg})"),
        PolicyError::UnsupportedVersion { found, expected } => {
            format!("unsupported policy version {found}; expected {expected}")
        }
        PolicyError::InvalidDefaultTimeout { .. } => {
            "invalid defaults.escalation_timeout_secs".to_owned()
        }
        PolicyError::InvalidMaxRequestBodyBytes { .. } => {
            "invalid defaults.max_request_body_bytes".to_owned()
        }
        PolicyError::InvalidMaxResponseBodyBytes { .. } => {
            "invalid defaults.max_response_body_bytes".to_owned()
        }
        PolicyError::EmptyRuleId { index } => format!("rule at index {index} has an empty id"),
        PolicyError::DuplicateRuleId { .. } => "duplicate policy rule id".to_owned(),
        PolicyError::EmptyHosts { .. } => "policy rule must specify at least one host".to_owned(),
        PolicyError::InvalidHostGlob { .. } | PolicyError::EmptyHostGlob { .. } => {
            "invalid host glob pattern in policy rule".to_owned()
        }
        PolicyError::InvalidPathGlob { .. } | PolicyError::EmptyPathGlob { .. } => {
            "invalid path glob pattern in policy rule".to_owned()
        }
        PolicyError::InvalidMethods { .. } => "invalid HTTP methods list in policy rule".to_owned(),
        PolicyError::InvalidHeaderPresent { .. } => {
            "invalid header_present entry in policy rule".to_owned()
        }
        PolicyError::InvalidBodyContains { .. } => {
            "invalid body_contains entry in policy rule".to_owned()
        }
        PolicyError::InvalidRuleTimeout { .. } => "invalid timeout_secs in policy rule".to_owned(),
        PolicyError::GlobSetBuild { .. } => {
            "failed to compile glob matcher for policy rule".to_owned()
        }
        PolicyError::UnknownPreset { .. } => "unknown policy preset name".to_owned(),
        PolicyError::InvalidSecretName { .. }
        | PolicyError::DuplicateSecretScope { .. }
        | PolicyError::EmptySecretHostPattern { .. } => {
            "invalid [secret_scopes] configuration".to_owned()
        }
        PolicyError::InvalidLeaseScope { .. } => "invalid [leases.scopes] configuration".to_owned(),
        PolicyError::InvalidNotificationUrl { field, reason } => {
            format!("invalid notifications.{field}: {reason}")
        }
        PolicyError::InvalidNotificationTimeout { .. } => {
            "invalid notifications.timeout_secs".to_owned()
        }
    }
}

fn sanitize_ledger_error(err: &LedgerError) -> &'static str {
    match err {
        LedgerError::Sqlite(_) => "could not query SQLite audit ledger",
        LedgerError::CorruptedData(_) => "corrupted audit ledger record",
        LedgerError::Serialization(_) => "audit ledger serialization error",
        LedgerError::LockPoisoned => "audit ledger lock error",
        LedgerError::EscalationNotFound(_) | LedgerError::InvalidTransition { .. } => {
            "audit ledger state error"
        }
    }
}

/// Redacts a URL down to `scheme://host[:port]`, stripping credentials, path, query, and fragment.
pub fn redact_url_host(raw: &str) -> Option<String> {
    let uri: http::Uri = raw.trim().parse().ok()?;
    let scheme = uri.scheme_str()?;
    let host = uri.host()?;
    match uri.port_u16() {
        Some(port) => Some(format!("{scheme}://{host}:{port}")),
        None => Some(format!("{scheme}://{host}")),
    }
}

// ---------------------------------------------------------------------------------------
// `hyp doctor`
// ---------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Ok,
    Warn,
    Fail,
}

#[derive(Debug, Serialize)]
pub struct DoctorCheck {
    pub id: String,
    pub status: CheckStatus,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct DoctorSummary {
    pub ok: usize,
    pub warn: usize,
    pub fail: usize,
}

#[derive(Debug, Serialize)]
pub struct DoctorReport {
    pub schema_version: u32,
    pub healthy: bool,
    pub summary: DoctorSummary,
    pub checks: Vec<DoctorCheck>,
}

pub fn run_doctor(data_dir: &Path, cwd: Option<&Path>) -> DoctorReport {
    let mut checks = Vec::new();

    // 1. Data directory & permissions
    if !data_dir.is_dir() {
        checks.push(DoctorCheck {
            id: "data_dir".to_owned(),
            status: CheckStatus::Fail,
            message: format!("data directory {} does not exist", term::tilde(data_dir)),
            remediation: Some("hyp init".to_owned()),
        });
    } else if matches!(unix_is_owner_only(data_dir), Some(false)) {
        checks.push(DoctorCheck {
            id: "data_dir".to_owned(),
            status: CheckStatus::Fail,
            message: format!(
                "data directory {} has group/other permissions ({})",
                term::tilde(data_dir),
                unix_mode_string(data_dir).unwrap_or_else(|| "unknown".to_owned())
            ),
            remediation: Some(format!("chmod 700 {}", data_dir.display())),
        });
    } else {
        checks.push(DoctorCheck {
            id: "data_dir".to_owned(),
            status: CheckStatus::Ok,
            message: format!("data directory {} is ready", term::tilde(data_dir)),
            remediation: None,
        });
    }

    // 2. Local MITM CA certificate and private key
    let cert_path = data_dir.join(CA_CERT_FILENAME);
    let key_path = data_dir.join(CA_KEY_FILENAME);
    if !cert_path.is_file() || !key_path.is_file() {
        checks.push(DoctorCheck {
            id: "local_ca".to_owned(),
            status: CheckStatus::Fail,
            message: "local MITM CA certificate or key is missing".to_owned(),
            remediation: Some("hyp init".to_owned()),
        });
    } else if matches!(unix_is_owner_only(&key_path), Some(false)) {
        checks.push(DoctorCheck {
            id: "local_ca".to_owned(),
            status: CheckStatus::Fail,
            message: format!(
                "CA private key {} has overly broad permissions ({})",
                term::tilde(&key_path),
                unix_mode_string(&key_path).unwrap_or_else(|| "unknown".to_owned())
            ),
            remediation: Some(format!("chmod 600 {}", key_path.display())),
        });
    } else {
        match LocalCa::validate_readonly(data_dir) {
            Ok(()) => {
                checks.push(DoctorCheck {
                    id: "local_ca".to_owned(),
                    status: CheckStatus::Ok,
                    message: format!("local MITM CA valid ({})", term::tilde(&cert_path)),
                    remediation: None,
                });
            }
            Err(_) => {
                checks.push(DoctorCheck {
                    id: "local_ca".to_owned(),
                    status: CheckStatus::Fail,
                    message: "local MITM CA certificate and private key are invalid or mismatched"
                        .to_owned(),
                    remediation: Some(format!(
                        "rm -f {} {} && hyp init",
                        cert_path.display(),
                        key_path.display()
                    )),
                });
            }
        }
    }

    // 3. Vault key & encrypted store health
    let vault_key_path = data_dir.join(VAULT_KEY_FILENAME);
    let vault_file_path = data_dir.join(VAULT_FILE_FILENAME);
    if vault_key_path.is_file() && matches!(unix_is_owner_only(&vault_key_path), Some(false)) {
        checks.push(DoctorCheck {
            id: "vault".to_owned(),
            status: CheckStatus::Fail,
            message: format!(
                "vault key {} has overly broad permissions",
                term::tilde(&vault_key_path)
            ),
            remediation: Some(format!("chmod 600 {}", vault_key_path.display())),
        });
    } else if vault_file_path.is_file()
        && matches!(unix_is_owner_only(&vault_file_path), Some(false))
    {
        checks.push(DoctorCheck {
            id: "vault".to_owned(),
            status: CheckStatus::Fail,
            message: format!(
                "encrypted vault {} has overly broad permissions",
                term::tilde(&vault_file_path)
            ),
            remediation: Some(format!("chmod 600 {}", vault_file_path.display())),
        });
    } else {
        match open_vault_readonly(data_dir).and_then(|v| v.list().map_err(anyhow::Error::from)) {
            Ok(keys) => {
                let ghost_count = keys
                    .iter()
                    .filter(|k| k.starts_with(GHOST_PLACEHOLDER_PREFIX))
                    .count();
                checks.push(DoctorCheck {
                    id: "vault".to_owned(),
                    status: CheckStatus::Ok,
                    message: format!("vault readable ({ghost_count} Ghost secrets)"),
                    remediation: None,
                });
            }
            Err(err) => {
                checks.push(DoctorCheck {
                    id: "vault".to_owned(),
                    status: CheckStatus::Fail,
                    message: format!("vault check failed: {err}"),
                    remediation: Some("hyp init".to_owned()),
                });
            }
        }
    }

    // 4. Policy configuration
    let config_path = data_dir.join(CONFIG_FILENAME);
    if !config_path.is_file() {
        checks.push(DoctorCheck {
            id: "policy".to_owned(),
            status: CheckStatus::Warn,
            message: format!(
                "{} not found (built-in default preset will be used)",
                term::tilde(&config_path)
            ),
            remediation: Some("hyp init".to_owned()),
        });
    } else {
        let policy = inspect_policy(&config_path, true);
        if policy.valid {
            checks.push(DoctorCheck {
                id: "policy".to_owned(),
                status: CheckStatus::Ok,
                message: format!(
                    "policy valid ({} rule{}, {} custom lease scope{})",
                    policy.rule_count,
                    if policy.rule_count == 1 { "" } else { "s" },
                    policy.custom_lease_scopes.len(),
                    if policy.custom_lease_scopes.len() == 1 {
                        ""
                    } else {
                        "s"
                    }
                ),
                remediation: None,
            });
        } else {
            checks.push(DoctorCheck {
                id: "policy".to_owned(),
                status: CheckStatus::Fail,
                message: format!(
                    "policy {} is invalid: {}",
                    term::tilde(&config_path),
                    policy.error.as_deref().unwrap_or("parse error")
                ),
                remediation: Some(format!("fix {}", config_path.display())),
            });
        }
    }

    // 5. `hyp` shorthand alias on PATH
    if let Some(path) = find_on_path("hyp") {
        checks.push(DoctorCheck {
            id: "cli_alias".to_owned(),
            status: CheckStatus::Ok,
            message: format!("`hyp` alias found at {}", term::tilde(&path)),
            remediation: None,
        });
    } else {
        checks.push(DoctorCheck {
            id: "cli_alias".to_owned(),
            status: CheckStatus::Warn,
            message: "`hyp` shorthand is not on PATH".to_owned(),
            remediation: Some(
                "ln -sf \"$(command -v hyperion)\" ~/.local/bin/hyp && export PATH=\"$HOME/.local/bin:$PATH\""
                    .to_owned(),
            ),
        });
    }

    // 6. Optional ./.env exposure check in cwd
    if let Some(dir) = cwd {
        let dotenv_path = dir.join(DEFAULT_DOTENV_FILENAME);
        if dotenv_path.is_file() {
            match read_bounded_zeroizing_string(&dotenv_path, MAX_DOTENV_READ_BYTES) {
                Ok(raw) => match parse_dotenv(&raw) {
                    Ok(entries) => {
                        let exposed = entries
                            .iter()
                            .filter(|(key, val)| {
                                let v = val.expose();
                                !v.is_empty()
                                    && !v.starts_with(GHOST_PLACEHOLDER_PREFIX)
                                    && matches!(classify(key, v), Classification::Secret(_))
                            })
                            .count();
                        if exposed > 0 {
                            checks.push(DoctorCheck {
                                id: "dotenv".to_owned(),
                                status: CheckStatus::Warn,
                                message: format!(
                                    "./.env contains {exposed} plaintext secret{} not yet ghosted",
                                    if exposed == 1 { "" } else { "s" }
                                ),
                                remediation: Some("hyp env ghost".to_owned()),
                            });
                        } else {
                            checks.push(DoctorCheck {
                                id: "dotenv".to_owned(),
                                status: CheckStatus::Ok,
                                message: "./.env has no exposed plaintext secrets".to_owned(),
                                remediation: None,
                            });
                        }
                    }
                    Err(err) => {
                        checks.push(DoctorCheck {
                            id: "dotenv".to_owned(),
                            status: CheckStatus::Warn,
                            message: format!("could not parse ./.env: {err}"),
                            remediation: None,
                        });
                    }
                },
                Err(err) => {
                    checks.push(DoctorCheck {
                        id: "dotenv".to_owned(),
                        status: CheckStatus::Warn,
                        message: format!("could not read ./.env: {err}"),
                        remediation: None,
                    });
                }
            }
        }
    }

    // 7. Optional integration: Docker
    if let Some(path) = find_on_path("docker") {
        checks.push(DoctorCheck {
            id: "docker".to_owned(),
            status: CheckStatus::Ok,
            message: format!("docker CLI available ({})", path.display()),
            remediation: None,
        });
    } else {
        checks.push(DoctorCheck {
            id: "docker".to_owned(),
            status: CheckStatus::Warn,
            message: "docker CLI not found (optional; needed only for `hyp docker run`)".to_owned(),
            remediation: None,
        });
    }

    // 8. Optional integration: cloudflared
    if let Some(path) = find_on_path("cloudflared") {
        checks.push(DoctorCheck {
            id: "cloudflared".to_owned(),
            status: CheckStatus::Ok,
            message: format!("cloudflared available ({})", path.display()),
            remediation: None,
        });
    } else {
        checks.push(DoctorCheck {
            id: "cloudflared".to_owned(),
            status: CheckStatus::Warn,
            message:
                "cloudflared not found (optional; needed only for `--tunnel` remote approvals)"
                    .to_owned(),
            remediation: None,
        });
    }

    let ok = checks
        .iter()
        .filter(|c| c.status == CheckStatus::Ok)
        .count();
    let warn = checks
        .iter()
        .filter(|c| c.status == CheckStatus::Warn)
        .count();
    let fail = checks
        .iter()
        .filter(|c| c.status == CheckStatus::Fail)
        .count();

    DoctorReport {
        schema_version: CLI_JSON_SCHEMA_VERSION,
        healthy: fail == 0,
        summary: DoctorSummary { ok, warn, fail },
        checks,
    }
}

pub fn cmd_doctor(data_dir: &Path, args: DoctorArgs) -> Result<ExitCode> {
    let cwd = std::env::current_dir().ok();
    let report = run_doctor(data_dir, cwd.as_deref());

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(if report.healthy {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        });
    }

    let badge = if report.healthy {
        paint(OK, "healthy")
    } else {
        paint(ERR_BOLD, "issues found")
    };
    anstream::println!("{}", term::header(&format!("doctor  {badge}")));
    anstream::println!("{}", term::rule());

    for check in &report.checks {
        let icon = match check.status {
            CheckStatus::Ok => paint(OK, "✓"),
            CheckStatus::Warn => paint(WARN_BOLD, "!"),
            CheckStatus::Fail => paint(ERR_BOLD, "✗"),
        };
        anstream::println!(
            "  {icon} {}  {}",
            paint(DIM, format!("{:<12}", check.id)),
            check.message
        );
        if let Some(fix) = &check.remediation {
            anstream::println!("      {} {}", paint(GHOST, "fix:"), paint(BOLD, fix));
        }
    }

    anstream::println!("{}", term::rule());
    anstream::println!(
        "  {} passed, {} warning{}, {} failed",
        paint(OK, report.summary.ok),
        paint(WARN, report.summary.warn),
        if report.summary.warn == 1 { "" } else { "s" },
        paint(
            if report.summary.fail == 0 { DIM } else { ERR },
            report.summary.fail
        )
    );

    Ok(if report.healthy {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

// ---------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------

fn read_bounded_bytes(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    let file = fs::File::open(path).map_err(|err| format!("io error ({})", err.kind()))?;
    let mut buf = Vec::new();
    file.take(max_bytes + 1)
        .read_to_end(&mut buf)
        .map_err(|err| format!("io error ({})", err.kind()))?;
    if (buf.len() as u64) > max_bytes {
        return Err(format!(
            "file exceeds maximum allowed size ({max_bytes} bytes)"
        ));
    }
    Ok(buf)
}

fn read_bounded_zeroizing_string(path: &Path, max_bytes: u64) -> Result<Zeroizing<String>, String> {
    let file = fs::File::open(path).map_err(|err| format!("io error ({})", err.kind()))?;
    let mut buf = Zeroizing::new(Vec::new());
    file.take(max_bytes + 1)
        .read_to_end(&mut buf)
        .map_err(|err| format!("io error ({})", err.kind()))?;
    if (buf.len() as u64) > max_bytes {
        return Err(format!(
            "file exceeds maximum allowed size ({max_bytes} bytes)"
        ));
    }
    let text = String::from_utf8(std::mem::take(&mut *buf))
        .map_err(|_| "file is not valid UTF-8".to_owned())?;
    Ok(Zeroizing::new(text))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = std::fmt::Write::write_fmt(&mut out, format_args!("{byte:02x}"));
    }
    out
}

#[cfg(unix)]
fn unix_mode_string(path: &Path) -> Option<String> {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(path).ok()?.permissions().mode() & 0o777;
    Some(format!("{mode:04o}"))
}

#[cfg(not(unix))]
fn unix_mode_string(_path: &Path) -> Option<String> {
    None
}

#[cfg(unix)]
fn unix_is_owner_only(path: &Path) -> Option<bool> {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(path).ok()?.permissions().mode() & 0o777;
    Some((mode & 0o077) == 0)
}

#[cfg(not(unix))]
fn unix_is_owner_only(_path: &Path) -> Option<bool> {
    None
}

/// Searches `PATH` for an executable named `program`.
pub fn find_on_path(program: &str) -> Option<PathBuf> {
    let path_env = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_env) {
        let candidate = dir.join(program);
        if is_executable(&candidate) {
            return Some(candidate);
        }
        #[cfg(windows)]
        {
            let exe = dir.join(format!("{program}.exe"));
            if exe.is_file() {
                return Some(exe);
            }
        }
    }
    None
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable(path: &Path) -> bool {
    path.is_file()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_url_host_strips_credentials_path_and_query() {
        assert_eq!(
            redact_url_host(
                "https://user:pass@hooks.example.com:8443/services/T00/B00/SECRET?token=abc#frag"
            ),
            Some("https://hooks.example.com:8443".to_owned())
        );
        assert_eq!(
            redact_url_host("https://hooks.example.com/secret-path"),
            Some("https://hooks.example.com".to_owned())
        );
        assert_eq!(redact_url_host("not a url"), None);
    }

    #[test]
    fn display_bin_name_detects_hyp_vs_hyperion() {
        assert_eq!(display_bin_name(Some("/usr/local/bin/hyp")), "hyp");
        assert_eq!(display_bin_name(Some("hyp.exe")), "hyp");
        assert_eq!(
            display_bin_name(Some("/usr/local/bin/hyperion")),
            "hyperion"
        );
        assert_eq!(display_bin_name(Some("hyperion.exe")), "hyperion");
        assert_eq!(display_bin_name(None), "hyp");
    }
}
