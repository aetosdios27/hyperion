//! Tailscale-grade CLI UX commands: grouped root overview, `status`, `doctor`, `version`,
//! and shell `completion`.
//!
//! Security & hygiene invariants:
//! - Strictly read-only: `status` and `doctor` never create `~/.hyperion`, `vault.key`, or
//!   `audit.db` on an uninitialized directory.
//! - Secret hygiene: never prints or serializes secret values, private keys, raw webhook
//!   URLs (path/query/userinfo stripped to `scheme://host[:port]`), or raw lease tokens.
//! - Versioned machine output: every `--json` payload includes `"schema_version": 1`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, Read, Write};
use std::net::TcpListener as StdTcpListener;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Result, bail};
use clap::CommandFactory;
use hyperion_core::{
    AuditLedger, DEFAULT_CONTROL_ADDR, DEFAULT_PROXY_ADDR, GHOST_PLACEHOLDER_PREFIX, LedgerError,
    NOTIFY_SIGNING_SECRET_KEY, PolicyEngine, PolicyError, SecretExpiryStore, is_secret_expired,
    parse_config_toml, parse_dotenv_entries,
};
use hyperion_proxy::{CA_BUNDLE_FILENAME, CA_CERT_FILENAME, CA_KEY_FILENAME, LocalCa};
use serde::Serialize;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::cli::{Cli, CompletionArgs, DoctorArgs, HookArgs, StatusArgs, VersionArgs};
use crate::dotenv::{
    LookupFailure, SourceLine, VarProblem, auto_dotenv, describe_parse_error, ghost_reference,
    lookup_failure, variant_dotenvs,
};
use crate::env_cmd::classify;
use crate::hook_cmd::{HookShell, render_hook_script};
use crate::hydrate_cmd::SECRET_EXPIRIES_FILENAME;
use crate::popup::{ApprovalSurface, ResolvedSurface, SurfaceContext, resolve_surface};
use crate::storage::{
    AUDIT_DB_FILENAME, CONFIG_FILENAME, DEFAULT_DOTENV_FILENAME, DISABLE_KEYRING_ENV,
    LOCAL_DOTENV_FILENAME, VAULT_FILE_FILENAME, VAULT_KEY_FILENAME, list_control_token_paths,
    open_vault_readonly,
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

/// Prints the compact grouped root overview when invoked with no args or `-h`.
pub fn print_root_help(argv0: Option<&str>) {
    print_root_help_inner(argv0, false);
}

/// Prints the full reference guide when invoked with `--help` or `help`.
pub fn print_root_help_long(argv0: Option<&str>) {
    print_root_help_inner(argv0, true);
}

fn print_root_help_inner(argv0: Option<&str>, long: bool) {
    let bin = display_bin_name(argv0);
    let version = env!("CARGO_PKG_VERSION");

    anstream::println!(
        "{}  {}",
        paint(BOLD, format!("hyperion v{version}")),
        paint(
            DIM,
            "Keep real secrets off disk and out of untrusted processes."
        )
    );
    anstream::println!();

    if long {
        anstream::println!("{}", paint(BOLD, "HOW IT WORKS"));
        anstream::println!(
            "  1. {bin} env ghost      Move real secrets from .env/.env.local into your local vault,"
        );
        anstream::println!(
            "                        leaving safe HYP_GHOST_* placeholders on disk."
        );
        anstream::println!(
            "  2. {bin} <command>      Run any app, script, or shell through Hyperion — because your"
        );
        anstream::println!(
            "                        .env now has placeholders, plain commands won't have the real"
        );
        anstream::println!(
            "                        keys unless you prefix `{bin}` (or install `hyp shell init`)."
        );
        anstream::println!(
            "  3. Approve writes     Policy-matched dangerous requests freeze mid-flight until"
        );
        anstream::println!(
            "                        you approve or deny them from your terminal or browser."
        );
        anstream::println!();
    }

    anstream::println!("{}", paint(BOLD, "USAGE"));
    anstream::println!("  {bin} [flags] <subcommand> [command flags]");
    anstream::println!("  {bin} [run flags] <command> [args...]");
    anstream::println!();

    let cli = Cli::command();
    print_group(&cli, "RUN", &["run", "up", "gateway", "docker"]);
    print_group(&cli, "SECRETS", &["env", "secret", "lease"]);
    print_group(&cli, "OBSERVE", &["audit", "mcp", "doctor"]);
    print_group(&cli, "SYSTEM", &["shell", "system"]);

    anstream::println!("{}", paint(BOLD, "FLAGS"));
    anstream::println!(
        "  {:<18} {}",
        "--dir <PATH>",
        "Data directory (env: HYPERION_HOME, default ~/.hyperion)"
    );
    anstream::println!(
        "  {:<18} {}",
        "-v, --verbose",
        "Show proxy, policy, and approval links"
    );
    anstream::println!("  {:<18} {}", "-h, --help", "Show compact or full help");
    anstream::println!("  {:<18} {}", "-V, --version", "Print version");
    anstream::println!();

    anstream::println!("{}", paint(BOLD, "EXAMPLES"));
    if long {
        anstream::println!(
            "  {:<38} {}",
            format!("{bin} env ghost"),
            "Replace secrets in .env/.env.local with HYP_GHOST_* placeholders"
        );
        anstream::println!(
            "  {:<38} {}",
            format!("{bin} npm run dev"),
            "Run your dev server with real secrets injected in memory"
        );
        anstream::println!(
            "  {:<38} {}",
            format!("{bin} -S bash"),
            "Start a kernel-sandboxed shell (Landlock / Seatbelt)"
        );
        anstream::println!(
            "  {bin} --scope github:read gh api repos/OWNER/REPO/pulls  # List pull requests with a read-only lease"
        );
        anstream::println!(
            "  {:<38} {}",
            format!("{bin} env share @alice"),
            "Encrypt and share this repo's secrets with a teammate (24h)"
        );
        anstream::println!(
            "  {:<38} {}",
            format!("{bin} env import team.hyp-lease"),
            "Import a teammate's shared secrets straight into your vault"
        );
        anstream::println!(
            "  {:<38} {}",
            format!("{bin} audit --limit 20"),
            "See recent requests and approval decisions"
        );
        anstream::println!(
            "  {:<38} {}",
            format!("{bin} mcp detect"),
            "Find installed clients and configure notify-only MCP"
        );
        anstream::println!();
        anstream::println!("{}", paint(BOLD, "ENVIRONMENT"));
        anstream::println!(
            "  {:<24} {}",
            "HYPERION_HOME",
            "Override data directory (default ~/.hyperion)"
        );
        anstream::println!(
            "  {:<24} {}",
            "HYPERION_SURFACE",
            "Approval surface: auto, terminal, tmux, floating, browser, none"
        );
        anstream::println!(
            "  {:<24} {}",
            "HYPERION_NO_POPUP",
            "Set to 1 to disable automatic approval popups"
        );
        anstream::println!(
            "  {:<24} {}",
            "HYPERION_NO_ENV_FILE",
            "Set to 1 to disable auto-loading ./.env or ./.env.local"
        );
        anstream::println!(
            "  {:<24} {}",
            "HYPERION_NO_KEYRING",
            "Set to 1 to use the encrypted file vault without OS keyring"
        );
        anstream::println!();
        anstream::println!("Run \"{bin} <subcommand> --help\" for command-specific flags.");
    } else {
        anstream::println!(
            "  {:<22} {}",
            format!("{bin} env ghost"),
            "Replace secrets in .env with HYP_GHOST_* placeholders"
        );
        anstream::println!(
            "  {:<22} {}",
            format!("{bin} npm run dev"),
            "Run your app with real secrets injected in memory"
        );
        anstream::println!(
            "  {:<22} {}",
            format!("{bin} -S bash"),
            "Start a sandboxed shell behind the proxy"
        );
        anstream::println!();
        anstream::println!(
            "Run \"{bin} --help\" for workflows & env vars, or \"{bin} <subcommand> --help\"."
        );
    }
}

fn print_group(cli: &clap::Command, title: &str, names: &[&str]) {
    anstream::println!("{}", paint(ACCENT, title));
    for name in names {
        if let Some(command) = cli.find_subcommand(name).filter(|cmd| !cmd.is_hide_set())
            && let Some(about) = command.get_about()
        {
            anstream::println!("  {}  {about}", paint(BOLD, format!("{name:<12}")));
        }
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

    write_completion(args.shell, bin_name, &mut io::stdout());
    Ok(())
}

pub fn cmd_shell_init(args: HookArgs) -> Result<()> {
    let completion_shell = match args.shell {
        HookShell::Zsh => clap_complete::Shell::Zsh,
        HookShell::Bash => clap_complete::Shell::Bash,
        HookShell::Fish => clap_complete::Shell::Fish,
    };
    let mut stdout = io::stdout().lock();
    stdout.write_all(render_hook_script(args.shell).as_bytes())?;
    stdout.write_all(b"\n")?;
    write_completion(completion_shell, "hyp", &mut stdout);
    stdout.flush()?;
    Ok(())
}

fn write_completion(shell: clap_complete::Shell, bin_name: &str, out: &mut dyn Write) {
    clap_complete::generate(shell, &mut Cli::command(), bin_name, out);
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
    // Read under a shared CA lock so a concurrent rotation can't hand us a partial cert; if
    // the lock can't be taken in time, report the fingerprint as unavailable.
    let sha256_fingerprint = if cert_present {
        hyperion_proxy::CaLock::read_snapshot(data_dir, std::time::Duration::from_secs(2), |_| {
            read_bounded_bytes(&cert_path, MAX_CA_CERT_READ_BYTES)
                .map_err(|e| hyperion_proxy::ProxyError::CaIo(std::io::Error::other(e.to_string())))
        })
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
        PolicyError::InvalidSshAgent(_) => "invalid [ssh_agent] configuration".to_owned(),
        PolicyError::InvalidGitGuard(_) => "invalid [git_guard] configuration".to_owned(),
        PolicyError::InvalidAws(_) => "invalid [aws] configuration".to_owned(),
    }
}

fn sanitize_ledger_error(err: &LedgerError) -> &'static str {
    match err {
        LedgerError::Sqlite(_) => "could not query SQLite audit ledger",
        LedgerError::CorruptedData(_) => "corrupted audit ledger record",
        LedgerError::Serialization(_) => "audit ledger serialization error",
        LedgerError::LockPoisoned | LedgerError::HoldOwner(_) => "audit ledger lock error",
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
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fixes_applied: Vec<String>,
    pub summary: DoctorSummary,
    pub checks: Vec<DoctorCheck>,
}

const VAULT_PROBE_TIMEOUT: Duration = Duration::from_millis(500);

fn probe_vault_with_timeout(data_dir: &Path) -> Result<(Vec<String>, bool), String> {
    let dir = data_dir.to_path_buf();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let res = open_vault_readonly(&dir)
            .and_then(|v| {
                let keys = v.list().map_err(anyhow::Error::from)?;
                let has_signing = v.get(NOTIFY_SIGNING_SECRET_KEY).is_ok();
                Ok((keys, has_signing))
            })
            .map_err(|err| err.to_string());
        let _ = tx.send(res);
    });
    match rx.recv_timeout(VAULT_PROBE_TIMEOUT) {
        Ok(res) => res,
        Err(_) => Err(
            "vault/keyring probe timed out after 500ms (try setting HYPERION_NO_KEYRING=1)"
                .to_owned(),
        ),
    }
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
            remediation: Some("hyp doctor --fix".to_owned()),
        });
    } else {
        checks.push(DoctorCheck {
            id: "data_dir".to_owned(),
            status: CheckStatus::Ok,
            message: format!("data directory {} is ready", term::tilde(data_dir)),
            remediation: None,
        });
    }

    // 2. Local MITM CA certificate, private key, ca-bundle.pem, and legacy 4096-01-01 expiry check
    let cert_path = data_dir.join(CA_CERT_FILENAME);
    let key_path = data_dir.join(CA_KEY_FILENAME);
    let bundle_path = data_dir.join(CA_BUNDLE_FILENAME);
    // Fallible presence/type classification (S46): only confirmed absence suggests `hyp init`;
    // a wrong-type path or a failed lookup is reported as what it is. Races after this point
    // surface from the snapshot inspection below as a "re-run" warning.
    let ca_paths_state = [&cert_path, &key_path]
        .into_iter()
        .map(|p| (p, fs::metadata(p)))
        .find_map(|(p, meta)| match meta {
            Ok(m) if m.is_file() => None,
            Ok(_) => Some((p, Err("is not a regular file"))),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Some((p, Ok(()))),
            Err(_) => Some((p, Err("could not be inspected"))),
        });
    if let Some((path, state)) = ca_paths_state {
        checks.push(match state {
            Ok(()) => DoctorCheck {
                id: "local_ca".to_owned(),
                status: CheckStatus::Fail,
                message: "local MITM CA certificate or key is missing".to_owned(),
                remediation: Some("hyp init".to_owned()),
            },
            Err(what) => DoctorCheck {
                id: "local_ca".to_owned(),
                status: CheckStatus::Fail,
                message: format!("local MITM CA path {} {what}", term::tilde(path)),
                remediation: Some(format!(
                    "check {} by hand; it must be a readable regular file",
                    term::tilde(path)
                )),
            },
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
            remediation: Some("hyp doctor --fix".to_owned()),
        });
    } else {
        // One consistent snapshot for validity + expiry. An inspection failure (lock busy,
        // I/O) is reported as such and never as "invalid" — so doctor can never recommend
        // deleting a healthy CA just because a rotation or daemon start held the lock.
        match LocalCa::inspect_readonly(data_dir, std::time::Duration::from_secs(5)) {
            Ok(inspection) if inspection.pair_valid => {
                if inspection.legacy_expiry {
                    checks.push(DoctorCheck {
                        id: "local_ca".to_owned(),
                        status: CheckStatus::Warn,
                        message: "root CA uses legacy 4096-01-01 expiry (some strict TLS stacks reject it)".to_owned(),
                        remediation: Some("hyp doctor --fix".to_owned()),
                    });
                } else if !bundle_path.is_file() {
                    checks.push(DoctorCheck {
                        id: "local_ca".to_owned(),
                        status: CheckStatus::Warn,
                        message:
                            "combined ca-bundle.pem is missing (needed for NO_PROXY HTTPS trust)"
                                .to_owned(),
                        remediation: Some("hyp doctor --fix".to_owned()),
                    });
                } else if !data_dir.join(hyperion_proxy::CA_LOCK_FILENAME).is_file() {
                    // Read-only doctor never creates it; any CA writer (or --fix) does.
                    checks.push(DoctorCheck {
                        id: "local_ca".to_owned(),
                        status: CheckStatus::Warn,
                        message: "ca.lock is missing (data dir predates CA locking), so CA reads are not yet serialized with rotation".to_owned(),
                        remediation: Some("hyp doctor --fix".to_owned()),
                    });
                } else {
                    checks.push(DoctorCheck {
                        id: "local_ca".to_owned(),
                        status: CheckStatus::Ok,
                        message: format!(
                            "local MITM CA & ca-bundle.pem valid ({})",
                            term::tilde(&cert_path)
                        ),
                        remediation: None,
                    });
                }
            }
            Err(err) => {
                checks.push(DoctorCheck {
                    id: "local_ca".to_owned(),
                    status: CheckStatus::Warn,
                    message: format!(
                        "could not inspect the local MITM CA right now ({err}); it may be mid-rotation or held by a starting daemon"
                    ),
                    remediation: Some("re-run hyp doctor".to_owned()),
                });
            }
            Ok(_) => {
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

    // 3. Vault key, control.token, & encrypted store health (500ms timeout)
    let vault_key_path = data_dir.join(VAULT_KEY_FILENAME);
    let vault_file_path = data_dir.join(VAULT_FILE_FILENAME);
    let broad_control_token = list_control_token_paths(data_dir)
        .into_iter()
        .find(|p| matches!(unix_is_owner_only(p), Some(false)));
    let mut has_webhook_signing_secret = false;

    if !data_dir.is_dir() {
        checks.push(DoctorCheck {
            id: "vault".to_owned(),
            status: CheckStatus::Warn,
            message: "vault is not initialized yet".to_owned(),
            remediation: Some("hyp init".to_owned()),
        });
    } else if vault_key_path.is_file() && matches!(unix_is_owner_only(&vault_key_path), Some(false))
    {
        checks.push(DoctorCheck {
            id: "vault".to_owned(),
            status: CheckStatus::Fail,
            message: format!(
                "vault key {} has overly broad permissions",
                term::tilde(&vault_key_path)
            ),
            remediation: Some("hyp doctor --fix".to_owned()),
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
            remediation: Some("hyp doctor --fix".to_owned()),
        });
    } else if let Some(control_token_path) = broad_control_token {
        checks.push(DoctorCheck {
            id: "vault".to_owned(),
            status: CheckStatus::Fail,
            message: format!(
                "control token {} has overly broad permissions",
                term::tilde(&control_token_path)
            ),
            remediation: Some("hyp doctor --fix".to_owned()),
        });
    } else {
        match probe_vault_with_timeout(data_dir) {
            Ok((keys, has_signing)) => {
                has_webhook_signing_secret = has_signing;
                let ghost_keys: HashSet<String> = keys
                    .into_iter()
                    .filter(|k| k.starts_with(GHOST_PLACEHOLDER_PREFIX))
                    .collect();
                let ghost_count = ghost_keys.len();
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

    // 4. Policy configuration + notification signing secret consistency
    let config_path = data_dir.join(CONFIG_FILENAME);
    let mut has_notification_sink = false;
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
            has_notification_sink =
                policy.webhook_sink_host.is_some() || policy.slack_sink_configured;
            if policy.webhook_sink_host.is_some() && !has_webhook_signing_secret {
                checks.push(DoctorCheck {
                    id: "policy".to_owned(),
                    status: CheckStatus::Fail,
                    message: "policy configures [notifications].webhook_url without a vault signing secret".to_owned(),
                    remediation: Some("hyp secret set --webhook".to_owned()),
                });
            } else {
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
            }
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

    // 5. `hyp` shorthand alias on PATH + binary drift against `hyperion`
    match (find_on_path("hyp"), find_on_path("hyperion")) {
        (Some(hyp_path), Some(hyperion_path)) => {
            let hyp_canon = fs::canonicalize(&hyp_path).unwrap_or_else(|_| hyp_path.clone());
            let hyperion_canon =
                fs::canonicalize(&hyperion_path).unwrap_or_else(|_| hyperion_path.clone());
            if hyp_canon != hyperion_canon
                && !binaries_have_same_version(&hyp_canon, &hyperion_canon)
            {
                checks.push(DoctorCheck {
                    id: "cli_alias".to_owned(),
                    status: CheckStatus::Warn,
                    message: format!(
                        "`hyp` ({}) and `hyperion` ({}) resolve to different binaries",
                        term::tilde(&hyp_canon),
                        term::tilde(&hyperion_canon)
                    ),
                    remediation: Some("hyp doctor --fix".to_owned()),
                });
            } else {
                checks.push(DoctorCheck {
                    id: "cli_alias".to_owned(),
                    status: CheckStatus::Ok,
                    message: format!(
                        "`hyp` alias matches `hyperion` ({})",
                        term::tilde(&hyp_path)
                    ),
                    remediation: None,
                });
            }
        }
        (Some(hyp_path), None) => {
            checks.push(DoctorCheck {
                id: "cli_alias".to_owned(),
                status: CheckStatus::Ok,
                message: format!("`hyp` alias found at {}", term::tilde(&hyp_path)),
                remediation: None,
            });
        }
        (None, _) => {
            checks.push(DoctorCheck {
                id: "cli_alias".to_owned(),
                status: CheckStatus::Warn,
                message: "`hyp` shorthand is not on PATH".to_owned(),
                remediation: Some("hyp doctor --fix".to_owned()),
            });
        }
    }

    // 6. Conflicting caller proxy/TLS env vars & git config http.proxy
    checks.push(check_proxy_and_tls_env());

    // 7. Env files in cwd: syntax, exposed secrets, and Ghost references the vault cannot serve
    if let Some(dir) = cwd {
        checks.extend(check_dotenv_files(data_dir, dir));
    }
    checks.extend(check_expired_secrets(data_dir));

    // 8. Default ports 8787 (proxy) & 8788 (control plane)
    checks.push(check_default_ports());

    // 9. Resolved human approval surface
    checks.push(check_approval_surface(has_notification_sink));

    // 10. Optional integration: Docker CLI + daemon socket reachability
    checks.push(check_docker_integration());

    // 11. Optional integration: cloudflared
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

    // 12. v0.4: kernel support for `hyperion run --strict` (optional, opt-in)
    #[cfg(not(target_os = "macos"))]
    checks.push(match crate::sandbox::probe_support() {
        Ok(support) => match crate::sandbox_net::probe_network_isolation() {
            Ok(()) => DoctorCheck {
                id: "strict".to_owned(),
                status: if support.limitations().is_empty() {
                    CheckStatus::Ok
                } else {
                    CheckStatus::Warn
                },
                message: format!(
                    "{}; network isolated via unprivileged user namespaces",
                    support.describe()
                ),
                remediation: None,
            },
            Err(err) => DoctorCheck {
                id: "strict".to_owned(),
                status: CheckStatus::Warn,
                message: format!(
                    "--strict unavailable (optional; it refuses to start): Landlock ABI {} ok \
                     but user namespaces are not: {err:#}",
                    support.abi
                ),
                remediation: None,
            },
        },
        Err(err) => DoctorCheck {
            id: "strict".to_owned(),
            status: CheckStatus::Warn,
            message: format!("--strict unavailable (optional; it refuses to start): {err:#}"),
            remediation: None,
        },
    });
    #[cfg(target_os = "macos")]
    checks.push(match crate::sandbox::probe_support() {
        Ok(_) => DoctorCheck {
            id: "strict".to_owned(),
            status: CheckStatus::Ok,
            message: "strict sandbox supported (macOS Seatbelt)".to_owned(),
            remediation: None,
        },
        Err(err) => DoctorCheck {
            id: "strict".to_owned(),
            status: CheckStatus::Warn,
            message: format!("--strict unavailable (optional; it refuses to start): {err:#}"),
            remediation: None,
        },
    });

    summarize_doctor_report(checks, Vec::new())
}

/// Variables named in one doctor message before the rest are counted.
const MAX_LISTED_VARIABLES: usize = 8;
const VAULT_LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);

/// What doctor found in one env file.
struct ScannedDotenv {
    name: String,
    /// `KEY (file:line)` of every plaintext secret.
    exposed: Vec<String>,
    /// Every `HYP_GHOST_*` reference: `(key, line, placeholder)`.
    refs: Vec<(String, usize, String)>,
}

/// Checks the auto-loaded file, `.env.local` and every `.env.<name>` variant in `dir`.
fn check_dotenv_files(data_dir: &Path, dir: &Path) -> Vec<DoctorCheck> {
    let mut names: Vec<String> = [DEFAULT_DOTENV_FILENAME, LOCAL_DOTENV_FILENAME]
        .into_iter()
        .filter(|name| dir.join(name).is_file())
        .map(str::to_owned)
        .collect();
    names.extend(variant_dotenvs(dir));

    let mut checks = Vec::new();
    let mut scanned = Vec::new();
    for name in names {
        match scan_dotenv(dir, &name) {
            Ok(file) => scanned.push(file),
            Err(message) => checks.push(dotenv_check(CheckStatus::Warn, message, None)),
        }
    }

    let placeholders: HashSet<String> = scanned
        .iter()
        .flat_map(|file| file.refs.iter().map(|(_, _, ph)| ph.clone()))
        .collect();
    let failures = lookup_failures_with_timeout(data_dir, placeholders);

    for file in scanned {
        let before = checks.len();
        let label = format!("./{}", file.name);
        if !file.exposed.is_empty() {
            let count = file.exposed.len();
            let fix = if auto_dotenv(dir) == Some(file.name.as_str()) {
                "hyp env ghost".to_owned()
            } else {
                format!("hyp env ghost {}", file.name)
            };
            checks.push(dotenv_check(
                CheckStatus::Warn,
                format!(
                    "{label} contains {count} plaintext secret{} not yet ghosted: {}",
                    plural(count),
                    list_variables(&file.exposed)
                ),
                Some(fix),
            ));
        }
        match &failures {
            Ok(failures) => {
                let problems: Vec<VarProblem> = file
                    .refs
                    .iter()
                    .filter_map(|(key, line, placeholder)| {
                        Some(VarProblem {
                            key: key.clone(),
                            source: Some(SourceLine {
                                file: PathBuf::from(&file.name),
                                line: *line,
                            }),
                            placeholder: placeholder.clone(),
                            failure: failures.get(placeholder)?.clone(),
                        })
                    })
                    .collect();
                checks.extend(vault_problem_checks(&label, &problems));
            }
            Err(reason) if !file.refs.is_empty() => checks.push(dotenv_check(
                CheckStatus::Warn,
                format!("{label}: could not check its HYP_GHOST_* keys: {reason}"),
                None,
            )),
            Err(_) => {}
        }
        if checks.len() == before {
            checks.push(dotenv_check(
                CheckStatus::Ok,
                format!("{label} has no exposed secrets or missing vault keys"),
                None,
            ));
        }
    }
    checks
}

fn scan_dotenv(dir: &Path, name: &str) -> Result<ScannedDotenv, String> {
    let raw = read_bounded_zeroizing_string(&dir.join(name), MAX_DOTENV_READ_BYTES)
        .map_err(|err| format!("could not read ./{name}: {err}"))?;
    let entries = parse_dotenv_entries(&raw).map_err(|err| {
        format!(
            "could not parse ./{name}: {}",
            describe_parse_error(Path::new(name), &err)
        )
    })?;
    let mut file = ScannedDotenv {
        name: name.to_owned(),
        exposed: Vec::new(),
        refs: Vec::new(),
    };
    for entry in entries {
        let value = entry.value.expose().trim();
        if let Some(placeholder) = ghost_reference(value) {
            file.refs.push((entry.key, entry.line, placeholder));
        } else if !value.is_empty() && classify(&entry.key, value).is_secret() {
            file.exposed
                .push(format!("{} ({name}:{})", entry.key, entry.line));
        }
    }
    Ok(file)
}

/// Why each of `placeholders` will not resolve (resolvable ones are absent). Values are read
/// and dropped on a helper thread so a hung keyring cannot stall doctor.
fn lookup_failures_with_timeout(
    data_dir: &Path,
    placeholders: HashSet<String>,
) -> Result<HashMap<String, LookupFailure>, String> {
    if placeholders.is_empty() {
        return Ok(HashMap::new());
    }
    let dir = data_dir.to_path_buf();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let result = open_vault_readonly(&dir)
            .map(|vault| {
                placeholders
                    .into_iter()
                    .filter_map(|ph| {
                        let failure = lookup_failure(vault.as_ref(), &ph)?;
                        Some((ph, failure))
                    })
                    .collect::<HashMap<_, _>>()
            })
            .map_err(|err| format!("{err:#}"));
        let _ = tx.send(result);
    });
    rx.recv_timeout(VAULT_LOOKUP_TIMEOUT).unwrap_or_else(|_| {
        Err("vault/keyring lookup timed out (try setting HYPERION_NO_KEYRING=1)".to_owned())
    })
}

/// One check per kind of failure in `label`, naming each variable and its line.
fn vault_problem_checks(label: &str, problems: &[VarProblem]) -> Vec<DoctorCheck> {
    let group = |matches: fn(&LookupFailure) -> bool| -> Vec<&VarProblem> {
        problems.iter().filter(|p| matches(&p.failure)).collect()
    };
    let list = |group: &[&VarProblem]| {
        let rows: Vec<String> = group
            .iter()
            .map(|p| {
                let at = p
                    .source
                    .as_ref()
                    .map(|source| format!(" ({source})"))
                    .unwrap_or_default();
                format!("{}{at} → {}", p.key, term::ghost_name(&p.placeholder))
            })
            .collect();
        list_variables(&rows)
    };

    let mut checks = Vec::new();
    let missing = group(|f| matches!(f, LookupFailure::Missing));
    if let Some(first) = missing.first() {
        checks.push(dotenv_check(
            CheckStatus::Warn,
            format!(
                "{label} references {} HYP_GHOST_* key{} missing from the vault: {}",
                missing.len(),
                plural(missing.len()),
                list(&missing)
            ),
            Some(first.remedy()),
        ));
    }
    let expired = group(|f| matches!(f, LookupFailure::Expired));
    if let Some(first) = expired.first() {
        checks.push(dotenv_check(
            CheckStatus::Warn,
            format!(
                "{label} references {} expired secret{}: {}",
                expired.len(),
                plural(expired.len()),
                list(&expired)
            ),
            Some(first.remedy()),
        ));
    }
    let unreadable = group(|f| matches!(f, LookupFailure::Unreadable(_)));
    if let Some(first) = unreadable.first() {
        checks.push(dotenv_check(
            CheckStatus::Warn,
            format!("{label}: vault lookup failed: {first}"),
            None,
        ));
    }
    checks
}

/// Leased secrets past their TTL, whether or not an env file here refers to them.
fn check_expired_secrets(data_dir: &Path) -> Option<DoctorCheck> {
    let store = SecretExpiryStore::new(data_dir.join(SECRET_EXPIRIES_FILENAME));
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(i64::MAX);
    let (message, remediation) = match store.load() {
        Ok(expiries) => {
            let expired: Vec<String> = expiries
                .iter()
                .filter(|(_, at_ms)| is_secret_expired(**at_ms, now_ms))
                .map(|(placeholder, _)| term::ghost_name(placeholder).to_owned())
                .collect();
            if expired.is_empty() {
                return None;
            }
            (
                format!(
                    "{} leased secret{} expired: {}",
                    expired.len(),
                    plural(expired.len()),
                    list_variables(&expired)
                ),
                Some("hyp env import <file.hyp-lease>".to_owned()),
            )
        }
        Err(err) => (
            format!("could not read secret expiry metadata: {err}"),
            None,
        ),
    };
    Some(DoctorCheck {
        id: "secret_expiry".to_owned(),
        status: CheckStatus::Warn,
        message,
        remediation,
    })
}

fn dotenv_check(status: CheckStatus, message: String, remediation: Option<String>) -> DoctorCheck {
    DoctorCheck {
        id: "dotenv".to_owned(),
        status,
        message,
        remediation,
    }
}

fn plural(count: usize) -> &'static str {
    if count == 1 { "" } else { "s" }
}

fn list_variables(rows: &[String]) -> String {
    let shown = rows.len().min(MAX_LISTED_VARIABLES);
    let mut text = rows[..shown].join(", ");
    if rows.len() > shown {
        text.push_str(&format!(" +{} more", rows.len() - shown));
    }
    text
}

fn summarize_doctor_report(checks: Vec<DoctorCheck>, fixes_applied: Vec<String>) -> DoctorReport {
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
        fixes_applied,
        summary: DoctorSummary { ok, warn, fail },
        checks,
    }
}

fn check_proxy_and_tls_env() -> DoctorCheck {
    let mut issues = Vec::new();
    for var in ["ALL_PROXY", "all_proxy"] {
        if std::env::var_os(var).is_some_and(|v| !v.is_empty()) {
            issues.push(format!(
                "{var} is set (stripped on hyp run, may interfere with manual proxy usage)"
            ));
        }
    }
    for var in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"] {
        if std::env::var_os(var).is_some_and(|v| !v.is_empty()) {
            issues.push(format!("pre-existing {var} in shell"));
        }
    }
    if std::env::var("NODE_TLS_REJECT_UNAUTHORIZED")
        .ok()
        .as_deref()
        == Some("0")
    {
        issues.push("NODE_TLS_REJECT_UNAUTHORIZED=0 disables TLS verification".to_owned());
    }
    if std::env::var("GIT_SSL_NO_VERIFY").ok().as_deref() == Some("1")
        || std::env::var("GIT_SSL_NO_VERIFY")
            .ok()
            .is_some_and(|v| v.eq_ignore_ascii_case("true"))
    {
        issues.push("GIT_SSL_NO_VERIFY disables git TLS verification".to_owned());
    }
    if let Some(git_bin) = find_on_path("git")
        && let Ok(out) = std::process::Command::new(git_bin)
            .args(["config", "--get", "http.proxy"])
            .output()
        && out.status.success()
        && !String::from_utf8_lossy(&out.stdout).trim().is_empty()
    {
        issues
            .push("git config http.proxy is set (can bypass or conflict with Hyperion)".to_owned());
    }

    if issues.is_empty() {
        DoctorCheck {
            id: "proxy_env".to_owned(),
            status: CheckStatus::Ok,
            message: "no conflicting proxy/TLS env vars or git http.proxy detected".to_owned(),
            remediation: None,
        }
    } else {
        DoctorCheck {
            id: "proxy_env".to_owned(),
            status: CheckStatus::Warn,
            message: issues.join("; "),
            remediation: Some(
                "unset conflicting proxy/TLS variables or check `git config --list`".to_owned(),
            ),
        }
    }
}

fn check_default_ports() -> DoctorCheck {
    let mut busy = Vec::new();
    for (label, addr) in [
        ("proxy", DEFAULT_PROXY_ADDR),
        ("control", DEFAULT_CONTROL_ADDR),
    ] {
        if StdTcpListener::bind(addr).is_err() {
            busy.push(format!("{label} ({addr})"));
        }
    }
    if busy.is_empty() {
        DoctorCheck {
            id: "ports".to_owned(),
            status: CheckStatus::Ok,
            message: format!(
                "default ports available ({DEFAULT_PROXY_ADDR}, {DEFAULT_CONTROL_ADDR})"
            ),
            remediation: None,
        }
    } else {
        DoctorCheck {
            id: "ports".to_owned(),
            status: CheckStatus::Warn,
            message: format!(
                "already in use: {} (a Hyperion daemon may already be running)",
                busy.join(", ")
            ),
            remediation: Some(
                "pass --listen / --control-addr if running a second instance".to_owned(),
            ),
        }
    }
}

fn check_approval_surface(has_notification_sink: bool) -> DoctorCheck {
    let ctx = SurfaceContext::detect(false, false);
    let resolved = resolve_surface(ApprovalSurface::Auto, &ctx);
    let surface_name = resolved.as_str();
    if resolved == ResolvedSurface::None && !has_notification_sink {
        DoctorCheck {
            id: "surface".to_owned(),
            status: CheckStatus::Warn,
            message: "headless environment with no popup surface or Slack/webhook configured".to_owned(),
            remediation: Some(
                "run inside an interactive terminal, use `--tunnel`, or configure [notifications] in hyperion.toml"
                    .to_owned(),
            ),
        }
    } else {
        let extra = if has_notification_sink {
            " + notifications"
        } else {
            ""
        };
        DoctorCheck {
            id: "surface".to_owned(),
            status: CheckStatus::Ok,
            message: format!("approval surface ready ({surface_name}{extra})"),
            remediation: None,
        }
    }
}

fn check_docker_integration() -> DoctorCheck {
    let Some(path) = find_on_path("docker") else {
        return DoctorCheck {
            id: "docker".to_owned(),
            status: CheckStatus::Warn,
            message: "docker CLI not found (optional; needed only for `hyp docker run`)".to_owned(),
            remediation: None,
        };
    };

    #[cfg(unix)]
    {
        use std::os::unix::net::UnixStream;

        let sock_path = std::env::var("DOCKER_HOST")
            .ok()
            .and_then(|h| h.strip_prefix("unix://").map(PathBuf::from))
            .unwrap_or_else(|| PathBuf::from("/var/run/docker.sock"));
        if UnixStream::connect(&sock_path).is_ok() {
            DoctorCheck {
                id: "docker".to_owned(),
                status: CheckStatus::Ok,
                message: format!(
                    "docker CLI & daemon socket reachable ({})",
                    sock_path.display()
                ),
                remediation: None,
            }
        } else {
            DoctorCheck {
                id: "docker".to_owned(),
                status: CheckStatus::Warn,
                message: format!(
                    "docker CLI found ({}), but daemon socket {} is not reachable",
                    path.display(),
                    sock_path.display()
                ),
                remediation: Some(
                    "start Docker daemon or add your user to the `docker` group".to_owned(),
                ),
            }
        }
    }

    #[cfg(not(unix))]
    {
        DoctorCheck {
            id: "docker".to_owned(),
            status: CheckStatus::Ok,
            message: format!("docker CLI available ({})", path.display()),
            remediation: None,
        }
    }
}

pub async fn cmd_doctor(data_dir: &Path, args: DoctorArgs) -> Result<ExitCode> {
    let fixes_applied = if args.fix {
        crate::doctor_deep::apply_safe_fixes(data_dir)
    } else {
        Vec::new()
    };

    let cwd = std::env::current_dir().ok();
    let mut report = run_doctor(data_dir, cwd.as_deref());
    report.fixes_applied = fixes_applied;

    if args.deep {
        let deep_checks = crate::doctor_deep::run_deep_loopback_probes(data_dir).await;
        let mut all_checks = report.checks;
        all_checks.extend(deep_checks);
        report = summarize_doctor_report(all_checks, report.fixes_applied);
    }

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

    if !report.fixes_applied.is_empty() {
        for action in &report.fixes_applied {
            anstream::println!("  {} {}", paint(GHOST, "fixed:"), action);
        }
        anstream::println!("{}", term::rule());
    }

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

fn binaries_have_same_version(a: &Path, b: &Path) -> bool {
    let read_ver = |bin: &Path| -> Option<String> {
        let out = std::process::Command::new(bin)
            .arg("--version")
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let text = String::from_utf8(out.stdout).ok()?;
        let trimmed = text.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    };
    matches!((read_ver(a), read_ver(b)), (Some(va), Some(vb)) if va == vb)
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
