use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anstyle::Style;
use anyhow::{Context, Result, bail};
use hyperion_core::ledger::AuditEntry;
use hyperion_core::{
    AuditEvent, AuditLedger, CapabilityTokenService, EscalationStatus, GHOST_PLACEHOLDER_PREFIX,
    NOTIFY_SIGNING_SECRET_KEY, PROXY_ENV_VARS, PgDsn, PolicyAction, SecretValue, SecretVault,
    VaultError, build_ghost_postgres_session_dsn, ghost_pg_user_for, is_valid_placeholder,
    parse_postgres_dsn, pg_client_options, rewrite_ghost_pg_dsns, unsupported_pg_option,
};
use hyperion_proxy::{
    CidrNet, ControlState, DEFAULT_CA_CACHE_SIZE, EscalationCoordinator, EscalationNotifier,
    HyperionProxyHandler, LEASE_AUDIT_RULE_ID, LocalCa, PgProxyConfig, PgProxyHandle, ProxyShared,
    generate_operator_token, local_router, relay_router, start_pg_proxy, start_proxy,
};
use rand::RngCore;
use rand::rngs::OsRng;
use tokio::net::TcpListener;
use tokio::process::Command as TokioCommand;
use tokio::sync::broadcast;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::adapter::{detect_harnesses, install_adapter_config, render_adapter_config};
use crate::cli::{
    AdapterArgs, AdapterCommand, AdapterInstallArgs, AdapterShowArgs, AuditArgs, Cli, Command,
    InitArgs, McpArgs, McpCommand, NotifyArgs, NotifyCommand, PromptArgs, RunArgs, SecretArgs,
    SecretCommand, SecretRmArgs, SecretSetArgs, ShellCommand, SystemCommand, UpArgs,
};
use crate::dotenv::{LookupFailure, VarProblem, lookup_failure};
use crate::env_cmd::cmd_env;
use crate::lease_cmd::{DEFAULT_SESSION_LEASE_TTL, SessionLease, cmd_lease};
use crate::mcp::run_stdio_mcp_server;
use crate::popup::{ResolvedSurface, SurfaceContext, resolve_surface};
use crate::prompt::run_prompt_standalone;
use crate::pty::{PtyRunConfig, run_child_in_pty};
use crate::reveal::{confirm_reveal, controlling_terminal};
use crate::storage::{
    AUDIT_DB_FILENAME, CONFIG_FILENAME, EnvSources, LoadedEnvVault, PlainPolicy,
    STARTER_CONFIG_TOML, acquire_daemon_liveness_lock, acquire_daemon_lock, control_lock_path,
    ensure_data_dir, load_env_file_vault_with_auto, normalize_secret_name, open_vault,
    parse_secret_binding, resolve_data_dir, write_control_token,
};
use crate::term::{self, ACCENT, BOLD, Cell, DIM, ERR, GHOST, Hint, LINK, OK, WARN, paint};
use crate::tunnel::{DEFAULT_TUNNEL_STARTUP_TIMEOUT, TunnelHandle};
use crate::ui::ui_static_router;

/// Loopback entries always included in `NO_PROXY` / `no_proxy` so local dev servers
/// and Hyperion's own control plane never loop back through the MITM proxy.
const LOOPBACK_NO_PROXY_ENTRIES: [&str; 3] = ["localhost", "127.0.0.1", "::1"];
/// How long the control plane and relay may drain after a failed tunnel start before the
/// server task is aborted (an unfinished approval request must not hold startup open).
const TUNNEL_FAILURE_DRAIN_TIMEOUT: Duration = Duration::from_secs(3);

/// Environment variables injected into child processes to bypass the proxy for loopback targets.
pub const NO_PROXY_ENV_VARS: [&str; 2] = ["NO_PROXY", "no_proxy"];

/// CA bundle environment variables that REPLACE a runtime's trust store — pointed at the
/// combined `ca-bundle.pem` (OS native roots + Mozilla webpki roots + Hyperion CA) so
/// `NO_PROXY` and non-proxied HTTPS connections keep working.
pub const REPLACEMENT_CA_BUNDLE_ENV_VARS: [&str; 6] = [
    "SSL_CERT_FILE",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "AWS_CA_BUNDLE",
    "PIP_CERT",
    "GIT_SSL_CAINFO",
];

/// CA certificate environment variables that APPEND to a runtime's built-in trust store —
/// pointed at Hyperion's standalone `ca.pem`.
pub const ADDITIVE_CA_CERT_ENV_VARS: [&str; 2] = ["NODE_EXTRA_CA_CERTS", "DENO_CERT"];

/// Node.js 22+ `fetch()` (`undici`) requires `NODE_USE_ENV_PROXY=1` to honor `HTTPS_PROXY`.
pub const NODE_USE_ENV_PROXY_ENV: &str = "NODE_USE_ENV_PROXY";

/// Environment variables removed from spawned child processes to prevent proxy bypasses
/// (`ALL_PROXY` / `all_proxy`) or control-plane token leakage.
pub const STRIPPED_CHILD_ENV_VARS: [&str; 3] = ["ALL_PROXY", "all_proxy", "HYPERION_CONTROL_TOKEN"];

/// Additional runtime CA bundle environment variables (retained for compatibility).
pub const EXTRA_CA_BUNDLE_ENV_VARS: [&str; 4] =
    ["DENO_CERT", "AWS_CA_BUNDLE", "PIP_CERT", "GIT_SSL_CAINFO"];

/// Merges Hyperion's required loopback bypass entries (`localhost`, `127.0.0.1`, `::1`)
/// with any existing comma-separated `NO_PROXY` entries from the caller's environment.
///
/// Entries are trimmed, empty segments are discarded, and duplicates are removed
/// case-insensitively while preserving the order of first appearance.
pub fn merge_no_proxy(existing: Option<&str>) -> String {
    let mut entries: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    for required in LOOPBACK_NO_PROXY_ENTRIES {
        if seen.insert(required.to_ascii_lowercase()) {
            entries.push(required.to_owned());
        }
    }

    if let Some(raw) = existing {
        for part in raw.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            if seen.insert(trimmed.to_ascii_lowercase()) {
                entries.push(trimmed.to_owned());
            }
        }
    }

    entries.join(",")
}

fn current_no_proxy_env() -> Option<String> {
    let upper = std::env::var("NO_PROXY").ok();
    let lower = std::env::var("no_proxy").ok();
    match (upper, lower) {
        (Some(u), Some(l)) => Some(format!("{u},{l}")),
        (Some(u), None) => Some(u),
        (None, Some(l)) => Some(l),
        (None, None) => None,
    }
}

/// Dispatches a parsed CLI invocation and returns the process exit code.
pub async fn run_cli(cli: Cli) -> Result<ExitCode> {
    let data_dir = resolve_data_dir(cli.dir)?;

    match cli.command {
        Command::Init(args)
        | Command::System {
            command: SystemCommand::Init(args),
        } => {
            cmd_init(&data_dir, args)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Secret(args) => {
            cmd_secret(&data_dir, args)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Env(args) => {
            cmd_env(&data_dir, args).await?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Notify(args) => {
            cmd_notify(&data_dir, args)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Up(args) if args.gateway => {
            crate::gateway_cmd::cmd_gateway(&data_dir, args.into(), cli.verbose).await?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Up(args) => {
            cmd_up(&data_dir, args, cli.verbose).await?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Run(args) => cmd_run(&data_dir, args, cli.verbose).await,
        Command::Audit(args) => {
            cmd_audit(&data_dir, args)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Lease(args) => cmd_lease(&data_dir, args).await,
        Command::Policy(args)
        | Command::System {
            command: SystemCommand::Policy(args),
        } => {
            crate::policy_cmd::cmd_policy(&data_dir, args)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Gateway(args) => {
            crate::gateway_cmd::cmd_gateway(&data_dir, args, cli.verbose).await?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Docker(args) => crate::docker_cmd::cmd_docker(&data_dir, args, cli.verbose).await,
        Command::Mcp(args) => {
            cmd_mcp(&data_dir, args).await?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Adapter(args) => {
            cmd_adapter(args)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Prompt(args) => cmd_prompt(args).await,
        Command::Status(args)
        | Command::System {
            command: SystemCommand::Status(args),
        } => {
            crate::ux_cmd::cmd_status(&data_dir, args)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Doctor(args) => crate::ux_cmd::cmd_doctor(&data_dir, args).await,
        Command::Version(args) => {
            crate::ux_cmd::cmd_version(args)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Update(args)
        | Command::System {
            command: SystemCommand::Update(args),
        } => {
            crate::update_cmd::cmd_update(args).await?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Uninstall(args)
        | Command::System {
            command: SystemCommand::Uninstall(args),
        } => {
            crate::uninstall_cmd::cmd_uninstall(&data_dir, args)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Completion(args)
        | Command::Shell {
            command: ShellCommand::Completion(args),
        } => {
            crate::ux_cmd::cmd_completion(args)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Hook(args)
        | Command::Shell {
            command: ShellCommand::Hook(args),
        } => {
            crate::hook_cmd::run_hook(args.shell)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Shell {
            command: ShellCommand::Init(args),
        } => {
            crate::ux_cmd::cmd_shell_init(args)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::External(cmd) => {
            if cmd.is_empty() {
                bail!("missing command to execute");
            }
            let default_addr: SocketAddr = "127.0.0.1:0".parse()?;
            let args = RunArgs {
                push: false,
                config: None,
                presets: Vec::new(),
                no_default_preset: false,
                env_files: Vec::new(),
                no_env_file: std::env::var("HYPERION_NO_ENV_FILE")
                    .ok()
                    .as_deref()
                    .is_some_and(|v| {
                        matches!(
                            v.trim().to_ascii_lowercase().as_str(),
                            "1" | "true" | "yes" | "on"
                        )
                    }),
                secrets: Vec::new(),
                proxy_addr: default_addr,
                control_addr: default_addr,
                relay_addr: None,
                public_url: None,
                tunnel: false,
                notify_desktop: false,
                sandbox_agent: false,
                no_pty: false,
                ssh_agent: false,
                aws: false,
                lease_scopes: Vec::new(),
                lease_ttl: None,
                surface: std::env::var("HYPERION_SURFACE")
                    .ok()
                    .and_then(|v| clap::ValueEnum::from_str(&v, true).ok())
                    .unwrap_or(crate::popup::ApprovalSurface::Auto),
                no_popup: std::env::var("HYPERION_NO_POPUP")
                    .ok()
                    .as_deref()
                    .is_some_and(|v| {
                        matches!(
                            v.trim().to_ascii_lowercase().as_str(),
                            "1" | "true" | "yes" | "on"
                        )
                    }),
                strict: false,
                no_sandbox: false,
                cmd,
            };
            cmd_run(&data_dir, args, cli.verbose).await
        }
    }
}

async fn cmd_prompt(args: PromptArgs) -> Result<ExitCode> {
    run_prompt_standalone(&args.escalation_id, &args.url, args.token_file.as_deref()).await?;
    Ok(ExitCode::SUCCESS)
}

pub(crate) struct InitOutcome {
    ca: LocalCa,
    config_path: PathBuf,
    config_written: bool,
    db_path: PathBuf,
}

pub(crate) fn ensure_initialized(data_dir: &Path, overwrite_config: bool) -> Result<InitOutcome> {
    ensure_data_dir(data_dir)?;

    let ca = LocalCa::load_or_generate(data_dir)
        .with_context(|| format!("failed to initialize local CA in {}", data_dir.display()))?;

    let config_path = data_dir.join(CONFIG_FILENAME);
    let config_written = if !config_path.exists() || overwrite_config {
        fs::write(&config_path, STARTER_CONFIG_TOML)
            .with_context(|| format!("failed to write {}", config_path.display()))?;
        true
    } else {
        false
    };

    let db_path = data_dir.join(AUDIT_DB_FILENAME);
    let _ledger = AuditLedger::open(&db_path)
        .with_context(|| format!("failed to initialize audit ledger at {}", db_path.display()))?;

    Ok(InitOutcome {
        ca,
        config_path,
        config_written,
        db_path,
    })
}

fn cmd_init(data_dir: &Path, args: InitArgs) -> Result<()> {
    let InitOutcome {
        ca,
        config_path,
        config_written,
        db_path,
    } = ensure_initialized(data_dir, args.force)?;

    let policy_note = if config_written {
        paint(DIM, "written")
    } else {
        paint(DIM, "kept existing · --force to overwrite")
    };
    anstream::println!();
    anstream::println!(
        "{}",
        term::header(&format!(
            "initialized {}",
            paint(DIM, term::tilde(data_dir))
        ))
    );
    anstream::println!();
    anstream::println!(
        "{}",
        term::success(format!(
            "{}  {}",
            paint(BOLD, format!("{:<13}", "local CA")),
            term::tilde(ca.cert_pem_path())
        ))
    );
    anstream::println!(
        "{}",
        term::success(format!(
            "{}  {}  {policy_note}",
            paint(BOLD, format!("{:<13}", "policy")),
            term::tilde(&config_path)
        ))
    );
    anstream::println!(
        "{}",
        term::success(format!(
            "{}  {}",
            paint(BOLD, format!("{:<13}", "audit ledger")),
            term::tilde(&db_path)
        ))
    );
    anstream::println!();
    anstream::println!("  {}", paint(DIM, "next"));
    anstream::println!(
        "    {}  {}  {}",
        paint(ACCENT, "1"),
        paint(BOLD, "hyp secret set OPENAI_API_KEY"),
        paint(DIM, "store a real key; agents only ever see a ghost")
    );
    anstream::println!(
        "    {}  {}  {}",
        paint(ACCENT, "2"),
        paint(BOLD, "hyp run -s OPENAI_API_KEY=OPENAI_API_KEY -- <agent>"),
        paint(DIM, "run an agent behind Hyperion")
    );
    anstream::println!(
        "    {}  {}  {}",
        paint(ACCENT, "3"),
        paint(BOLD, format!("$EDITOR {}", term::tilde(&config_path))),
        paint(DIM, "decide what gets frozen or denied")
    );
    anstream::println!();

    Ok(())
}

fn cmd_secret(data_dir: &Path, args: SecretArgs) -> Result<()> {
    match args.command {
        SecretCommand::Set(args) if args.webhook => {
            cmd_notify_set_secret(data_dir, args.from_stdin)
        }
        SecretCommand::Set(set_args) => cmd_secret_set(data_dir, set_args),
        SecretCommand::List => cmd_secret_list(data_dir),
        SecretCommand::Rm(args) if args.webhook => cmd_notify_rm_secret(data_dir),
        SecretCommand::Rm(rm_args) => cmd_secret_rm(data_dir, rm_args),
        SecretCommand::Export(args) => cmd_secret_export(data_dir, &args.name),
    }
}

fn cmd_secret_set(data_dir: &Path, args: SecretSetArgs) -> Result<()> {
    let (_name, placeholder) = normalize_secret_name(&args.name)?;
    let raw_secret =
        read_secret_value(term::ghost_name(&placeholder), args.value, args.from_stdin)?;

    let _vault_lock = crate::storage::acquire_vault_lock(data_dir)?;
    let vault = open_vault(data_dir)?;
    vault
        .set(&placeholder, SecretValue::new(raw_secret.as_str()))
        .with_context(|| format!("failed to store secret {placeholder}"))?;

    // NEVER echo or log the secret value.
    let name = term::ghost_name(&placeholder);
    anstream::println!(
        "{}",
        term::success(format!(
            "stored {}  {} {}",
            paint(BOLD, name),
            paint(DIM, "agents will only see"),
            paint(GHOST, &placeholder)
        ))
    );
    anstream::println!(
        "    {}  {}",
        paint(DIM, "use it"),
        paint(DIM, format!("hyp run -s {name}={name} -- <agent>"))
    );
    Ok(())
}

/// Reads a secret from `value`, stdin, or a hidden prompt for `label`; never echoes it.
fn read_secret_value(
    label: &str,
    value: Option<String>,
    from_stdin: bool,
) -> Result<Zeroizing<String>> {
    let raw_secret: Zeroizing<String> = if let Some(val) = value {
        Zeroizing::new(val)
    } else if from_stdin {
        read_stdin_secret(io::stdin().lock())?
    } else {
        // Before the prompt, so nobody types a secret into a terminal that would show it.
        term::ensure_hidden_input()?;
        anstream::eprint!(
            "  {} {} {} ",
            paint(ACCENT, "?"),
            paint(BOLD, format!("value for {label}")),
            paint(DIM, "(input hidden)")
        );
        io::stderr().flush().ok();
        let mut line =
            term::read_hidden_line().context("failed to read secret value from stdin")?;
        trim_trailing_newlines_in_place(&mut line);
        line
    };

    if raw_secret.is_empty() {
        return Err(Hint::new(
            format!("secret value for {label} cannot be empty"),
            "paste the real key at the prompt, or pipe it in with --from-stdin",
        )
        .into());
    }
    Ok(raw_secret)
}

fn read_stdin_secret(stdin: impl Read) -> Result<Zeroizing<String>> {
    const MAX_STDIN_SECRET_BYTES: usize = 64 * 1024;

    let mut raw = Zeroizing::new(Vec::new());
    stdin
        .take(MAX_STDIN_SECRET_BYTES as u64 + 1)
        .read_to_end(&mut raw)
        .context("failed to read secret value from stdin")?;
    if raw.len() > MAX_STDIN_SECRET_BYTES {
        bail!("secret value from stdin exceeds the 64 KiB limit");
    }
    let content =
        std::str::from_utf8(&raw).context("secret value from stdin is not valid UTF-8")?;
    let mut secret = Zeroizing::new(content.to_owned());
    trim_trailing_newlines_in_place(&mut secret);
    Ok(secret)
}

fn cmd_secret_list(data_dir: &Path) -> Result<()> {
    let vault = open_vault(data_dir)?;
    let mut keys = vault.list().context("failed to list secrets from vault")?;
    // The signing secret is managed separately with `hyp secret set --webhook`.
    keys.retain(|key| is_valid_placeholder(key));

    if keys.is_empty() {
        anstream::println!(
            "  {}  {}",
            paint(DIM, "no secrets stored yet"),
            paint(DIM, "→ hyp secret set <NAME>")
        );
        return Ok(());
    }

    let width = keys
        .iter()
        .map(|k| term::ghost_name(k).chars().count())
        .max()
        .unwrap_or(4)
        .max(4);
    anstream::println!(
        "  {}  {}",
        paint(DIM, format!("{:<width$}", "NAME")),
        paint(DIM, "AGENTS SEE")
    );
    for placeholder in &keys {
        let short_name = placeholder
            .strip_prefix(GHOST_PLACEHOLDER_PREFIX)
            .unwrap_or(placeholder);
        anstream::println!(
            "  {}  {}",
            paint(BOLD, format!("{short_name:<width$}")),
            paint(GHOST, placeholder)
        );
    }
    Ok(())
}

fn cmd_secret_rm(data_dir: &Path, args: SecretRmArgs) -> Result<()> {
    let (_name, placeholder) = normalize_secret_name(&args.name)?;
    let _vault_lock = crate::storage::acquire_vault_lock(data_dir)?;
    let vault = open_vault(data_dir)?;
    let removed = vault
        .remove(&placeholder)
        .with_context(|| format!("failed to remove secret {placeholder}"))?;

    let name = term::ghost_name(&placeholder);
    if removed {
        anstream::println!(
            "{}",
            term::success(format!("removed {}", paint(BOLD, name)))
        );
        Ok(())
    } else {
        Err(Hint::new(
            format!("no secret named {name}"),
            "see what is stored with: hyp secret list",
        )
        .into())
    }
}

fn cmd_secret_export(data_dir: &Path, raw_name: &str) -> Result<()> {
    if std::env::var_os("HYPERION_ACTIVE").is_some() {
        bail!("secret export is disabled inside a Hyperion-managed session");
    }

    let (name, placeholder) = normalize_secret_name(raw_name)?;
    confirm_reveal(
        controlling_terminal,
        "secret export",
        "printed to stdout",
        &[&name],
    )?;

    // Use an unbuffered handle so stdout's line buffer cannot retain a copy of the secret.
    #[cfg(unix)]
    let stdout = std::os::fd::AsFd::as_fd(&io::stdout())
        .try_clone_to_owned()
        .map(fs::File::from);
    #[cfg(windows)]
    let stdout = std::os::windows::io::AsHandle::as_handle(&io::stdout())
        .try_clone_to_owned()
        .map(fs::File::from);
    #[cfg(not(any(unix, windows)))]
    let stdout: io::Result<fs::File> = Err(io::ErrorKind::Unsupported.into());
    let mut stdout = stdout.context("could not open an unbuffered handle to stdout")?;

    let vault = crate::storage::open_vault_readonly(data_dir)?;
    let secret = vault
        .get(&placeholder)
        .with_context(|| format!("failed to read secret {name}"))?;
    let result = stdout.write_all(secret.expose().as_bytes());
    drop(secret); // SecretValue zeroizes its buffer on drop, including on write failure.
    result.context("could not write secret to stdout")
}

fn cmd_notify(data_dir: &Path, args: NotifyArgs) -> Result<()> {
    match args.command {
        NotifyCommand::SetSecret(args) => cmd_notify_set_secret(data_dir, args.from_stdin),
        NotifyCommand::RmSecret => cmd_notify_rm_secret(data_dir),
    }
}

/// Stores the webhook signing secret under [`NOTIFY_SIGNING_SECRET_KEY`], outside the Ghost
/// namespace, so it never reaches an environment variable or an agent's request.
fn cmd_notify_set_secret(data_dir: &Path, from_stdin: bool) -> Result<()> {
    let raw_secret = read_secret_value("the webhook signing secret", None, from_stdin)?;
    let _vault_lock = crate::storage::acquire_vault_lock(data_dir)?;
    let vault = open_vault(data_dir)?;
    vault
        .set(
            NOTIFY_SIGNING_SECRET_KEY,
            SecretValue::new(raw_secret.as_str()),
        )
        .context("failed to store the webhook signing secret")?;

    // NEVER echo or log the secret value.
    anstream::println!(
        "{}",
        term::success(format!(
            "stored the webhook signing secret  {}",
            paint(
                DIM,
                "webhooks are signed with it (X-Hyperion-Signature-256)"
            )
        ))
    );
    Ok(())
}

fn cmd_notify_rm_secret(data_dir: &Path) -> Result<()> {
    let _vault_lock = crate::storage::acquire_vault_lock(data_dir)?;
    let vault = open_vault(data_dir)?;
    let removed = vault
        .remove(NOTIFY_SIGNING_SECRET_KEY)
        .context("failed to remove the webhook signing secret")?;
    if removed {
        anstream::println!("{}", term::success("removed the webhook signing secret"));
        Ok(())
    } else {
        Err(Hint::new(
            "no webhook signing secret is stored",
            "store one with: hyp secret set --webhook",
        )
        .into())
    }
}

/// Reads the webhook signing secret from the vault. Fails closed: a configured webhook is never
/// sent unsigned.
fn load_notify_signing_secret(vault: &dyn SecretVault) -> Result<SecretValue> {
    match vault.get(NOTIFY_SIGNING_SECRET_KEY) {
        Ok(secret) if !secret.is_empty() => Ok(secret),
        Ok(_) | Err(VaultError::NotFound(_)) => Err(Hint::new(
            "notifications.webhook_url is set but no webhook signing secret is stored",
            "store one with: hyp secret set --webhook",
        )
        .into()),
        Err(err) => Err(err).context("failed to read the webhook signing secret from the vault"),
    }
}

pub(crate) struct RunningDaemon {
    /// Ghost AWS credentials for the child when the AWS broker runs.
    pub(crate) aws_ghost: Option<hyperion_proxy::AwsGhostCredentials>,
    pub(crate) proxy_addr: SocketAddr,
    pub(crate) control_addr: SocketAddr,
    relay_addr: Option<SocketAddr>,
    tunnel: Option<TunnelHandle>,
    pub(crate) ca_cert_path: PathBuf,
    pub(crate) ca_bundle_path: PathBuf,
    shared: Arc<ProxyShared>,
    shutdown_tx: broadcast::Sender<()>,
    /// Sticky shutdown signal for cancelling in-flight control/relay requests without racing.
    shutdown_watch_tx: tokio::sync::watch::Sender<bool>,
    /// Control plane and relay.
    server_task: JoinHandle<Result<()>>,
    /// MITM proxy (or gateway data plane), spawned after the notifier.
    proxy_task: JoinHandle<Result<()>>,
    /// One Ghost Postgres listener per granted DSN: (placeholder, ghost user, handle).
    pg_proxies: Vec<(String, String, PgProxyHandle)>,
    /// v0.4: policy snapshot used to start the per-run ssh-agent proxy.
    pub(crate) policy_engine: Arc<hyperion_core::PolicyEngine>,
    session_pg_token: Option<Zeroizing<String>>,
    /// Ghost Redis listeners (v0.4), one per granted DSN.
    redis_ghosts: crate::redis_ghost::RedisGhosts,
    notifier_task: Option<JoinHandle<()>>,
    feed: term::Feed,
    policy: PolicyInfo,
    surface: ResolvedSurface,
    control_state: ControlState,
    /// Removed on shutdown so stale credentials do not accumulate.
    /// `None` for ephemeral `hyp run` / `hyp docker run` sessions so children cannot read it.
    control_token_path: Option<PathBuf>,
    /// Exclusive liveness lock (`control-<port>.lock`), held for the daemon's lifetime.
    daemon_lock: std::fs::File,
    /// Shared data-dir liveness lock (`daemon.lock`), held from before CA load until exit.
    daemon_ca_lock: std::fs::File,
    daemon_lock_path: PathBuf,
}

/// What the banner says about the active policy.
struct PolicyInfo {
    path: Option<PathBuf>,
    rule_count: usize,
    unmatched: PolicyAction,
    presets: Vec<String>,
    default_preset_auto_applied: bool,
}

fn dashboard_runtime_dir() -> Result<PathBuf> {
    let dir =
        if let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR").filter(|dir| !dir.is_empty()) {
            let runtime = PathBuf::from(runtime);
            check_private_runtime_dir(&runtime)?;
            runtime.join("hyperion")
        } else {
            let home = resolve_data_dir(None)?;
            create_private_runtime_dir(&home)?;
            home.join("run")
        };
    create_private_runtime_dir(&dir)?;
    Ok(dir)
}

pub(crate) fn create_private_runtime_dir(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match builder.create(path) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
        Err(err) => return Err(err),
    }
    check_private_runtime_dir(path)
}

fn check_private_runtime_dir(path: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    let private = path.is_absolute() && metadata.is_dir();
    #[cfg(unix)]
    let private = {
        use std::os::unix::fs::MetadataExt;
        private
            && metadata.uid() == rustix::process::getuid().as_raw()
            && metadata.mode() & 0o777 == 0o700
    };
    if !private {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "runtime directory is not private",
        ));
    }
    Ok(())
}

pub(crate) fn write_browser_handoff(
    dir: &Path,
    prefix: &str,
    url: &str,
) -> io::Result<tempfile::NamedTempFile> {
    // The approval base URL can be configured. Quote it for JS and prevent </script> injection.
    let target = serde_json::to_string(url)?.replace('<', r"\u003c");
    let mut file = tempfile::Builder::new()
        .prefix(prefix)
        .suffix(".html")
        .tempfile_in(dir)?;
    write!(
        file,
        r#"<!doctype html><meta name="referrer" content="no-referrer"><title>Hyperion</title><script>location.replace({target})</script>"#
    )?;
    file.flush()?;
    Ok(file)
}

fn dashboard_launcher(path: &Path) -> TokioCommand {
    let mut launcher = if cfg!(target_os = "macos") {
        TokioCommand::new("open")
    } else if cfg!(target_os = "windows") {
        let mut command = TokioCommand::new("rundll32.exe");
        command.arg("url.dll,FileProtocolHandler");
        command
    } else {
        TokioCommand::new("xdg-open")
    };
    // Suppress opener diagnostics and pass only the private file's path.
    launcher
        .arg(path)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    launcher
}

impl RunningDaemon {
    /// The child-facing DSN for a granted Ghost Postgres placeholder: this run's listener and
    /// per-run password. `None` when no listener runs (no grants, gateway, or leased run).
    fn ghost_pg_child_dsn(&self, placeholder: &str, database: &str) -> Option<String> {
        let token = self.session_pg_token.as_ref()?;
        let (_, user, handle) = self
            .pg_proxies
            .iter()
            .find(|(ph, _, _)| ph == placeholder)?;
        Some(build_ghost_postgres_session_dsn(
            user,
            token.as_str(),
            handle.local_addr.port(),
            database,
        ))
    }

    fn tunnel_url(&self) -> Option<&str> {
        self.tunnel.as_ref().map(TunnelHandle::public_url)
    }

    pub(crate) fn dashboard_url(&self) -> String {
        format!("http://{}", self.control_addr)
    }

    pub(crate) fn open_dashboard(&self) {
        let Some(code) = self.control_state.mint_dashboard_code() else {
            return;
        };
        let opened = (|| -> Result<()> {
            let dir = dashboard_runtime_dir()?;
            let file = write_browser_handoff(
                &dir,
                "dashboard-",
                &format!("{}/#code={}", self.dashboard_url(), code.as_str()),
            )?;
            let path = file.path().to_owned();
            if !self.control_state.register_dashboard_handoff(&code, file) {
                bail!("dashboard handoff expired");
            }
            dashboard_launcher(&path).spawn()?;
            Ok(())
        })();
        if opened.is_err() {
            self.control_state.consume_dashboard_code(&code);
            anstream::eprintln!("Could not launch the dashboard browser");
        }
    }

    pub(crate) async fn wait_for_operator(&self, can_open_dashboard: bool) {
        if !can_open_dashboard {
            wait_for_shutdown_signal().await;
            return;
        }

        use crossterm::event::{Event, KeyCode, KeyEventKind, KeyModifiers, poll, read};
        let Ok(keys) = term::OperatorKeys::enter() else {
            wait_for_shutdown_signal().await;
            return;
        };
        let stop = wait_for_shutdown_signal();
        tokio::pin!(stop);

        loop {
            let key = tokio::select! {
                () = &mut stop => return,
                event = tokio::task::spawn_blocking(|| {
                    if poll(Duration::from_millis(100))? { read().map(Some) } else { Ok(None) }
                }) => event,
            };
            match key {
                Ok(Ok(Some(Event::Key(key)))) if key.kind == KeyEventKind::Press => {
                    match (key.code, key.modifiers) {
                        (KeyCode::Char('c'), KeyModifiers::CONTROL) => return,
                        (KeyCode::Char('o'), KeyModifiers::NONE) => self.open_dashboard(),
                        _ => {}
                    }
                }
                Ok(Ok(_)) => {}
                _ => {
                    drop(keys);
                    stop.await;
                    return;
                }
            }
        }
    }

    /// Stops the daemon and returns the session stats once the feed has drained.
    pub(crate) async fn shutdown(self) -> Result<hyperion_proxy::SessionStats> {
        if let Some(ref token_path) = self.control_token_path {
            let _ = std::fs::remove_file(token_path);
        }
        let _ = std::fs::remove_file(&self.daemon_lock_path);
        drop(self.daemon_lock);
        // Held until the proxy and server tasks have stopped: while any of them can still
        // forward traffic with this policy snapshot, bundle hydration must stay excluded.
        let liveness_lock = self.daemon_ca_lock;
        if let Some(tunnel) = self.tunnel {
            tunnel.shutdown().await;
        }
        for (_, _, pg_proxy) in self.pg_proxies {
            pg_proxy.shutdown().await;
        }
        self.redis_ghosts.shutdown().await;
        self.shared.coordinator.cancel_all_pending();
        let _ = self.shutdown_watch_tx.send(true);
        let _ = self.shutdown_tx.send(());
        if let Some(notifier_task) = self.notifier_task {
            let _ = notifier_task.await;
        }
        let proxy_result = self.proxy_task.await.context("MITM proxy task panicked")?;
        let server_result = self
            .server_task
            .await
            .context("daemon background task panicked")?;
        // Dropping the last coordinator handle closes the event channel, letting the feed
        // render any final audit rows (e.g. cancelled escalations) before it exits.
        let stats = self.shared.coordinator.session_stats();
        drop(self.control_state);
        drop(self.shared);
        drop(liveness_lock);
        self.feed.finish(Duration::from_millis(500)).await;
        // Read after the drain so events published during shutdown are included.
        let stats = stats
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        proxy_result.and(server_result).map(|()| stats)
    }

    pub(crate) fn print_compact_banner(
        &self,
        ghosts: &[(String, String)],
        label: Option<&str>,
        shortcut: Option<&str>,
    ) {
        let mut parts = vec!["◆ hyperion".to_owned()];
        parts.extend(label.map(str::to_owned));
        if self.policy.default_preset_auto_applied {
            parts.push("default preset".to_owned());
        } else if !self.policy.presets.is_empty() {
            parts.push(format!("preset: {}", self.policy.presets.join(", ")));
        }
        if !ghosts.is_empty() {
            let noun = if ghosts.len() == 1 { "ghost" } else { "ghosts" };
            let mut names: Vec<_> = ghosts
                .iter()
                .take(3)
                .map(|(name, _)| name.clone())
                .collect();
            if ghosts.len() > 3 {
                names.push(format!("+{} more", ghosts.len() - 3));
            }
            parts.push(format!("{} {noun} ({})", ghosts.len(), names.join(", ")));
        }
        if let Some(shortcut) = shortcut {
            parts.push(format!("{shortcut}: dashboard"));
        }
        anstream::eprintln!("{}", term::compact_banner(&parts, term::banner_width()));
    }

    /// Prints the session banner (addresses, policy, optional ghost bindings, plaintext config
    /// names from `.env`, and optional session lease).
    pub(crate) fn print_banner(
        &self,
        title: &str,
        ghosts: &[(String, String)],
        config_env: &[(String, SecretValue)],
        auto_env_loaded: Option<&Path>,
        lease: Option<&SessionLease>,
    ) {
        let proxy = format!("http://{}", self.proxy_addr);
        self.print_banner_with(
            title,
            &[
                AddressRow::new("proxy", proxy),
                AddressRow::new("dashboard", self.dashboard_url()).style(LINK),
            ],
            ghosts,
            config_env,
            auto_env_loaded,
            lease,
        );
    }

    /// Like [`RunningDaemon::print_banner`], with caller-chosen address rows.
    pub(crate) fn print_banner_with(
        &self,
        title: &str,
        address_rows: &[AddressRow],
        ghosts: &[(String, String)],
        config_env: &[(String, SecretValue)],
        auto_env_loaded: Option<&Path>,
        lease: Option<&SessionLease>,
    ) {
        anstream::eprintln!();
        anstream::eprintln!("{}", term::header(title));
        anstream::eprintln!();
        let cols = term::banner_width();
        for row in address_rows {
            let note = row.note.as_deref();
            anstream::eprintln!(
                "{}",
                term::kv_note(row.key, &row.value, row.style, note, cols)
            );
        }
        if let Some(relay_addr) = self.relay_addr {
            anstream::eprintln!("{}", term::kv("relay", format!("http://{relay_addr}")));
        }
        if let Some(tunnel_url) = self.tunnel_url() {
            anstream::eprintln!("{}", term::kv("tunnel", paint(LINK, tunnel_url)));
        }
        anstream::eprintln!("{}", term::kv("surface", paint(DIM, self.surface.as_str())));
        let rules = match self.policy.rule_count {
            1 => "1 rule".to_owned(),
            n => format!("{n} rules"),
        };
        let unmatched = match self.policy.unmatched {
            PolicyAction::Allow => Cell::new(DIM, "unmatched → allow"),
            PolicyAction::Deny => Cell::new(WARN, "unmatched → deny"),
            PolicyAction::Freeze => Cell::new(WARN, "unmatched → freeze"),
        };
        let source = self
            .policy
            .path
            .as_ref()
            .map(|p| term::tilde(p))
            .unwrap_or_else(|| "built-in defaults".to_owned());
        let room = cols.saturating_sub(16);
        let mut cells = vec![Cell::new(
            Style::new(),
            term::middle_truncate(&source, room),
        )];
        if self.policy.default_preset_auto_applied {
            cells.push(Cell::new(Style::new(), "default preset").dotted());
        } else if !self.policy.presets.is_empty() {
            let preset_list = self.policy.presets.join(", ");
            cells.push(Cell::new(Style::new(), format!("preset: {preset_list}")).dotted());
        }
        cells.push(Cell::new(Style::new(), rules).dotted());
        cells.push(unmatched.dotted());
        anstream::eprintln!("{}", term::kv_cells("policy", &cells, cols));
        if !ghosts.is_empty() {
            let mut cells = vec![Cell::new(Style::new(), format!("{} loaded", ghosts.len()))];
            if let Some(path) = auto_env_loaded {
                let path = path.display().to_string();
                let path = term::middle_truncate(&path, room.saturating_sub(7));
                cells.push(Cell::new(Style::new(), format!("(auto {path})")).lead(" "));
            }
            let names = ghosts.iter().map(|(env_var, _)| env_var.as_str());
            cells.extend(name_preview_cells(names, GHOST));
            anstream::eprintln!("{}", term::kv_cells("ghosts", &cells, cols));
        }
        if let Some(lease) = lease {
            anstream::eprintln!("{}", term::kv_cells("lease", &lease.banner_cells(), cols));
        }
        if !config_env.is_empty() {
            // Names only: these values are non-secret config, but the banner never prints values.
            let count = format!("{} plaintext", config_env.len());
            let mut cells = vec![Cell::new(Style::new(), count)];
            let names = config_env.iter().map(|(env_var, _)| env_var.as_str());
            cells.extend(name_preview_cells(names, DIM));
            anstream::eprintln!("{}", term::kv_cells("config", &cells, cols));
        }
        anstream::eprintln!();
    }
}

/// An address or path row at the top of the verbose banner.
pub(crate) struct AddressRow {
    key: &'static str,
    value: String,
    style: Style,
    note: Option<String>,
}

impl AddressRow {
    pub(crate) fn new(key: &'static str, value: impl Into<String>) -> Self {
        Self {
            key,
            value: value.into(),
            style: Style::new(),
            note: None,
        }
    }

    pub(crate) fn style(mut self, style: Style) -> Self {
        self.style = style;
        self
    }

    pub(crate) fn note(mut self, note: impl Into<String>) -> Self {
        self.note = Some(note.into());
        self
    }
}

/// The `▸ command` line under a verbose banner, shortened to fit the terminal.
pub(crate) fn print_command_line(command: &str) {
    let command = term::middle_truncate(command, term::banner_width().saturating_sub(4));
    anstream::eprintln!("  {} {}", paint(ACCENT, "▸"), paint(BOLD, command));
}

/// The first few names for a banner row, then how many more there are.
fn name_preview_cells<'a>(
    names: impl ExactSizeIterator<Item = &'a str>,
    style: Style,
) -> Vec<Cell> {
    const MAX_PREVIEW: usize = 3;
    let total = names.len();
    let mut cells: Vec<Cell> = names
        .take(MAX_PREVIEW)
        .enumerate()
        .map(|(i, name)| {
            let cell = Cell::new(style, name);
            if i == 0 {
                cell.dotted()
            } else {
                cell.lead(", ")
            }
        })
        .collect();
    if total > MAX_PREVIEW {
        cells.push(Cell::new(DIM, format!("+{} more", total - MAX_PREVIEW)).lead(", "));
    }
    cells
}

pub(crate) struct DaemonStartParams<'a> {
    pub(crate) data_dir: &'a Path,
    pub(crate) config_path: Option<&'a Path>,
    pub(crate) presets: &'a [String],
    pub(crate) no_default_preset: bool,
    pub(crate) proxy_addr: SocketAddr,
    /// Already-bound proxy listener; when set, `proxy_addr` is ignored.
    pub(crate) proxy_listener: Option<TcpListener>,
    pub(crate) allow_cidrs: Vec<CidrNet>,
    pub(crate) control_addr: SocketAddr,
    pub(crate) relay_addr: Option<SocketAddr>,
    pub(crate) public_url: Option<&'a str>,
    pub(crate) tunnel: bool,
    pub(crate) notify_desktop: bool,
    pub(crate) surface: ResolvedSurface,
    /// Print capability links (which carry the approval token) in the live feed.
    pub(crate) verbose: bool,
    pub(crate) vault: Arc<dyn SecretVault>,
    /// Capability Lease every proxied request must satisfy (`hyp run --scope`).
    pub(crate) session_lease_id: Option<&'a str>,
    /// Run the proxy as a lease-authenticated gateway data plane (`hyp gateway`,
    /// `hyp docker run`). The control plane must then be on loopback.
    pub(crate) gateway: bool,
    /// Ghost Postgres placeholders this run's child was granted (env bindings that resolve to a
    /// Postgres DSN). Non-empty starts a per-run loopback listener scoped to exactly these.
    pub(crate) pg_grants: BTreeSet<String>,
    /// Ghost Redis placeholders this run's child was granted (env bindings resolving to a
    /// `redis://` / `rediss://` DSN). Non-empty starts one loopback listener per DSN.
    pub(crate) redis_grants: BTreeSet<String>,
    /// v0.4 AWS credential broker. `None`: not offered (no child env to inject). `Some(force)`:
    /// start it when `force` (`hyp run --aws`) or `[aws] enabled = true`.
    pub(crate) aws: Option<bool>,
}

pub(crate) struct DaemonStartOptions {
    /// Publish an audit-only credential for out-of-process MCP clients of standalone daemons.
    pub(crate) write_control_token: bool,
    /// When `true` (`hyp run --strict`), tighten `defaults.unmatched_action` from `Allow` to
    /// `Freeze` so unmatched hosts cannot silently exfiltrate data.
    pub(crate) strict_unmatched_freeze: bool,
    /// Allow individual requests to escalate Ghost Credential use on unpinned hosts.
    pub(crate) allow_push: bool,
}

pub(crate) fn has_operator_terminal() -> bool {
    let context = SurfaceContext::detect(false, false);
    io::stdin().is_terminal()
        && io::stderr().is_terminal()
        && !context.in_tmux
        && !context.inside_ade_runner
        && std::env::var_os("STY").is_none()
}

/// Filters the inherited shell environment before applying explicit child bindings.
pub(crate) fn should_strip_inherited_env_var(
    key: &std::ffi::OsStr,
    value: &std::ffi::OsStr,
    strict: bool,
) -> bool {
    let key = key.to_string_lossy();
    if key.eq_ignore_ascii_case(NOTIFY_SIGNING_SECRET_KEY) {
        return true;
    }
    if !strict {
        return false;
    }
    let name = key.as_ref();
    // These entries are replaced or removed by both launchers, regardless of their value.
    if PROXY_ENV_VARS.contains(&name)
        || NO_PROXY_ENV_VARS.contains(&name)
        || REPLACEMENT_CA_BUNDLE_ENV_VARS.contains(&name)
        || ADDITIVE_CA_CERT_ENV_VARS.contains(&name)
        || STRIPPED_CHILD_ENV_VARS.contains(&name)
        || matches!(
            name,
            NODE_USE_ENV_PROXY_ENV | "HYPERION_ACTIVE" | "SSH_AUTH_SOCK"
        )
    {
        return false;
    }
    let system_setting = matches!(
        name,
        "PATH"
            | "HOME"
            | "USER"
            | "SHELL"
            | "TERM"
            | "LANG"
            | "PWD"
            | "OLDPWD"
            | "SHLVL"
            | "TMPDIR"
            | "DISPLAY"
            | "WAYLAND_DISPLAY"
    ) || name.starts_with("LC_")
        || name.starts_with("XDG_");
    let upper = name.to_ascii_uppercase();
    // Preserve the strict launcher's existing name-based protection even for empty values.
    matches!(upper.as_str(), "DATABASE_URL" | "REDIS_URL")
        || ["_API_KEY", "_SECRET", "_TOKEN", "_PASSWORD", "_CREDENTIAL"]
            .iter()
            .any(|needle| upper.contains(needle))
        || match crate::env_cmd::classify(name, &value.to_string_lossy()) {
            // Paths and desktop session IDs can look random. Still honor credential names
            // and recognizable secret formats under locale and desktop variable prefixes.
            crate::env_cmd::Classification::Secret(crate::env_cmd::SecretSignal::HighEntropy)
                if system_setting =>
            {
                crate::env_cmd::classify(name, "").is_secret()
            }
            classification => classification.is_secret(),
        }
}

fn default_hyperion_config() -> hyperion_core::HyperionConfig {
    hyperion_core::HyperionConfig {
        version: 1,
        defaults: hyperion_core::DefaultsConfig::default(),
        rules: Vec::new(),
        secrets: std::collections::BTreeMap::new(),
        leases: hyperion_core::LeasesConfig::default(),
        notifications: None,
        ssh_agent: hyperion_core::SshAgentConfig::default(),
        git_guard: hyperion_core::GitGuardConfig::default(),
        aws: Default::default(),
    }
}

fn host_pattern_subset(inner: &str, outer: &str) -> bool {
    let norm = |p: &str| p.trim().trim_end_matches('.').to_ascii_lowercase();
    let (inner, outer) = (norm(inner), norm(outer));
    match (inner.strip_prefix("*."), outer.strip_prefix("*.")) {
        (None, _) => hyperion_core::host_matches_pattern(&inner, &outer),
        (Some(a), Some(b)) => !b.is_empty() && (a == b || a.ends_with(&format!(".{b}"))),
        (Some(_), None) => false,
    }
}

fn intersect_host_patterns(a: &[String], b: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for x in a {
        for y in b {
            let keep = if host_pattern_subset(x, y) {
                Some(x)
            } else if host_pattern_subset(y, x) {
                Some(y)
            } else {
                None
            };
            if let Some(pattern) = keep
                && !out.contains(pattern)
            {
                out.push(pattern.clone());
            }
        }
    }
    out
}

fn merge_lease_host_scopes(
    config: &mut hyperion_core::HyperionConfig,
    data_dir: &Path,
) -> Result<()> {
    let scopes =
        hyperion_core::LeaseScopeStore::new(data_dir.join(hyperion_core::LEASE_SCOPES_FILENAME))
            .load()
            .context("failed to read leased secret host scopes")?;
    for (placeholder, hosts) in scopes {
        if hosts.is_empty() {
            continue;
        }
        let explicit = config
            .secrets
            .iter_mut()
            .find(|(name, _)| hyperion_core::normalize_secret_scope_key(name) == placeholder);
        match explicit {
            Some((_, scope)) => scope.hosts = intersect_host_patterns(&hosts, &scope.hosts),
            None => {
                config.secrets.insert(
                    placeholder,
                    hyperion_core::SecretScopeConfig {
                        hosts,
                        allow_body: None,
                    },
                );
            }
        }
    }
    Ok(())
}

/// Reads and verifies an explicit `--config <path>` ONCE into an in-memory TOML snapshot.
/// Files outside `data_dir` (`~/.hyperion`) must be pinned in the policy trust store.
fn read_verified_explicit_config(config_path: &Path, data_dir: &Path) -> Result<String> {
    let canon_data = std::fs::canonicalize(data_dir).unwrap_or_else(|_| data_dir.to_path_buf());
    if let Ok(canon_cfg) = std::fs::canonicalize(config_path)
        && canon_cfg.starts_with(&canon_data)
    {
        return fs::read_to_string(&canon_cfg)
            .with_context(|| format!("failed to read policy config {}", config_path.display()));
    }
    crate::policy_cmd::read_trusted_repo_policy(config_path, data_dir)
}

/// Compiles a `LoadedPolicy` strictly from an in-memory TOML snapshot without touching disk for
/// the policy file again, applying lease host scopes, default presets, and `--strict` tightening.
fn compile_policy_from_snapshot(
    raw_toml: Option<&str>,
    loaded_path: Option<PathBuf>,
    explicit_config: bool,
    data_dir: &Path,
    preset_names: &[String],
    no_default_preset: bool,
    strict_unmatched_freeze: bool,
) -> Result<crate::storage::LoadedPolicy> {
    let mut presets = Vec::with_capacity(preset_names.len());
    for name in preset_names {
        let preset = hyperion_core::PolicyPreset::parse(name).with_context(|| {
            format!(
                "unknown --preset '{name}' (valid presets: default, stripe, github, cloud, messaging, demo)"
            )
        })?;
        presets.push(preset);
    }

    let mut base_config = match raw_toml {
        Some(raw) => hyperion_core::parse_config_toml(raw).with_context(|| {
            format!(
                "failed to parse policy config {}",
                loaded_path
                    .as_deref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "<snapshot>".to_owned())
            )
        })?,
        None => default_hyperion_config(),
    };

    merge_lease_host_scopes(&mut base_config, data_dir)?;

    if strict_unmatched_freeze && base_config.defaults.unmatched_action == PolicyAction::Allow {
        base_config.defaults.unmatched_action = PolicyAction::Freeze;
    }

    let default_preset_auto_applied = !explicit_config
        && presets.is_empty()
        && !no_default_preset
        && base_config.rules.is_empty();
    if default_preset_auto_applied {
        presets.push(hyperion_core::PolicyPreset::Default);
    }

    let engine = hyperion_core::PolicyEngine::from_config_with_presets(base_config, &presets)
        .context("failed to build policy engine")?;
    Ok(crate::storage::LoadedPolicy {
        engine,
        config_path: loaded_path,
        presets,
        default_preset_auto_applied,
    })
}

/// Loads, verifies, and compiles the daemon policy from a single in-memory snapshot so the
/// policy file is never reopened between trust verification, parsing, and `--strict` tightening.
fn load_policy_for_daemon(
    explicit_config: Option<&Path>,
    data_dir: &Path,
    preset_names: &[String],
    no_default_preset: bool,
    strict_unmatched_freeze: bool,
) -> Result<crate::storage::LoadedPolicy> {
    let (raw_toml, loaded_path) = if let Some(path) = explicit_config {
        let raw = read_verified_explicit_config(path, data_dir)?;
        (Some(raw), Some(path.to_path_buf()))
    } else if PathBuf::from(CONFIG_FILENAME).is_file() {
        let cwd_config = PathBuf::from(CONFIG_FILENAME);
        let raw = crate::policy_cmd::read_trusted_repo_policy(&cwd_config, data_dir)?;
        (Some(raw), Some(cwd_config))
    } else if data_dir.join(CONFIG_FILENAME).is_file() {
        let dir_config = data_dir.join(CONFIG_FILENAME);
        let raw = fs::read_to_string(&dir_config)
            .with_context(|| format!("failed to read policy config {}", dir_config.display()))?;
        (Some(raw), Some(dir_config))
    } else {
        (None, None)
    };

    compile_policy_from_snapshot(
        raw_toml.as_deref(),
        loaded_path,
        explicit_config.is_some(),
        data_dir,
        preset_names,
        no_default_preset,
        strict_unmatched_freeze,
    )
}

pub(crate) async fn start_daemon(params: DaemonStartParams<'_>) -> Result<RunningDaemon> {
    start_daemon_with_options(
        params,
        DaemonStartOptions {
            write_control_token: true,
            strict_unmatched_freeze: false,
            allow_push: false,
        },
    )
    .await
}

pub(crate) async fn start_daemon_with_options(
    params: DaemonStartParams<'_>,
    options: DaemonStartOptions,
) -> Result<RunningDaemon> {
    if params.tunnel && params.public_url.is_some() {
        bail!("--tunnel cannot be combined with --public-url");
    }
    // CRITICAL SECURITY INVARIANT: the gateway's data plane may face containers or the
    // network, but its control plane (approvals, audit, events) stays on host loopback.
    if !params.control_addr.ip().is_loopback() {
        bail!(
            "refusing to bind the control plane on non-loopback address {}",
            params.control_addr
        );
    }

    ensure_data_dir(params.data_dir)?;
    // Register as a live daemon for this data dir BEFORE loading the policy or the CA:
    // `doctor --fix` can never rotate the CA between our load and our registration, and
    // `env hydrate --from-bundle` (which takes this lock exclusively) can never add a leased
    // secret whose host scope our policy snapshot would miss.
    let daemon_ca_lock = acquire_daemon_liveness_lock(params.data_dir, Duration::from_secs(10))?;

    let loaded_policy = load_policy_for_daemon(
        params.config_path,
        params.data_dir,
        params.presets,
        params.no_default_preset,
        options.strict_unmatched_freeze,
    )?;
    let policy_info = PolicyInfo {
        path: loaded_policy.config_path,
        rule_count: loaded_policy.engine.rule_count(),
        unmatched: loaded_policy.engine.defaults().unmatched_action,
        presets: loaded_policy
            .presets
            .iter()
            .map(|p| p.as_str().to_owned())
            .collect(),
        default_preset_auto_applied: loaded_policy.default_preset_auto_applied,
    };
    let policy = loaded_policy.engine;
    // v0.4 force-push guard: pin `git` to an absolute path before any child can run.
    let _ = hyperion_proxy::git_guard::pin_git_binary();
    let mut notifications_cfg = policy.notifications().cloned().unwrap_or_default();
    notifications_cfg.desktop |= params.notify_desktop;
    let notify_signing_secret = if notifications_cfg.webhook_url.is_some() {
        Some(load_notify_signing_secret(params.vault.as_ref())?)
    } else {
        None
    };
    // Validate and initialize the outbound notifier (including http::Uri parsing and TLS setup)
    // BEFORE binding listeners or starting servers so a malformed URL fails closed instead of
    // silently disabling notifications.
    let notifier = notifications_cfg
        .has_any_sink()
        .then(|| EscalationNotifier::from_config(notifications_cfg, None, notify_signing_secret))
        .transpose()
        .context("failed to initialize escalation notifier")?;
    // `load_or_generate` reads the CA under `ca.lock`, so a concurrent rotation can never hand
    // us a cert and key from different generations.
    let ca = LocalCa::load_or_generate(params.data_dir)
        .with_context(|| format!("failed to load local CA in {}", params.data_dir.display()))?;
    let ca_cert_path = ca.cert_pem_path().to_path_buf();
    let ca_bundle_path = ca.bundle_pem_path().to_path_buf();

    let ledger = Arc::new(
        AuditLedger::open(params.data_dir.join(AUDIT_DB_FILENAME))
            .context("failed to open audit ledger")?,
    );

    let mut token_key = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(token_key.as_mut());
    let token_service = Arc::new(CapabilityTokenService::new(*token_key));

    let coordinator = Arc::new(EscalationCoordinator::new(
        Arc::clone(&ledger),
        token_service,
    ));

    // v0.4 AWS credential broker: fails closed (aborts the run) when the real credentials are
    // missing or malformed rather than running the child unprotected.
    let aws_broker = match params.aws {
        Some(force) if !params.gateway && (force || policy.aws().enabled) => {
            let mut cfg = policy.aws().clone();
            cfg.enabled = true;
            let broker = hyperion_proxy::AwsBroker::new(cfg, params.vault.as_ref())
                .map_err(anyhow::Error::new)
                .context(Hint::new(
                    "the AWS credential broker could not start",
                    "store the real credentials: hyp secret set AWS (value AKID:SECRET[:TOKEN])",
                ))?;
            Some(Arc::new(broker))
        }
        _ => None,
    };
    let aws_ghost = aws_broker.as_ref().map(|b| b.ghost_credentials());

    let mut shared = ProxyShared::new(
        Arc::new(policy),
        params.vault,
        Arc::clone(&coordinator),
        ledger,
    )
    .with_allow_push(options.allow_push)
    .with_allow_cidrs(params.allow_cidrs);
    if let Some(lease_id) = params.session_lease_id {
        shared = shared.with_session_lease(lease_id);
    }
    if params.gateway {
        shared = shared.with_gateway_mode();
    }
    if let Some(broker) = aws_broker {
        shared = shared.with_aws_broker(broker);
    }
    let shared = Arc::new(shared);

    let proxy_listener = match params.proxy_listener {
        Some(listener) => listener,
        None => TcpListener::bind(params.proxy_addr)
            .await
            .with_context(|| format!("failed to bind proxy listener on {}", params.proxy_addr))?,
    };
    let bound_proxy_addr = proxy_listener
        .local_addr()
        .context("failed to read bound proxy address")?;

    let control_listener = TcpListener::bind(params.control_addr)
        .await
        .with_context(|| format!("failed to bind control listener on {}", params.control_addr))?;
    let bound_control_addr = control_listener
        .local_addr()
        .context("failed to read bound control address")?;

    // CRITICAL SECURITY INVARIANT: when --tunnel is enabled, always bind the isolated
    // relay listener (defaulting to an ephemeral localhost port) so cloudflared points
    // strictly at `relay_router` and NEVER at `local_router` (/api/audit, /api/events).
    let effective_relay_addr = match (params.relay_addr, params.tunnel) {
        (Some(addr), _) => Some(addr),
        (None, true) => Some(SocketAddr::from(([127, 0, 0, 1], 0))),
        (None, false) => None,
    };

    let (relay_listener, bound_relay_addr) = match effective_relay_addr {
        Some(addr) => {
            let listener = TcpListener::bind(addr)
                .await
                .with_context(|| format!("failed to bind relay listener on {addr}"))?;
            let bound = listener
                .local_addr()
                .context("failed to read bound relay address")?;
            (Some(listener), Some(bound))
        }
        None => (None, None),
    };

    let (shutdown_tx, _) = broadcast::channel::<()>(1);
    let (shutdown_watch_tx, shutdown_watch_rx) = tokio::sync::watch::channel(false);
    let mut control_state =
        ControlState::new(Arc::clone(&coordinator)).with_allowed_port(bound_control_addr.port());
    // Take the liveness lock before publishing the audit credential so its file never outlives proof
    // that its daemon is running.
    let daemon_lock = acquire_daemon_lock(params.data_dir, bound_control_addr.port())?;
    let daemon_lock_path = control_lock_path(params.data_dir, bound_control_addr.port());
    let control_token_path = if options.write_control_token {
        let audit_token = generate_operator_token();
        control_state = control_state.with_audit_token(&audit_token);
        Some(write_control_token(
            params.data_dir,
            bound_control_addr.port(),
            &audit_token,
        )?)
    } else {
        None
    };
    let ui_router = ui_static_router();
    let local_app = with_shutdown_cancellation(
        local_router(control_state.clone(), Some(ui_router.clone())),
        shutdown_watch_rx.clone(),
    );

    let mut control_rx = shutdown_tx.subscribe();
    let mut relay_rx = shutdown_tx.subscribe();
    let relay_shutdown_watch_rx = shutdown_watch_rx;

    // The control plane and the relay (which cloudflared points at) serve right away; the
    // MITM proxy, the only source of escalations, serves last (see `proxy_task` below).
    let relay_state = control_state.clone();
    let server_task = tokio::spawn(async move {
        let control_fut = async move {
            axum::serve(control_listener, local_app)
                .with_graceful_shutdown(async move {
                    let _ = control_rx.recv().await;
                })
                .await
                .context("control-plane server error")
        };

        if let Some(relay_listener) = relay_listener {
            let relay_app = with_shutdown_cancellation(
                relay_router(relay_state, Some(ui_router)),
                relay_shutdown_watch_rx,
            );
            let relay_fut = async move {
                axum::serve(relay_listener, relay_app)
                    .with_graceful_shutdown(async move {
                        let _ = relay_rx.recv().await;
                    })
                    .await
                    .context("relay server error")
            };

            let (control_res, relay_res) = tokio::join!(control_fut, relay_fut);
            control_res?;
            relay_res?;
        } else {
            control_fut.await?;
        }

        Ok(())
    });

    let tunnel = if params.tunnel {
        let relay_addr = bound_relay_addr
            .context("internal error: relay listener must be bound when --tunnel is enabled")?;
        match TunnelHandle::start(relay_addr, DEFAULT_TUNNEL_STARTUP_TIMEOUT).await {
            Ok(handle) => Some(handle),
            Err(err) => {
                // Unlink while our listener still owns the port, so a replacement daemon that
                // binds it after shutdown can never have its fresh token removed by us.
                if let Some(ref token_path) = control_token_path {
                    let _ = std::fs::remove_file(token_path);
                }
                let _ = std::fs::remove_file(&daemon_lock_path);
                drop(proxy_listener);
                let _ = shutdown_watch_tx.send(true);
                let _ = shutdown_tx.send(());
                let mut server_task = server_task;
                if tokio::time::timeout(TUNNEL_FAILURE_DRAIN_TIMEOUT, &mut server_task)
                    .await
                    .is_err()
                {
                    server_task.abort();
                }
                return Err(err);
            }
        }
    } else {
        None
    };

    let control_url = format!("http://{bound_control_addr}");
    let public_base_url = tunnel
        .as_ref()
        .map(|tunnel| tunnel.public_url())
        .or(params.public_url)
        .map(|url| url.trim_end_matches('/').to_owned());
    let base_url = public_base_url
        .clone()
        .unwrap_or_else(|| control_url.clone());
    let notifier_task = notifier.map(|notifier| {
        tokio::spawn(
            notifier
                .with_public_base_url(public_base_url)
                .with_local_base_url(Some(control_url.clone()))
                .run(
                    Arc::clone(&coordinator),
                    coordinator.subscribe(),
                    shutdown_tx.subscribe(),
                ),
        )
    });

    let feed = term::Feed::spawn_with_surface(
        coordinator.subscribe(),
        base_url,
        control_url,
        params.surface,
        params.data_dir.to_path_buf(),
        params.verbose,
    );

    // Per-run Ghost Postgres listener: ephemeral loopback port, a random per-run password, and
    // only the DSNs this run was granted. Public placeholder names never authenticate. Leased
    // runs get no listener until SQL sessions enforce lease scope/expiry/revocation.
    // `warn_unusable_db_ghosts` has already told the user.
    let no_db_ghosts = params.gateway || params.session_lease_id.is_some();
    let (pg_proxies, session_pg_token) = if params.pg_grants.is_empty() || no_db_ghosts {
        (Vec::new(), None)
    } else {
        // One listener (own port, own `hyp_ghost_<id>` user) per granted DSN, so routing never
        // depends on the database name a client asks for.
        let token = generate_operator_token();
        let mut listeners = Vec::with_capacity(params.pg_grants.len());
        for placeholder in &params.pg_grants {
            let ghost_user = ghost_pg_user_for(placeholder);
            let pg_cfg = PgProxyConfig {
                bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
                vault: Arc::clone(&shared.vault),
                coordinator: Arc::clone(&coordinator),
                ledger: Arc::clone(&shared.ledger),
                escalation_timeout_secs: shared.policy.defaults().escalation_timeout_secs,
                upstream_tls_root_store: None,
                session_token: token.clone(),
                placeholder: placeholder.clone(),
                ghost_user: ghost_user.clone(),
                upstream_host_scope: shared
                    .policy
                    .secret_scopes()
                    .get(placeholder)
                    .map(|scope| scope.hosts.clone()),
                freeze_writes: shared.policy.defaults().pg_freeze_writes,
            };
            match start_pg_proxy(pg_cfg).await {
                Ok(handle) => listeners.push((placeholder.clone(), ghost_user, handle)),
                Err(err) => {
                    for (_, _, handle) in listeners {
                        handle.shutdown().await;
                    }
                    return Err(anyhow::Error::new(err)
                        .context("failed to start a Ghost Postgres loopback listener"));
                }
            }
        }
        (listeners, Some(token))
    };

    // Per-run Ghost Redis listeners, with the same gating as Ghost Postgres.
    let redis_ghosts = if params.redis_grants.is_empty() || no_db_ghosts {
        crate::redis_ghost::RedisGhosts::default()
    } else {
        let host_scopes = params
            .redis_grants
            .iter()
            .filter_map(|ph| {
                let scope = shared.policy.secret_scopes().get(ph)?;
                Some((ph.clone(), scope.hosts.clone()))
            })
            .collect();
        let started =
            crate::redis_ghost::start_redis_ghosts(crate::redis_ghost::RedisGhostParams {
                grants: &params.redis_grants,
                vault: Arc::clone(&shared.vault),
                coordinator: Arc::clone(&coordinator),
                ledger: Arc::clone(&shared.ledger),
                escalation_timeout_secs: shared.policy.defaults().escalation_timeout_secs,
                host_scopes,
            })
            .await;
        match started {
            Ok(ghosts) => ghosts,
            Err(err) => {
                for (_, _, handle) in pg_proxies {
                    handle.shutdown().await;
                }
                return Err(err);
            }
        }
    };

    // Serve the MITM proxy (also the gateway data plane) only once the approval base URL is
    // known and the notifier and feed are subscribed, so no escalation is raised before they
    // listen. Connections arriving earlier wait in the bound listener's accept backlog.
    let mut proxy_rx = shutdown_tx.subscribe();
    let policy_engine = Arc::clone(&shared.policy);
    // Dashboard routes share the control listener. Use actual bound addresses,
    // including ephemeral ports, before the proxy accepts its first request.
    let handler = HyperionProxyHandler::new(Arc::clone(&shared)).with_own_listeners(
        std::iter::once(bound_control_addr)
            .chain(bound_relay_addr)
            .chain(pg_proxies.iter().map(|(_, _, handle)| handle.local_addr))
            .chain(redis_ghosts.listener_addrs()),
    );
    let proxy_task = tokio::spawn(async move {
        start_proxy(
            proxy_listener,
            &ca,
            DEFAULT_CA_CACHE_SIZE,
            handler,
            async move {
                let _ = proxy_rx.recv().await;
            },
        )
        .await
        .context("MITM proxy server error")
    });

    Ok(RunningDaemon {
        aws_ghost,
        proxy_addr: bound_proxy_addr,
        control_addr: bound_control_addr,
        relay_addr: bound_relay_addr,
        tunnel,
        ca_cert_path,
        ca_bundle_path,
        shared,
        shutdown_tx,
        shutdown_watch_tx,
        server_task,
        proxy_task,
        pg_proxies,
        policy_engine,
        session_pg_token,
        redis_ghosts,
        notifier_task,
        feed,
        policy: policy_info,
        surface: params.surface,
        control_state,
        control_token_path,
        daemon_lock,
        daemon_lock_path,
        daemon_ca_lock,
    })
}

/// Says what a launch could not load: a broken auto-detected dotenv file, or `.env.<name>`
/// files that need `--env-file`.
pub(crate) fn report_env_load(loaded: &LoadedEnvVault) {
    if let Some(warning) = &loaded.auto_dotenv_warning {
        let file = warning.file.display();
        launch_warning(&format!(
            "skipped ./{file} ({}); none of its variables were loaded — fix it, pass --env-file {file} to require it, or --no-env-file to silence",
            warning.reason
        ));
    }
    if let Some(first) = loaded.unloaded_variants.first() {
        launch_warning(&format!(
            "no ./.env or ./.env.local, and {} not loaded; pass --env-file {first} to use it",
            match loaded.unloaded_variants.as_slice() {
                [only] => format!("{only} is"),
                many => format!("{} are", many.join(", ")),
            }
        ));
    }
}

/// Names every binding whose secret will not resolve. The launch continues: the proxy refuses
/// any request still carrying such a placeholder.
pub(crate) fn report_unresolved_secrets(
    vault: &dyn SecretVault,
    bindings: &[(String, String)],
    sources: &EnvSources,
) {
    for (env_var, placeholder) in bindings {
        let Some(failure) = lookup_failure(vault, placeholder) else {
            continue;
        };
        let problem = VarProblem {
            key: env_var.clone(),
            source: sources.get(env_var).cloned(),
            placeholder: placeholder.clone(),
            failure,
        };
        launch_warning(&format!("{problem} · fix: {}", problem.remedy()));
    }
}

fn launch_warning(message: &str) {
    anstream::eprintln!("  {} {}", paint(WARN, "!"), paint(DIM, message));
}

/// The error for an explicit `--secret` whose vault entry cannot be read.
pub(crate) fn unresolved_secret_flag(spec: &str, name: &str, err: VaultError) -> anyhow::Error {
    let (message, fix) = match LookupFailure::from(err) {
        LookupFailure::Missing => (
            format!("secret {name} is not in the vault (needed by --secret {spec})"),
            format!("store it first: hyp secret set {name}"),
        ),
        LookupFailure::Expired => (
            format!("secret {name} has expired (needed by --secret {spec})"),
            format!("re-import the lease, or hyp secret set {name}"),
        ),
        LookupFailure::Unreadable(reason) => (
            format!("could not read secret {name} (needed by --secret {spec}): {reason}"),
            "check the vault with: hyp doctor".to_owned(),
        ),
    };
    Hint::new(message, fix).into()
}

async fn cmd_up(data_dir: &Path, args: UpArgs, verbose: bool) -> Result<()> {
    ensure_initialized(data_dir, false)?;
    let base_vault = open_vault(data_dir)?;
    let loaded_env = load_env_file_vault_with_auto(
        &args.env_files,
        args.no_env_file,
        base_vault,
        PlainPolicy {
            data_dir,
            may_ask: false,
        },
    )?;
    report_env_load(&loaded_env);
    report_unresolved_secrets(
        loaded_env.vault.as_ref(),
        &loaded_env.bindings,
        &loaded_env.sources,
    );
    let surface_ctx = SurfaceContext::detect(args.no_popup, false);
    let surface = resolve_surface(args.surface, &surface_ctx);
    let daemon = start_daemon(DaemonStartParams {
        data_dir,
        config_path: args.config.as_deref(),
        presets: &args.presets,
        no_default_preset: args.no_default_preset,
        proxy_addr: args.proxy_addr,
        proxy_listener: None,
        allow_cidrs: Vec::new(),
        control_addr: args.control_addr,
        relay_addr: args.relay_addr,
        public_url: args.public_url.as_deref(),
        tunnel: args.tunnel,
        notify_desktop: args.notify_desktop,
        surface,
        verbose,
        vault: loaded_env.vault,
        session_lease_id: None,
        gateway: false,
        pg_grants: BTreeSet::new(),
        redis_grants: BTreeSet::new(),
        aws: None,
    })
    .await?;

    let can_open_dashboard = has_operator_terminal();
    if verbose {
        // `hyp up` has no child process, so non-secret config has nowhere to go.
        daemon.print_banner(
            &paint(
                OK,
                if can_open_dashboard {
                    "ready · o: dashboard"
                } else {
                    "ready"
                },
            ),
            &loaded_env.bindings,
            &[],
            loaded_env.auto_loaded_dotenv.as_deref(),
            None,
        );
        if let Some(public_url) = &args.public_url {
            anstream::eprintln!(
                "{}",
                term::kv("public", paint(LINK, public_url.trim_end_matches('/')))
            );
            anstream::eprintln!();
        }
        let proxy_url = format!("http://{}", daemon.proxy_addr);
        let ca = daemon.ca_cert_path.display().to_string();
        let bundle = daemon.ca_bundle_path.display().to_string();
        let no_proxy = merge_no_proxy(current_no_proxy_env().as_deref());
        anstream::eprintln!("  {}", paint(DIM, "point an agent at it:"));
        anstream::eprintln!(
            "    {}",
            paint(
                BOLD,
                format!(
                    "export HTTPS_PROXY={proxy_url} HTTP_PROXY={proxy_url} https_proxy={proxy_url} http_proxy={proxy_url} NODE_USE_ENV_PROXY=1"
                )
            )
        );
        anstream::eprintln!(
            "    {}",
            paint(
                BOLD,
                format!("export NO_PROXY={no_proxy} no_proxy={no_proxy}")
            )
        );
        anstream::eprintln!(
            "    {}",
            paint(
                BOLD,
                format!(
                    "export SSL_CERT_FILE={bundle} REQUESTS_CA_BUNDLE={bundle} CURL_CA_BUNDLE={bundle} AWS_CA_BUNDLE={bundle} PIP_CERT={bundle} GIT_SSL_CAINFO={bundle} NODE_EXTRA_CA_CERTS={ca} DENO_CERT={ca}"
                )
            )
        );
        anstream::eprintln!();
        anstream::eprintln!("  {}", paint(DIM, "watching for requests · ctrl-c to stop"));
        anstream::eprintln!("{}", term::rule());
    } else {
        let label = format!("proxy http://{}", daemon.proxy_addr);
        daemon.print_compact_banner(
            &loaded_env.bindings,
            Some(&label),
            can_open_dashboard.then_some("o"),
        );
    }
    let started = Instant::now();

    daemon.wait_for_operator(can_open_dashboard).await;
    let stats = daemon.shutdown().await?;
    anstream::eprintln!();
    anstream::eprint!(
        "{}",
        term::session_summary(
            &stats,
            &term::SessionEnd::Daemon {
                elapsed: started.elapsed()
            }
        )
    );
    Ok(())
}

async fn cmd_run(data_dir: &Path, mut args: RunArgs, verbose: bool) -> Result<ExitCode> {
    if std::env::var_os("HYPERION_ACTIVE").is_some_and(|v| v == "1") {
        return Err(Hint::new(
            "refusing nested `hyp run` inside an active Hyperion session",
            "exit the current Hyperion session before starting another `hyp run`",
        )
        .into());
    }

    if args.cmd.is_empty() {
        return Err(Hint::new(
            "no command given to `hyp run`",
            "pass any command to run behind Hyperion (e.g. `hyp npm run dev` or `hyp -S bash`)",
        )
        .into());
    }

    if !args.sandbox_agent {
        validate_run_program_exists(&args.cmd[0])?;
    }

    // v0.4 --strict: refuse up front (before any listener starts) where it cannot be enforced.
    let strict_support = if args.strict {
        let support = crate::sandbox::probe_support().map_err(|err| {
            #[cfg(target_os = "linux")]
            let remediation = "run without --strict, or use Linux 6.7+ with Landlock enabled (see `hyp doctor`)";
            #[cfg(target_os = "macos")]
            let remediation = "run as your normal user on macOS with /usr/bin/sandbox-exec available (see `hyp doctor`)";
            #[cfg(windows)]
            let remediation = "use WSL 2 with a Linux 6.7+ kernel and Landlock enabled, or run without --strict";
            #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
            let remediation = "use Linux with Landlock or macOS with Seatbelt, or run without --strict";
            anyhow::Error::from(Hint::new(
                format!("--strict cannot be enforced here: {err:#}"),
                remediation,
            ))
            .context(crate::sandbox::StrictSetupError)
        })?;
        crate::sandbox::check_unprivileged().map_err(|err| {
            anyhow::Error::from(Hint::new(
                format!("{err:#}"),
                "run hyperion as your normal user (not via sudo)",
            ))
            .context(crate::sandbox::StrictSetupError)
        })?;
        #[cfg(target_os = "linux")]
        crate::sandbox_net::probe_network_isolation().map_err(|err| {
            anyhow::Error::from(Hint::new(
                format!("--strict cannot isolate the network here: {err:#}"),
                "enable unprivileged user namespaces, or run without --strict (see `hyp doctor`)",
            ))
            .context(crate::sandbox::StrictSetupError)
        })?;
        Some(support)
    } else {
        None
    };

    ensure_initialized(data_dir, false)?;

    let env_files = if args.strict {
        strict_env_files(Path::new("."), data_dir, &args.env_files)
            .context(crate::sandbox::StrictSetupError)?
    } else {
        Vec::new()
    };
    let base_vault = open_vault(data_dir)?;
    let loaded_env = load_env_file_vault_with_auto(
        &args.env_files,
        args.no_env_file,
        base_vault,
        PlainPolicy {
            data_dir,
            may_ask: true,
        },
    )?;
    if args.strict
        && let Some(warning) = &loaded_env.auto_dotenv_warning
    {
        return Err(anyhow::Error::from(Hint::new(
            format!(
                "--strict could not load ./{} ({})",
                warning.file.display(),
                warning.reason
            ),
            "fix the dotenv file or pass --no-env-file to skip loading it",
        ))
        .context(crate::sandbox::StrictSetupError));
    }
    report_env_load(&loaded_env);
    let env_sources = loaded_env.sources;
    let vault = loaded_env.vault;
    let mut secret_env_bindings = loaded_env.bindings;
    let mut config_env = loaded_env.config_env;
    let auto_env_loaded = loaded_env.auto_loaded_dotenv;

    // Parse and verify every explicit --secret binding exists in the vault BEFORE spawning.
    for spec in &args.secrets {
        let (env_var, _name, placeholder) = parse_secret_binding(spec)?;
        let name = term::ghost_name(&placeholder).to_owned();
        vault
            .get(&placeholder)
            .map_err(|err| unresolved_secret_flag(spec, &name, err))?;
        // An explicit --secret wins over a plaintext config value for the same variable.
        config_env.retain(|(k, _)| k != &env_var);
        if let Some(existing) = secret_env_bindings.iter_mut().find(|(k, _)| k == &env_var) {
            existing.1 = placeholder;
        } else {
            secret_env_bindings.push((env_var, placeholder));
        }
    }

    report_unresolved_secrets(vault.as_ref(), &secret_env_bindings, &env_sources);

    let supports_pty_overlay =
        !args.no_pty && io::stdin().is_terminal() && io::stdout().is_terminal();
    let surface_ctx = SurfaceContext::detect(args.no_popup, supports_pty_overlay);
    let surface = resolve_surface(args.surface, &surface_ctx);

    // Minted before the proxy starts so the very first request is already bound to it.
    // `SessionLease` revokes on drop, so every early return below revokes it too.
    let session_lease = if args.lease_scopes.is_empty() {
        None
    } else {
        let program = if args.sandbox_agent {
            "sandbox-agent"
        } else {
            args.cmd[0].as_str()
        };
        Some(SessionLease::mint(
            data_dir,
            program,
            args.lease_scopes.clone(),
            args.lease_ttl.unwrap_or(DEFAULT_SESSION_LEASE_TTL),
        )?)
    };

    // Env bindings whose placeholder resolves to a Postgres DSN become explicit grants for this
    // run's Ghost Postgres listener; the child gets a working loopback DSN, never the real one.
    let pg_bindings: Vec<(String, String, PgDsn)> = secret_env_bindings
        .iter()
        .filter_map(|(env_var, placeholder)| {
            let value = vault.get(placeholder).ok()?;
            let dsn = parse_postgres_dsn(value.expose())?;
            Some((env_var.clone(), placeholder.clone(), dsn))
        })
        .collect();
    let pg_grants: BTreeSet<String> = pg_bindings.iter().map(|(_, ph, _)| ph.clone()).collect();
    if session_lease.is_some() {
        warn_unusable_db_ghosts(NoDbGhosts::Leased, &secret_env_bindings, &vault);
    } else {
        for (env_var, _, dsn) in &pg_bindings {
            if let Some(reason) = unsupported_pg_option(dsn) {
                anstream::eprintln!(
                    "  {} {env_var} will not connect: {reason}",
                    paint(WARN, "!")
                );
            }
        }
    }
    let redis_bindings = crate::redis_ghost::redis_bindings(&secret_env_bindings, &vault);
    let redis_grants: BTreeSet<String> =
        redis_bindings.iter().map(|(_, ph, _)| ph.clone()).collect();

    let daemon = start_daemon_with_options(
        DaemonStartParams {
            data_dir,
            config_path: args.config.as_deref(),
            presets: &args.presets,
            no_default_preset: args.no_default_preset,
            proxy_addr: args.proxy_addr,
            proxy_listener: None,
            allow_cidrs: Vec::new(),
            control_addr: args.control_addr,
            relay_addr: args.relay_addr,
            public_url: args.public_url.as_deref(),
            tunnel: args.tunnel,
            notify_desktop: args.notify_desktop,
            surface,
            verbose,
            vault,
            session_lease_id: session_lease.as_ref().map(SessionLease::id),
            gateway: false,
            pg_grants,
            redis_grants,
            aws: Some(args.aws),
        },
        DaemonStartOptions {
            write_control_token: false,
            strict_unmatched_freeze: args.strict,
            allow_push: args.push,
        },
    )
    .await?;

    let can_open_dashboard = surface == ResolvedSurface::Terminal && has_operator_terminal();
    if verbose {
        let title = if can_open_dashboard {
            "session · Ctrl+]: dashboard"
        } else {
            "session"
        };
        daemon.print_banner(
            title,
            &secret_env_bindings,
            &config_env,
            auto_env_loaded.as_deref(),
            session_lease.as_ref(),
        );
        let (program, child_args) = if args.sandbox_agent {
            ("sandbox-agent", args.cmd.as_slice())
        } else {
            (args.cmd[0].as_str(), &args.cmd[1..])
        };
        print_command_line(&display_command(
            program,
            child_args.iter().map(String::as_str),
        ));
        anstream::eprintln!("{}", term::rule());
    } else {
        daemon.print_compact_banner(
            &secret_env_bindings,
            None,
            can_open_dashboard.then_some("Ctrl+]"),
        );
    }
    let started = Instant::now();

    let proxy_url = format!("http://{}", daemon.proxy_addr);
    let no_proxy = merge_no_proxy(current_no_proxy_env().as_deref());

    // v0.4: opt-in per-run ssh-agent proxy; the child never sees the real agent socket.
    let ssh_agent = match crate::ssh_agent_cmd::start_for_run(
        args.ssh_agent,
        &daemon.policy_engine,
        &daemon.shared.coordinator,
    )
    .await
    {
        Ok(handle) => handle,
        Err(err) => {
            let _ = daemon.shutdown().await;
            return Err(err);
        }
    };
    let ssh_auth_sock = ssh_agent.as_ref().map(|h| h.socket_path().to_path_buf());

    // Swap granted Postgres placeholders for this run's loopback DSN (after the banner, which
    // shows only placeholder names). Without a listener the bare placeholder stays.
    let secret_env_bindings: Vec<(String, String)> = secret_env_bindings
        .into_iter()
        .map(|(env_var, placeholder)| {
            let child_dsn = pg_bindings
                .iter()
                .find(|(e, ph, _)| *e == env_var && *ph == placeholder)
                .and_then(|(_, ph, dsn)| {
                    let child = daemon.ghost_pg_child_dsn(ph, dsn.effective_database())?;
                    Some(child + &pg_client_options(dsn))
                })
                .or_else(|| {
                    redis_bindings
                        .iter()
                        .find(|(e, ph, _)| *e == env_var && *ph == placeholder)
                        .and_then(|(_, ph, db)| daemon.redis_ghosts.child_dsn(ph, *db))
                });
            (env_var, child_dsn.unwrap_or(placeholder))
        })
        .collect();

    // The same swap for Ghost DSNs typed or expanded into the command line, which otherwise
    // point at a port nothing listens on. `program` (cmd[0]) is never rewritten.
    let first_arg = usize::from(!args.sandbox_agent);
    rewrite_argv_pg_dsns(
        args.cmd.iter_mut().skip(first_arg),
        &pg_bindings,
        |ph, db| daemon.ghost_pg_child_dsn(ph, db),
    );

    // v0.4 AWS credential broker: ghost credentials only, empty per-run AWS files, and no
    // other credential source. Lives until the child exits (the temp dir is removed on drop).
    let mut secret_env_bindings = secret_env_bindings;
    let aws_child_env = match daemon.aws_ghost.as_ref() {
        Some(ghost) => match crate::aws_env::prepare_aws_child_env(ghost) {
            Ok(env) => Some(env),
            Err(err) => {
                let _ = daemon.shutdown().await;
                return Err(err);
            }
        },
        None => None,
    };
    let aws_env_remove: &[&str] = if let Some(env) = &aws_child_env {
        secret_env_bindings.retain(|(k, _)| !crate::aws_env::is_broker_managed_aws_var(k));
        config_env.retain(|(k, _)| !crate::aws_env::is_broker_managed_aws_var(k));
        config_env.extend(
            env.vars
                .iter()
                .map(|(k, v)| (k.clone(), SecretValue::new(v.expose()))),
        );
        anstream::eprintln!(
            "  {} aws broker {} child holds ghost key {}",
            paint(ACCENT, "▸"),
            paint(DIM, "·"),
            paint(
                GHOST,
                daemon
                    .aws_ghost
                    .as_ref()
                    .map_or("", |g| g.access_key_id.as_str())
            )
        );
        &crate::aws_env::AWS_REMOVED_ENV_VARS
    } else {
        &[]
    };
    if args.strict && ssh_auth_sock.is_some() {
        // The per-run agent socket lives outside the sandbox's network namespace and Unix
        // sockets are filtered inside it, so the combination cannot work: refuse clearly.
        let _ = daemon.shutdown().await;
        return Err(anyhow::anyhow!(
            "--strict cannot be combined with the ssh-agent proxy yet (--ssh-agent or [ssh_agent] enabled)"
        )
        .context(crate::sandbox::StrictSetupError));
    }
    #[cfg(target_os = "macos")]
    let seatbelt_pty = match (strict_support.is_some() && surface == ResolvedSurface::Terminal)
        .then(crate::pty::open_seatbelt_pty)
        .transpose()
    {
        Ok(pty) => pty,
        Err(err) => {
            let _ = daemon.shutdown().await;
            return Err(err.context(crate::sandbox::StrictSetupError));
        }
    };
    let strict_run = match strict_command(
        &daemon,
        data_dir,
        &args,
        strict_support,
        &env_files,
        #[cfg(target_os = "macos")]
        seatbelt_pty.as_ref().map(|(_, path)| path.as_path()),
    ) {
        Ok(run) => run,
        Err(err) => {
            let _ = daemon.shutdown().await;
            return Err(err.context(crate::sandbox::StrictSetupError));
        }
    };

    let (ca_cert_path, ca_bundle_path) = (&daemon.ca_cert_path, &daemon.ca_bundle_path);
    #[cfg(target_os = "macos")]
    let (ca_cert_path, ca_bundle_path) = strict_run
        .as_ref()
        .map_or((ca_cert_path, ca_bundle_path), |run| {
            (&run.ca_cert_path, &run.ca_bundle_path)
        });
    let (exit_code, raw_code) = if surface == ResolvedSurface::Terminal {
        let (program, child_args): (&str, &[String]) = if let Some(run) = &strict_run {
            (run.program.as_str(), run.args.as_slice())
        } else if args.sandbox_agent {
            ("sandbox-agent", &args.cmd)
        } else {
            (args.cmd[0].as_str(), &args.cmd[1..])
        };
        match run_child_in_pty(PtyRunConfig {
            program,
            args: child_args,
            proxy_url: &proxy_url,
            no_proxy: &no_proxy,
            ca_cert_path,
            ca_bundle_path,
            config_env: &config_env,
            secret_env_bindings: &secret_env_bindings,
            env_remove: aws_env_remove,
            strict: args.strict,
            shared: &daemon.shared,
            dashboard: can_open_dashboard.then_some(&daemon),
            ssh_auth_sock: ssh_auth_sock.as_deref(),
            strict_env_file: strict_run.as_ref().and_then(StrictRun::env_file),
            #[cfg(target_os = "macos")]
            seatbelt_pty: seatbelt_pty.map(|(pair, _)| pair),
        })
        .await
        {
            Ok(codes) => codes,
            Err(err) => {
                let _ = daemon.shutdown().await;
                return Err(strict_spawn_error(err, strict_run.is_some()));
            }
        }
    } else {
        let mut command = if let Some(run) = &strict_run {
            let mut cmd = TokioCommand::new(&run.program);
            cmd.args(&run.args);
            cmd
        } else if args.sandbox_agent {
            let mut cmd = TokioCommand::new("sandbox-agent");
            cmd.args(&args.cmd);
            cmd
        } else {
            let mut cmd = TokioCommand::new(&args.cmd[0]);
            cmd.args(&args.cmd[1..]);
            cmd
        };

        for (key, value) in std::env::vars_os() {
            if should_strip_inherited_env_var(&key, &value, args.strict) {
                command.env_remove(&key);
            }
        }

        // Non-secret config from .env and Ghost placeholders are applied FIRST, then Hyperion's
        // managed proxy/NO_PROXY/CA variables are applied LAST so they can never be shadowed.
        for (env_var, value) in &config_env {
            if !crate::storage::is_hyperion_managed_env_var(env_var) {
                command.env(env_var, value.expose());
            }
        }
        for (env_var, placeholder) in &secret_env_bindings {
            if !crate::storage::is_hyperion_managed_env_var(env_var) {
                command.env(env_var, placeholder);
            }
        }
        for var in STRIPPED_CHILD_ENV_VARS {
            command.env_remove(var);
        }
        for var in aws_env_remove {
            command.env_remove(var);
        }
        for var in PROXY_ENV_VARS {
            command.env(var, &proxy_url);
        }
        command.env(NODE_USE_ENV_PROXY_ENV, "1");
        command.env("HYPERION_ACTIVE", "1");
        for var in NO_PROXY_ENV_VARS {
            command.env(var, &no_proxy);
        }
        for var in REPLACEMENT_CA_BUNDLE_ENV_VARS {
            command.env(var, ca_bundle_path);
        }
        for var in ADDITIVE_CA_CERT_ENV_VARS {
            command.env(var, ca_cert_path);
        }
        if let Some(sock) = &ssh_auth_sock {
            command.env(crate::ssh_agent_cmd::SSH_AUTH_SOCK_ENV, sock);
        } else {
            command.env_remove(crate::ssh_agent_cmd::SSH_AUTH_SOCK_ENV);
        }

        #[cfg(target_os = "macos")]
        if strict_run.is_some() {
            if let Err(err) = crate::sandbox_macos::check_stdio() {
                let _ = daemon.shutdown().await;
                return Err(err.context(crate::sandbox::StrictSetupError));
            }
            let keys: Vec<_> = std::env::vars_os()
                .map(|(key, _)| key)
                .chain(command.as_std().get_envs().map(|(key, _)| key.to_owned()))
                .filter(|key| crate::sandbox_macos::launcher_env_remove(key))
                .collect();
            for key in keys {
                command.env_remove(key);
            }
        }
        // Linux strict helpers receive a fixed environment until the final exec.
        let strict_env = match strict_run.as_ref().and_then(StrictRun::env_file) {
            Some(env_file) => strict_isolate_env(&mut command, env_file),
            None => Ok(()),
        };
        let spawned = strict_env.and_then(|()| command.spawn().map_err(anyhow::Error::from));
        let mut child = match spawned {
            Ok(child) => child,
            Err(err) => {
                let _ = daemon.shutdown().await;
                let program = if args.sandbox_agent {
                    "sandbox-agent"
                } else {
                    args.cmd[0].as_str()
                };
                let err = err.context(format!("failed to spawn command '{program}'"));
                return Err(strict_spawn_error(err, strict_run.is_some()));
            }
        };

        tokio::select! {
            status = child.wait() => {
                let status = status.context("failed while waiting for child process")?;
                (exit_code_from_status(status), status.code())
            }
            () = wait_for_shutdown_signal() => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                (ExitCode::from(130), None)
            }
        }
    };

    // Revoke before tearing the proxy down, so anything the child left running is denied
    // from this moment on rather than until shutdown completes.
    let lease_revoked = session_lease.map(|lease| {
        let id = lease.id().to_owned();
        (id, lease.revoke())
    });

    if let Some(handle) = ssh_agent {
        handle.shutdown().await;
    }
    let stats = daemon.shutdown().await?;
    anstream::eprint!(
        "{}",
        term::session_summary(
            &stats,
            &term::SessionEnd::Run {
                exit_code: raw_code,
                elapsed: started.elapsed(),
            }
        )
    );
    match lease_revoked {
        Some((id, Ok(()))) => {
            anstream::eprintln!("    {} lease {id} revoked", paint(DIM, "·"));
        }
        Some((id, Err(err))) => {
            anstream::eprintln!(
                "  {} {} {}",
                paint(WARN, "!"),
                paint(
                    BOLD,
                    format!("could not revoke session lease {id}: {err:#}")
                ),
                paint(
                    DIM,
                    "· it still expires on its TTL; run `hyp lease revoke` to retry"
                )
            );
        }
        None => {}
    }
    Ok(exit_code)
}

/// The strict launcher and resources held for the lifetime of the agent.
struct StrictRun {
    program: String,
    args: Vec<String>,
    /// Private file the agent environment is written to (read and deleted by the sandbox).
    #[cfg(target_os = "linux")]
    env_file: PathBuf,
    /// Kept alive until the run ends; dropping it stops the relays.
    #[cfg(target_os = "linux")]
    _relay: crate::sandbox_relay::StrictRelay,
    /// In-memory (tmpfs) 0700 dir holding `env_file`; removed when the run ends.
    #[cfg(target_os = "linux")]
    _env_dir: tempfile::TempDir,
    #[cfg(target_os = "macos")]
    ca_cert_path: PathBuf,
    #[cfg(target_os = "macos")]
    ca_bundle_path: PathBuf,
    #[cfg(target_os = "macos")]
    _ca_dir: tempfile::TempDir,
}

impl StrictRun {
    #[cfg(target_os = "linux")]
    fn env_file(&self) -> Option<&Path> {
        Some(&self.env_file)
    }

    #[cfg(not(target_os = "linux"))]
    fn env_file(&self) -> Option<&Path> {
        None
    }
}

const MAX_DOTENV_DEPTH: usize = 32;
const MAX_DOTENV_ENTRIES: usize = 100_000;

/// Case-insensitive: on case-insensitive filesystems (APFS) `.ENV` is the `.env` a loader opens.
fn is_strict_dotenv(name: &[u8]) -> bool {
    let name = name.to_ascii_lowercase();
    match name.as_slice() {
        b".env" | b".envrc" => true,
        b".env.example" | b".env.sample" | b".env.template" | b".env.dist" | b".env.defaults" => {
            false
        }
        // `prod.env`-style files, as used with `docker --env-file`.
        name => name.starts_with(b".env.") || (name.len() > 4 && name.ends_with(b".env")),
    }
}

/// Select masks independently of which file was loaded, including with `--no-env-file`.
fn strict_env_files(cwd: &Path, data_dir: &Path, explicit: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let cwd = cwd
        .canonicalize()
        .context("strict sandbox: cannot resolve workspace")?;
    let data_dir = data_dir
        .canonicalize()
        .context("strict sandbox: cannot resolve data directory")?;
    // Use the same deduplication and mask limit on both platforms, including explicit files.
    let mut plan = crate::sandbox::StrictPlan::default();
    for path in explicit {
        plan.mask(cwd.join(path))?;
    }
    let mut visited = 0;
    scan_strict_dotenv(&cwd, &data_dir, 0, &mut visited, &mut plan)?;
    Ok(plan.masked.into_iter().collect())
}

fn scan_strict_dotenv(
    dir: &Path,
    data_dir: &Path,
    depth: usize,
    visited: &mut usize,
    plan: &mut crate::sandbox::StrictPlan,
) -> Result<()> {
    if dir == data_dir {
        return Ok(());
    }
    if depth > MAX_DOTENV_DEPTH {
        bail!(
            "strict sandbox: dotenv scan exceeds directory depth {MAX_DOTENV_DEPTH} at {}. \
             Run from a smaller project directory",
            dir.display()
        );
    }
    // An unreadable directory aborts the scan: the child owns its workspace and could
    // restore permissions after launch, exposing whatever was not scanned.
    let entries = fs::read_dir(dir).with_context(|| {
        format!(
            "strict sandbox: cannot scan {} for dotenv files",
            dir.display()
        )
    })?;
    for entry in entries {
        *visited += 1;
        if *visited > MAX_DOTENV_ENTRIES {
            bail!(
                "strict sandbox: dotenv scan exceeds {MAX_DOTENV_ENTRIES} directory entries. \
                 Run from a smaller project directory"
            );
        }
        let entry = entry.context("strict sandbox: cannot enumerate dotenv files")?;
        let name = entry.file_name();
        let name = name.as_encoded_bytes();
        // DirEntry::file_type does not follow directory symlinks.
        let is_dir = entry
            .file_type()
            .context("strict sandbox: cannot inspect workspace entry")?
            .is_dir();
        if is_dir {
            // A real directory named `.env` (a Python virtualenv) is scanned, not masked.
            if !matches!(name, b".git" | b"node_modules" | b"target") {
                scan_strict_dotenv(&entry.path(), data_dir, depth + 1, visited, plan)?;
            }
        } else if is_strict_dotenv(name) && entry.path() != data_dir {
            // Both launchers resolve file symlinks and refuse non-regular or hard-linked targets.
            plan.mask(entry.path())?;
        }
    }
    Ok(())
}

/// Verifies that the target executable exists before starting the MITM proxy, so typos and
/// guessed subcommands (like `hyp ghost` or `hyp logs`) fail immediately with a helpful hint
/// instead of booting a proxy and printing `No such file or directory (os error 2)`.
fn validate_run_program_exists(program: &str) -> Result<()> {
    if program.is_empty() {
        return Err(Hint::new(
            "empty command given to `hyp run`",
            "pass any command to run behind Hyperion (e.g. `hyp npm run dev` or `hyp -S bash`)",
        )
        .into());
    }

    let has_separator = program.contains('/') || (cfg!(windows) && program.contains('\\'));
    let found = if has_separator {
        Path::new(program).exists()
    } else {
        program_in_path(program)
    };

    if found {
        return Ok(());
    }

    Err(missing_program_hint(program).into())
}

fn program_in_path(program: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };

    #[cfg(windows)]
    let extensions: Vec<String> = if Path::new(program).extension().is_some() {
        vec![String::new()]
    } else {
        std::env::var("PATHEXT")
            .unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_owned())
            .split(';')
            .filter(|ext| !ext.is_empty())
            .map(|ext| ext.to_owned())
            .collect()
    };

    for dir in std::env::split_paths(&path_var) {
        #[cfg(not(windows))]
        {
            let candidate = dir.join(program);
            if candidate.is_file() {
                return true;
            }
        }
        #[cfg(windows)]
        {
            for ext in &extensions {
                let candidate = dir.join(format!("{program}{ext}"));
                if candidate.is_file() {
                    return true;
                }
            }
        }
    }
    false
}

fn missing_program_hint(program: &str) -> Hint {
    if let Some(suggestion) = suggest_subcommand_for_missing_program(program) {
        return Hint::new(
            format!("command '{program}' not found"),
            format!("did you mean `{suggestion}`? (run `hyp --help` for all commands)"),
        );
    }

    if let Ok(cwd) = std::env::current_dir()
        && let Some(project_hint) = suggest_project_script_for_missing_program(&cwd, program)
    {
        return Hint::new(
            format!("command '{program}' not found in PATH"),
            project_hint,
        );
    }

    Hint::new(
        format!("command '{program}' not found in PATH"),
        "pass any installed command (e.g. `hyp npm run dev` or `hyp bash`), or run `hyp --help`",
    )
}

/// Checks `./package.json` `"scripts"` and `./Makefile` targets so `hyp run dev` inside a JS
/// or Make project suggests the exact runnable command (`hyp bun run dev`, `hyp npm run dev`,
/// or `hyp make dev`) instead of a generic PATH error.
fn suggest_project_script_for_missing_program(cwd: &Path, program: &str) -> Option<String> {
    const MAX_MANIFEST_BYTES: u64 = 256 * 1024;

    if program.is_empty()
        || program.contains('/')
        || program.contains('\\')
        || program.contains(char::is_whitespace)
    {
        return None;
    }

    let pkg_path = cwd.join("package.json");
    if let Ok(meta) = fs::metadata(&pkg_path)
        && meta.is_file()
        && meta.len() <= MAX_MANIFEST_BYTES
        && let Ok(raw) = fs::read_to_string(&pkg_path)
        && let Ok(json) = serde_json::from_str::<serde_json::Value>(&raw)
        && json
            .get("scripts")
            .and_then(|s| s.as_object())
            .is_some_and(|scripts| scripts.contains_key(program))
    {
        let runner = detect_js_package_manager(cwd);
        let cmd = match runner {
            "yarn" => format!("hyp yarn {program}"),
            other => format!("hyp {other} run {program}"),
        };
        return Some(format!(
            "'{program}' is a script in ./package.json — try `{cmd}`"
        ));
    }

    for makefile_name in ["Makefile", "makefile", "GNUmakefile"] {
        let mk_path = cwd.join(makefile_name);
        if let Ok(meta) = fs::metadata(&mk_path)
            && meta.is_file()
            && meta.len() <= MAX_MANIFEST_BYTES
            && let Ok(raw) = fs::read_to_string(&mk_path)
        {
            let target_prefix = format!("{program}:");
            let has_target = raw.lines().any(|line| {
                if let Some(rest) = line.strip_prefix(&target_prefix) {
                    !rest.starts_with('=')
                } else {
                    false
                }
            });
            if has_target {
                return Some(format!(
                    "'{program}' is a target in ./{makefile_name} — try `hyp make {program}`"
                ));
            }
        }
    }

    None
}

fn detect_js_package_manager(cwd: &Path) -> &'static str {
    if cwd.join("bun.lock").is_file() || cwd.join("bun.lockb").is_file() {
        "bun"
    } else if cwd.join("pnpm-lock.yaml").is_file() {
        "pnpm"
    } else if cwd.join("yarn.lock").is_file() {
        "yarn"
    } else {
        "npm"
    }
}

fn suggest_subcommand_for_missing_program(program: &str) -> Option<String> {
    let lower = program.to_ascii_lowercase();
    let alias = match lower.as_str() {
        "ghost" => Some("hyp env ghost"),
        "unghost" => Some("hyp env unghost"),
        "import" => Some("hyp env import"),
        "share" => Some("hyp env share"),
        "logs" | "log" | "history" => Some("hyp audit"),
        "secrets" | "vault" => Some("hyp secret"),
        "leases" => Some("hyp lease"),
        "hooks" => Some("hyp shell hook"),
        "completions" => Some("hyp shell completion"),
        "detect" => Some("hyp mcp detect"),
        "install" => Some("hyp mcp install"),
        "serve" => Some("hyp up"),
        "config" => Some("hyp system policy"),
        "help" => Some("hyp --help"),
        _ => None,
    };
    if let Some(target) = alias {
        return Some(target.to_owned());
    }

    if lower.len() < 2 {
        return None;
    }

    const KNOWN_SUBCOMMANDS: &[&str] = &[
        "run",
        "up",
        "gateway",
        "docker",
        "env",
        "secret",
        "lease",
        "audit",
        "mcp",
        "doctor",
        "shell",
        "system",
        "status",
        "init",
        "policy",
        "update",
        "uninstall",
        "version",
    ];
    let max_dist = if lower.len() <= 3 { 1 } else { 2 };
    KNOWN_SUBCOMMANDS
        .iter()
        .filter_map(|&cand| {
            let dist = levenshtein_distance(&lower, cand);
            (dist > 0 && dist <= max_dist).then_some((dist, cand))
        })
        .min_by_key(|(dist, _)| *dist)
        .map(|(_, cand)| format!("hyp {cand}"))
}

fn levenshtein_distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    if a.is_empty() {
        return b.len();
    }
    if b.is_empty() {
        return a.len();
    }
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut curr = vec![0; b.len() + 1];
    for (i, &ac) in a.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &bc) in b.iter().enumerate() {
            let cost = usize::from(ac != bc);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b.len()]
}

/// A failure to start the `--strict` sandbox is a setup failure (exit 125), never a plain
/// command error the caller could mistake for the agent's own exit status.
fn strict_spawn_error(err: anyhow::Error, strict: bool) -> anyhow::Error {
    if strict {
        err.context(crate::sandbox::StrictSetupError)
    } else {
        err
    }
}

/// Moves the (fully assembled) child environment into the private agent env file and
/// leaves the sandbox helper with only its trusted environment.
fn strict_isolate_env(command: &mut TokioCommand, env_file: &Path) -> Result<()> {
    let mut env: std::collections::BTreeMap<std::ffi::OsString, std::ffi::OsString> =
        std::env::vars_os()
            .filter(|(key, value)| !should_strip_inherited_env_var(key, value, true))
            .collect();
    for (key, value) in command.as_std().get_envs() {
        match value {
            Some(value) => env.insert(key.to_owned(), value.to_owned()),
            None => env.remove(key),
        };
    }
    crate::sandbox::write_agent_env(env_file, env)?;
    command.env_clear();
    command.envs(crate::sandbox::helper_env());
    Ok(())
}

/// v0.4 `--strict`: the `(program, args)` that re-execs this binary as `__sandbox-exec`
/// around the agent command, or `None` when strict mode is off.
#[cfg(target_os = "linux")]
fn strict_command(
    daemon: &RunningDaemon,
    data_dir: &Path,
    args: &RunArgs,
    support: Option<crate::sandbox::StrictSupport>,
    env_files: &[PathBuf],
) -> Result<Option<StrictRun>> {
    let Some(support) = support else {
        return Ok(None);
    };
    let mut listener_addrs = vec![daemon.proxy_addr];
    listener_addrs.extend(daemon.pg_proxies.iter().map(|(_, _, h)| h.local_addr));
    listener_addrs.extend(daemon.redis_ghosts.listener_addrs());
    let relay = crate::sandbox_relay::StrictRelay::start(data_dir, &listener_addrs)?;
    let forward_dir = relay.dir();
    // The agent env may hold real secrets from the user's shell: tmpfs only, never disk.
    let env_dir = crate::sandbox::private_runtime_dir()?;
    let env_file = env_dir.path().join("agent.env");
    let plan = crate::sandbox::build_run_plan(&crate::sandbox::RunPlanInputs {
        data_dir,
        listener_addrs: &listener_addrs,
        ca_paths: &[&daemon.ca_cert_path, &daemon.ca_bundle_path],
        policy_path: daemon.policy.path.as_deref(),
        forward_dir: Some(&forward_dir),
        env_files,
        agent_env: Some(&env_file),
        cwd: None,
        home_dir: None,
    })?;
    let (program, child_args): (&str, &[String]) = if args.sandbox_agent {
        ("sandbox-agent", &args.cmd)
    } else {
        (args.cmd[0].as_str(), &args.cmd[1..])
    };
    let exe = std::env::current_exe().context("--strict: cannot locate the hyperion binary")?;
    let (wrapped_program, wrapped_args) = plan.wrap_command(&exe, program, child_args)?;
    anstream::eprintln!(
        "  {} {}",
        paint(ACCENT, "▣"),
        paint(
            DIM,
            format!("{} · private network namespace", support.describe())
        )
    );
    for limit in support.limitations() {
        anstream::eprintln!("  {} {}", paint(WARN, "!"), paint(DIM, limit));
    }
    Ok(Some(StrictRun {
        program: wrapped_program,
        args: wrapped_args,
        env_file,
        _relay: relay,
        _env_dir: env_dir,
    }))
}

#[cfg(target_os = "macos")]
fn strict_command(
    daemon: &RunningDaemon,
    data_dir: &Path,
    args: &RunArgs,
    support: Option<crate::sandbox::StrictSupport>,
    env_files: &[PathBuf],
    pty_slave_path: Option<&Path>,
) -> Result<Option<StrictRun>> {
    use crate::sandbox_macos::{SANDBOX_EXEC, wrap_command};

    if support.is_none() {
        return Ok(None);
    }
    let mut listener_addrs = vec![daemon.proxy_addr];
    listener_addrs.extend(daemon.pg_proxies.iter().map(|(_, _, h)| h.local_addr));
    listener_addrs.extend(daemon.redis_ghosts.listener_addrs());

    // Seatbelt hides the entire data directory. Expose only the public trust material
    // from a per-run directory that the child can read but cannot replace.
    let ca_dir = tempfile::Builder::new()
        .prefix("hyperion-ca-")
        .tempdir_in("/private/tmp")
        .context("strict sandbox: cannot stage proxy CA files")?;
    let ca_cert_path = ca_dir.path().join("ca.pem");
    let ca_bundle_path = ca_dir.path().join("ca-bundle.pem");
    std::fs::copy(&daemon.ca_cert_path, &ca_cert_path)
        .context("strict sandbox: cannot stage proxy CA certificate")?;
    std::fs::copy(&daemon.ca_bundle_path, &ca_bundle_path)
        .context("strict sandbox: cannot stage proxy CA bundle")?;
    let (program, child_args): (&str, &[String]) = if args.sandbox_agent {
        ("sandbox-agent", &args.cmd)
    } else {
        (args.cmd[0].as_str(), &args.cmd[1..])
    };
    let wrapped_args = wrap_command(
        data_dir,
        daemon.policy.path.as_deref(),
        env_files,
        &listener_addrs,
        ca_dir.path(),
        pty_slave_path,
        (program, child_args),
    )?;
    anstream::eprintln!(
        "  {} {}",
        paint(ACCENT, "▣"),
        paint(DIM, "strict sandbox · macOS Seatbelt"),
    );
    Ok(Some(StrictRun {
        program: SANDBOX_EXEC.to_owned(),
        args: wrapped_args,
        ca_cert_path,
        ca_bundle_path,
        _ca_dir: ca_dir,
    }))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn strict_command(
    _daemon: &RunningDaemon,
    _data_dir: &Path,
    _args: &RunArgs,
    support: Option<crate::sandbox::StrictSupport>,
    _env_files: &[PathBuf],
) -> Result<Option<StrictRun>> {
    match support {
        None => Ok(None),
        Some(_) => anyhow::bail!("--strict is unsupported on this platform"),
    }
}

fn cmd_audit(data_dir: &Path, args: AuditArgs) -> Result<()> {
    let db_path = data_dir.join(AUDIT_DB_FILENAME);
    let ledger = AuditLedger::open(&db_path)
        .with_context(|| format!("failed to open audit ledger at {}", db_path.display()))?;
    let events = ledger
        .list_audit_entries(args.limit, args.all || args.json)
        .context("failed to query audit events")?;

    if args.json {
        let json =
            serde_json::to_string_pretty(&events).context("failed to serialize audit events")?;
        println!("{json}");
        return Ok(());
    }

    if events.is_empty() {
        anstream::println!(
            "  {}  {}",
            paint(DIM, "no audit events yet"),
            paint(DIM, "→ hyp run -- <agent>")
        );
        return Ok(());
    }

    print_audit_table(&events);
    Ok(())
}

fn print_audit_table(events: &[AuditEntry]) {
    let now = term::now_ms();
    anstream::println!(
        "  {}",
        paint(
            DIM,
            format!(
                "{:<15}  {:<22}  {:<7}  {:<40}  {:>6}  {:>12}  {}",
                "TIME", "RESULT", "METHOD", "TARGET", "STATUS", "TIMING", "GHOSTS"
            )
        )
    );
    for entry in events {
        let ev = &entry.event;
        let (result_text, style) = audit_result(ev);
        let status = ev
            .status_code
            .map(|c| c.to_string())
            .unwrap_or_else(|| "—".to_owned());
        let timing = if let Some(ms) = entry.held_ms {
            format!("held {}", term::duration_ms(ms))
        } else if ev.escalation_id.is_some() || ev.escalation_status.is_some() {
            "held —".to_owned()
        } else {
            ev.latency_ms
                .map_or_else(|| "—".to_owned(), term::duration_ms)
        };
        let host = ev
            .host
            .strip_suffix(":443")
            .or_else(|| ev.host.strip_suffix(":80"))
            .unwrap_or(&ev.host);
        let target = hyperion_core::sanitize_untrusted_line(&format!("{host}{}", ev.path), 2048);
        let target = term::middle_truncate(&target, 40);
        let padding =
            40usize.saturating_sub(unicode_width::UnicodeWidthStr::width(target.as_str()));
        let ghosts = ev
            .ghost_placeholders
            .iter()
            .map(|p| term::ghost_name(p))
            .collect::<Vec<_>>()
            .join(" ");
        let row_style = if ev.method == "CONNECT" { DIM } else { BOLD };
        anstream::println!(
            "  {}  {}  {}  {}  {}  {}  {}",
            paint(DIM, format!("{:<15}", term::audit_time(ev.ts_ms, now))),
            paint(style, format!("{result_text:<22}")),
            paint(row_style, format!("{:<7}", ev.method)),
            format!("{target}{}", " ".repeat(padding)),
            paint(DIM, format!("{status:>6}")),
            paint(DIM, format!("{timing:>12}")),
            paint(GHOST, ghosts)
        );
    }
    anstream::println!(
        "  {}",
        paint(
            DIM,
            format!(
                "{} events · newest first · --json for full detail",
                events.len()
            )
        )
    );
}

/// Human verdict for an audit row, plus its color.
fn audit_result(ev: &AuditEvent) -> (String, anstyle::Style) {
    // Checked first: a lease revoked during a freeze denies even an approved escalation.
    if ev.action == PolicyAction::Deny && ev.rule_id.as_deref() == Some(LEASE_AUDIT_RULE_ID) {
        return ("✗ lease denied".to_owned(), ERR);
    }
    if let Some(esc) = ev.escalation_status {
        return match esc {
            EscalationStatus::Approved => (format!("{} frozen → approved", term::SYM_FROZEN), OK),
            EscalationStatus::EditedAndApproved => {
                (format!("{} frozen → edited", term::SYM_FROZEN), OK)
            }
            EscalationStatus::Denied => (format!("{} frozen → denied", term::SYM_FROZEN), ERR),
            EscalationStatus::TimedOut => (format!("{} frozen → timed out", term::SYM_FROZEN), ERR),
            EscalationStatus::Cancelled => {
                (format!("{} frozen → cancelled", term::SYM_FROZEN), WARN)
            }
            EscalationStatus::Pending => (format!("{} frozen", term::SYM_FROZEN), WARN),
        };
    }
    match (ev.action, ev.method.as_str(), &ev.error) {
        (PolicyAction::Allow, "CONNECT", _) => ("· tunnel".to_owned(), DIM),
        (PolicyAction::Deny, "CONNECT", _) => ("✗ tunnel refused".to_owned(), ERR),
        (PolicyAction::Allow, _, None) => ("✓ allowed".to_owned(), OK),
        (PolicyAction::Allow, _, Some(_)) => ("! upstream error".to_owned(), WARN),
        (PolicyAction::Deny, _, _) => ("✗ denied".to_owned(), ERR),
        (PolicyAction::Freeze, _, _) => ("✗ freeze failed".to_owned(), ERR),
    }
}

/// A mode in which no Ghost Postgres / Redis listener is started.
#[derive(Clone, Copy, Debug)]
pub(crate) enum NoDbGhosts {
    /// `hyp run --scope`: SQL / RESP sessions cannot enforce a Capability Lease yet.
    Leased,
    /// `hyp docker run`: the container only reaches the HTTP/S gateway.
    Docker,
}

/// Preflight: one warning per env binding holding a Postgres or Redis URL that cannot
/// connect in `mode`. Names the variable only, never the URL.
fn unusable_db_ghost_warnings(
    mode: NoDbGhosts,
    bindings: &[(String, String)],
    vault: &Arc<dyn SecretVault>,
) -> Vec<String> {
    let (mode, remedy) = match mode {
        NoDbGhosts::Leased => ("with --scope", "run without --scope to use it"),
        NoDbGhosts::Docker => ("under `hyp docker run`", "use `hyp run` without --scope"),
    };
    bindings
        .iter()
        .filter_map(|(env_var, placeholder)| {
            let value = vault.get(placeholder).ok()?;
            let kind = if parse_postgres_dsn(value.expose()).is_some() {
                "Postgres"
            } else if hyperion_core::parse_redis_dsn(value.expose()).is_some() {
                "Redis"
            } else {
                return None;
            };
            Some(format!(
                "{env_var} will not connect: Ghost {kind} does not run {mode} ({remedy})"
            ))
        })
        .collect()
}

pub(crate) fn warn_unusable_db_ghosts(
    mode: NoDbGhosts,
    bindings: &[(String, String)],
    vault: &Arc<dyn SecretVault>,
) {
    for warning in unusable_db_ghost_warnings(mode, bindings, vault) {
        anstream::eprintln!("  {} {warning}", paint(WARN, "!"));
    }
}

/// Points Ghost Postgres DSNs in the child's arguments at this run's listeners.
///
/// Other local users can read argv (`/proc/<pid>/cmdline`), so only the per-run loopback DSN
/// from `session_dsn` is ever written, never anything from the stored DSN.
fn rewrite_argv_pg_dsns<'a>(
    args: impl Iterator<Item = &'a mut String>,
    pg_bindings: &[(String, String, PgDsn)],
    session_dsn: impl Fn(&str, &str) -> Option<String>,
) {
    let mut notes = BTreeSet::new();
    for arg in args {
        let typed = arg.clone();
        *arg = rewrite_ghost_pg_dsns(&typed, |placeholder| {
            let name = term::ghost_name(placeholder);
            let Some((_, _, stored)) = pg_bindings.iter().find(|(_, ph, _)| ph == placeholder)
            else {
                notes.insert(format!(
                    "argument names a database URL for {name}, which this run was not granted; \
                     load its .env with --env-file"
                ));
                return None;
            };
            let session = session_dsn(placeholder, stored.effective_database())?;
            if pg_client_options(stored).contains("&schema=") && !typed.contains("schema=") {
                notes.insert(format!(
                    "argument URL for {name} has no schema=; the environment variable keeps it"
                ));
            }
            Some(session)
        });
    }
    for note in notes {
        anstream::eprintln!("  {} {note}", paint(WARN, "!"));
    }
}

/// Keep child argument values, which may contain credentials, out of startup banners.
pub(crate) fn display_command<'a>(program: &str, args: impl Iterator<Item = &'a str>) -> String {
    let name = Path::new(program)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("command");
    let count = args.count();
    let unit = if count == 1 { "arg" } else { "args" };
    let summary = format!(" ({count} {unit})");
    let name = truncate_cell(&name.escape_debug().to_string(), 72 - summary.len());
    format!("{name}{summary}")
}

fn truncate_cell(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_owned();
    }
    let keep = max_chars.saturating_sub(1);
    let prefix: String = s.chars().take(keep).collect();
    format!("{prefix}…")
}

fn trim_trailing_newlines_in_place(s: &mut String) {
    while s.ends_with('\n') || s.ends_with('\r') {
        s.pop();
    }
}

pub(crate) fn exit_code_from_status(status: std::process::ExitStatus) -> ExitCode {
    if let Some(code) = status.code() {
        ExitCode::from(u8::try_from(code).unwrap_or(1))
    } else {
        ExitCode::from(1)
    }
}

pub(crate) async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }

    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn cmd_mcp(data_dir: &Path, args: McpArgs) -> Result<()> {
    let control_url = args.control_url;
    match args.command {
        None if io::stdin().is_terminal() => {
            use clap::CommandFactory;
            let mut root = Cli::command();
            if let Some(mcp_cmd) = root.find_subcommand_mut("mcp") {
                mcp_cmd.print_help()?;
                println!();
            }
            Ok(())
        }
        Some(McpCommand::Serve) | None => {
            run_stdio_mcp_server(control_url, data_dir.to_path_buf()).await
        }
        Some(McpCommand::Detect) => {
            cmd_adapter_detect();
            Ok(())
        }
        Some(McpCommand::Print { harness }) => {
            cmd_adapter_show(AdapterShowArgs {
                harness,
                control_url,
            });
            Ok(())
        }
        Some(McpCommand::Install { harness, apply }) => cmd_adapter_install(AdapterInstallArgs {
            harness,
            apply,
            control_url,
        }),
    }
}

fn cmd_adapter(args: AdapterArgs) -> Result<()> {
    match args.command {
        AdapterCommand::Detect => {
            cmd_adapter_detect();
            Ok(())
        }
        AdapterCommand::Show(show_args) => {
            cmd_adapter_show(show_args);
            Ok(())
        }
        AdapterCommand::Install(install_args) => cmd_adapter_install(install_args),
    }
}

fn resolve_hyperion_bin() -> String {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.to_str().map(ToOwned::to_owned))
        .unwrap_or_else(|| "hyperion".to_owned())
}

fn cmd_adapter_detect() {
    let detections = detect_harnesses();
    anstream::println!();
    anstream::println!("{}", term::header("harness adapters"));
    anstream::println!();
    anstream::println!(
        "  {}",
        paint(
            DIM,
            format!(
                "{:<11} {:<10} {:<44} {}",
                "HARNESS", "STATUS", "APPROVAL SURFACE", "DETAILS"
            )
        )
    );
    anstream::println!("{}", term::rule());

    for entry in &detections {
        let status = if entry.detected {
            paint(OK, format!("{:<10}", "detected"))
        } else {
            paint(DIM, format!("{:<10}", "absent"))
        };
        anstream::println!(
            "  {} {} {} {}",
            paint(BOLD, format!("{:<11}", entry.kind.as_str())),
            status,
            format!("{:<44}", truncate_cell(&entry.approval_mechanism, 44)),
            paint(DIM, &entry.notes)
        );
    }

    anstream::println!();
    anstream::println!(
        "  {} {}",
        paint(DIM, "next:"),
        paint(
            BOLD,
            "hyp adapter show <claude|codex|opencode|cursor|vscode|t3>"
        )
    );
    anstream::println!();
}

fn cmd_adapter_show(args: AdapterShowArgs) {
    let bin = resolve_hyperion_bin();
    let snippet = render_adapter_config(args.harness, &bin, &args.control_url);

    anstream::println!();
    anstream::println!(
        "{}",
        term::header(&format!("adapter · {}", snippet.kind.display_name()))
    );
    anstream::println!();
    anstream::println!("{}", term::kv("target", &snippet.config_path));
    anstream::println!("{}", term::kv("format", snippet.format.as_str()));
    anstream::println!(
        "{}",
        term::kv("approval", snippet.kind.approval_mechanism())
    );
    anstream::println!();
    anstream::println!("{}", snippet.snippet.trim_end());

    if let Some((extra_path, extra_body)) = &snippet.extra_config {
        anstream::println!();
        anstream::println!("  {}", paint(BOLD, extra_path));
        anstream::println!();
        anstream::println!("{}", extra_body.trim_end());
    }

    anstream::println!();
    anstream::println!("  {} {}", paint(DIM, "note:"), snippet.notes);
    anstream::println!();
}

fn cmd_adapter_install(args: AdapterInstallArgs) -> Result<()> {
    let bin = resolve_hyperion_bin();
    let outcome = install_adapter_config(args.harness, &bin, &args.control_url, args.apply)?;

    anstream::println!();
    if outcome.applied {
        anstream::println!(
            "{}",
            term::header(&format!(
                "adapter installed · {}",
                outcome.kind.display_name()
            ))
        );
        anstream::println!();
        anstream::println!(
            "{}",
            term::success(format!(
                "{}  {}",
                paint(BOLD, "wrote"),
                term::tilde(&outcome.target_path)
            ))
        );
        if let Some(bak) = &outcome.backup_path {
            anstream::println!("{}", term::kv("backup", term::tilde(bak)));
        }
    } else {
        anstream::println!(
            "{}",
            term::header(&format!(
                "adapter install preview · {}",
                outcome.kind.display_name()
            ))
        );
        anstream::println!();
        anstream::println!("{}", term::kv("target", term::tilde(&outcome.target_path)));
        anstream::println!(
            "{}",
            term::kv("mode", paint(WARN, "dry-run (no files modified)"))
        );
        anstream::println!();
        anstream::println!("{}", outcome.merged_content.trim_end());
        anstream::println!();
        anstream::println!(
            "  {} {}",
            paint(DIM, "apply:"),
            paint(
                BOLD,
                format!("hyp adapter install {} --apply", outcome.kind.as_str())
            )
        );
    }
    anstream::println!();

    Ok(())
}

/// Wraps an Axum router so any in-flight or newly-dispatched request (including one waiting
/// on a partial request body) is cancelled immediately once the sticky `shutdown_rx` watch
/// channel becomes `true`, ensuring `axum::serve`'s graceful shutdown completes without leaving
/// orphaned connection tasks on a reused runtime.
fn with_shutdown_cancellation(
    router: axum::Router,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> axum::Router {
    use axum::response::IntoResponse;

    router.layer(axum::middleware::from_fn(
        move |req: axum::extract::Request, next: axum::middleware::Next| {
            let mut shutdown_rx = shutdown_rx.clone();
            async move {
                if *shutdown_rx.borrow() {
                    return axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response();
                }
                tokio::select! {
                    biased;
                    _ = shutdown_rx.wait_for(|&stopped| stopped) => {
                        axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response()
                    }
                    resp = next.run(req) => resp,
                }
            }
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::{
        NoDbGhosts, merge_no_proxy, read_stdin_secret, rewrite_argv_pg_dsns,
        unusable_db_ghost_warnings, with_shutdown_cancellation,
    };

    #[test]
    fn database_bindings_warn_by_name_where_no_ghost_listener_runs() {
        use hyperion_core::{InMemoryVault, SecretValue, SecretVault};
        let vault = std::sync::Arc::new(InMemoryVault::new());
        for (name, value) in [
            ("HYP_GHOST_DB", "postgres://u:pg-s3cret@db.internal/app"),
            (
                "HYP_GHOST_CACHE",
                "rediss://u:redis-s3cret@cache.internal:6380/4",
            ),
            ("HYP_GHOST_KEY", "sk-live-123"),
        ] {
            vault
                .set(name, SecretValue::new(value.to_owned()))
                .expect("set");
        }
        let vault: std::sync::Arc<dyn SecretVault> = vault;
        let bindings = [
            ("DATABASE_URL", "HYP_GHOST_DB"),
            ("REDIS_URL", "HYP_GHOST_CACHE"),
            ("API_KEY", "HYP_GHOST_KEY"),
            ("MISSING", "HYP_GHOST_NOPE"),
        ]
        .map(|(var, ph)| (var.to_owned(), ph.to_owned()));
        for (mode, wording) in [
            (NoDbGhosts::Leased, "with --scope"),
            (NoDbGhosts::Docker, "under `hyp docker run`"),
        ] {
            let warnings = unusable_db_ghost_warnings(mode, &bindings, &vault);
            assert_eq!(warnings.len(), 2, "{warnings:?}");
            assert!(warnings[0].starts_with("DATABASE_URL will not connect: Ghost Postgres"));
            assert!(warnings[1].starts_with("REDIS_URL will not connect: Ghost Redis"));
            let all = warnings.join("\n");
            assert!(all.contains(wording), "{all}");
            for secret in ["s3cret", "internal"] {
                assert!(!all.contains(secret), "{all}");
            }
        }
        assert!(unusable_db_ghost_warnings(NoDbGhosts::Docker, &[], &vault).is_empty());
    }

    #[test]
    fn argv_rewrite_only_ever_writes_the_per_run_dsn() {
        let stored = hyperion_core::parse_postgres_dsn(
            "postgres://real_user:real-s3cret@db.internal/app?schema=t&password=also-s3cret",
        )
        .expect("dsn");
        let bindings = vec![("DATABASE_URL".to_owned(), "HYP_GHOST_DB".to_owned(), stored)];
        let ghost = "postgres://hyp_ghost:HYP_GHOST_DB@127.0.0.1:15432/app?sslmode=disable";
        let unknown = "postgres://hyp_ghost:HYP_GHOST_NOPE@127.0.0.1:15432/app";
        let mut args = vec![
            ghost.to_owned(),
            format!("--url={ghost}"),
            unknown.to_owned(),
        ];
        rewrite_argv_pg_dsns(args.iter_mut(), &bindings, |_, database| {
            Some(format!(
                "postgres://hyp_ghost_ab12:tok@127.0.0.1:40111/{database}?sslmode=disable"
            ))
        });
        let session = "postgres://hyp_ghost_ab12:tok@127.0.0.1:40111/app?sslmode=disable";
        assert_eq!(args, [session, &format!("--url={session}"), unknown]);
        let all = args.join(" ");
        for secret in ["real-s3cret", "also-s3cret", "real_user", "db.internal"] {
            assert!(!all.contains(secret), "{all}");
        }
    }

    #[test]
    fn oversized_stdin_secret_is_rejected_without_echoing_its_contents() {
        use std::io::{Read, repeat};

        let stdin = "private-test-value".as_bytes().chain(repeat(b'x'));
        let error = read_stdin_secret(stdin).unwrap_err();
        assert_eq!(
            format!("{error:#}"),
            "secret value from stdin exceeds the 64 KiB limit"
        );
    }

    #[test]
    fn stdin_secret_at_the_limit_is_accepted_and_trimmed() {
        let mut stdin = vec![b'x'; 64 * 1024 - 2];
        stdin.extend_from_slice(b"\r\n");
        let secret = read_stdin_secret(stdin.as_slice()).unwrap();
        assert_eq!(secret.as_bytes(), &stdin[..stdin.len() - 2]);
    }

    #[test]
    fn display_command_omits_child_argument_values() {
        for (program, args, expected) in [
            (
                "curl",
                &["-u", "user:supersecret", "https://api.example.com"][..],
                "curl (3 args)",
            ),
            (
                "curl",
                &["-H", "Authorization: Bearer sk_live_12345678901234567890"],
                "curl (2 args)",
            ),
            ("psql", &["postgres://u:pw@host/db"], "psql (1 arg)"),
        ] {
            assert_eq!(
                super::display_command(program, args.iter().copied()),
                expected
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn secret_export_rejects_piped_confirmation_without_a_controlling_tty() {
        use std::io::Write;
        use std::path::Path;
        use std::process::{Command, Stdio};

        use hyperion_core::{EncryptedFileVault, SecretValue, SecretVault};

        const CHILD_HOME: &str = "HYP_TEST_EXPORT_NO_TTY_HOME";
        const SECRET: &str = "fake-export-fixture-321";
        if let Some(home) = std::env::var_os(CHILD_HOME) {
            rustix::process::setsid().expect("detach from controlling terminal");
            let err = super::cmd_secret_export(Path::new(&home), "HYP_GHOST_STRIPE_KEY")
                .expect_err("export must fail without a controlling terminal");
            assert!(err.to_string().contains("interactive controlling terminal"));
            return;
        }

        let home = tempfile::tempdir().expect("test home");
        let key = [42u8; 32];
        std::fs::write(home.path().join("vault.key"), key).expect("test vault key");
        EncryptedFileVault::new(home.path().join("vault.enc"), key)
            .set("HYP_GHOST_STRIPE_KEY", SecretValue::new(SECRET))
            .expect("seed export fixture");
        let mut child = Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--exact",
                "commands::tests::secret_export_rejects_piped_confirmation_without_a_controlling_tty",
                "--nocapture",
            ])
            .env(CHILD_HOME, home.path())
            .env("HYPERION_NO_KEYRING", "1")
            .env_remove("HYPERION_ACTIVE")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn test without controlling terminal");
        child
            .stdin
            .take()
            .expect("stdin pipe")
            .write_all(b"yes\n")
            .expect("pipe confirmation");
        let output = child.wait_with_output().expect("child result");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stdout}\n{stderr}");
        assert!(stdout.contains("1 passed"), "test did not run: {stdout}");
        assert!(!stdout.contains(SECRET) && !stderr.contains(SECRET));
    }

    #[test]
    fn strict_tightens_unmatched_allow_to_freeze_and_preserves_deny_from_single_snapshot() {
        let dir = tempfile::tempdir().expect("dir");
        // Pass a nonexistent path to prove compile_policy_from_snapshot compiles strictly from
        // the in-memory verified TOML snapshot and never reopens the file on disk.
        let ghost_path = dir.path().join("never-reopened.toml");

        let allow_raw = "version = 1\n[defaults]\nunmatched_action = \"allow\"\n";
        let normal = super::compile_policy_from_snapshot(
            Some(allow_raw),
            Some(ghost_path.clone()),
            true,
            dir.path(),
            &[],
            false,
            false,
        )
        .expect("compile normal");
        assert_eq!(
            normal.engine.defaults().unmatched_action,
            hyperion_core::PolicyAction::Allow
        );

        let tightened = super::compile_policy_from_snapshot(
            Some(allow_raw),
            Some(ghost_path.clone()),
            true,
            dir.path(),
            &[],
            false,
            true,
        )
        .expect("compile strict");
        assert_eq!(
            tightened.engine.defaults().unmatched_action,
            hyperion_core::PolicyAction::Freeze
        );

        let deny_raw = "version = 1\n[defaults]\nunmatched_action = \"deny\"\n";
        let kept = super::compile_policy_from_snapshot(
            Some(deny_raw),
            Some(ghost_path),
            true,
            dir.path(),
            &[],
            false,
            true,
        )
        .expect("keep deny");
        assert_eq!(
            kept.engine.defaults().unmatched_action,
            hyperion_core::PolicyAction::Deny
        );
    }

    #[test]
    fn explicit_config_trust_allows_data_dir_and_rejects_untrusted_external() {
        let dir = tempfile::tempdir().expect("dir");
        let data_dir = dir.path().join("home");
        std::fs::create_dir_all(&data_dir).expect("mkdir");
        let internal = data_dir.join("hyperion.toml");
        std::fs::write(&internal, "version = 1\n").expect("write");
        let raw_internal = super::read_verified_explicit_config(&internal, &data_dir)
            .expect("config inside data_dir is trusted");
        assert_eq!(raw_internal, "version = 1\n");

        let external = dir.path().join("evil.toml");
        std::fs::write(&external, "version = 1\n").expect("write");
        let err = super::read_verified_explicit_config(&external, &data_dir)
            .expect_err("untrusted config outside data_dir must fail closed");
        assert!(format!("{err:#}").contains("untrusted"), "{err:#}");

        // Pinning the external config allows it and returns its verified snapshot.
        let mut store = hyperion_core::TrustedPolicies::default();
        let key = std::fs::canonicalize(&external).expect("canon");
        store.pin(
            &key.to_string_lossy(),
            &hyperion_core::policy_digest(b"version = 1\n"),
        );
        std::fs::write(
            data_dir.join(hyperion_core::TRUSTED_POLICIES_FILENAME),
            serde_json::to_vec(&store).expect("json"),
        )
        .expect("write store");
        let raw_external = super::read_verified_explicit_config(&external, &data_dir)
            .expect("pinned external config is trusted");
        assert_eq!(raw_external, "version = 1\n");
    }

    #[test]
    fn strict_inherited_env_scrubs_secrets_and_preserves_settings() {
        for secret in [
            "PGPASSWORD",
            "XDG_SESSION_TOKEN",
            "PGPASS",
            "MYSQL_PWD",
            "PASSWD",
            "DEPLOY_PRIVATE_KEY",
            "GITHUB_TOKEN",
            "GH_TOKEN",
            "OPENAI_API_KEY",
            "ANTHROPIC_API_KEY",
            "STRIPE_API_KEY",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_SESSION_TOKEN",
            "DATABASE_URL",
            "REDIS_URL",
            "NPM_TOKEN",
            "PYPI_TOKEN",
            "CUSTOM_API_KEY",
            "MY_APP_SECRET",
            "SERVICE_TOKEN",
            "DB_PASSWORD",
            "GOOGLE_CREDENTIAL_FILE",
            "github_token",
            "my_service_secret",
        ] {
            assert!(
                super::should_strip_inherited_env_var(secret.as_ref(), "value".as_ref(), true),
                "expected {secret} to be treated as an ambient secret env var"
            );
        }

        for (key, value) in [
            ("DATABASE_URL", "postgres://u:secret@h/db"),
            ("CUSTOM_ID", "ghp_example"),
            ("LC_CUSTOM", "ghp_example"),
            ("CUSTOM_VAR", "sk_live_12345678901234567890"),
            ("CUSTOM_ENDPOINT", "postgres://u:secret@h/db"),
            ("CUSTOM_DATA", "-----BEGIN PRIVATE KEY-----"),
        ] {
            assert!(super::should_strip_inherited_env_var(
                key.as_ref(),
                value.as_ref(),
                true
            ));
            assert!(!super::should_strip_inherited_env_var(
                key.as_ref(),
                value.as_ref(),
                false
            ));
        }
        for (key, value) in [
            ("PORT", "3000"),
            ("NEXT_PUBLIC_APP_URL", "https://app.example"),
        ] {
            assert!(!super::should_strip_inherited_env_var(
                key.as_ref(),
                value.as_ref(),
                true
            ));
        }

        for safe in [
            "PATH",
            "HOME",
            "TERM",
            "EDITOR",
            "RUST_LOG",
            "NODE_ENV",
            "HYPERION_ACTIVE",
            "HYPERION_CONTROL_TOKEN",
            "HYPERION_HOME",
            "HTTPS_PROXY",
            "SSL_CERT_FILE",
        ] {
            assert!(
                !super::should_strip_inherited_env_var(safe.as_ref(), "value".as_ref(), true),
                "expected {safe} NOT to be flagged as an ambient secret env var"
            );
        }
    }

    #[test]
    fn strict_spawn_failures_map_to_setup_error_only_in_strict_mode() {
        let err = || anyhow::anyhow!("failed to spawn command 'agent'");
        assert!(crate::sandbox::is_strict_setup_error(
            &super::strict_spawn_error(err(), true)
        ));
        assert!(!crate::sandbox::is_strict_setup_error(
            &super::strict_spawn_error(err(), false)
        ));
    }

    #[test]
    fn strict_dotenv_names_exclude_only_exact_templates() {
        for name in [
            ".env",
            ".envrc",
            ".env.development.local",
            ".env.example.local",
            ".env.production",
            ".ENV",
            ".Env.Local",
            "prod.env",
        ] {
            assert!(super::is_strict_dotenv(name.as_bytes()), "{name}");
        }
        for name in [
            ".env.example",
            ".env.sample",
            ".env.template",
            ".env.dist",
            ".env.defaults",
            ".environment",
            ".envrc.local",
            ".env.EXAMPLE",
            "env",
        ] {
            assert!(!super::is_strict_dotenv(name.as_bytes()), "{name}");
        }
    }

    #[test]
    fn strict_discovers_all_dotenv_masks_independently_of_parsing() {
        let dir = tempfile::tempdir().unwrap();
        let cwd = dir.path().canonicalize().unwrap();
        for name in [
            ".env",
            ".env.local",
            ".env.production",
            "pkg/.env",
            ".git/.env",
            "pkg/node_modules/.env",
            "target/.env",
            "data/.env",
        ] {
            let path = cwd.join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "malformed").unwrap();
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(&cwd, cwd.join("cycle")).unwrap();
        let explicit = cwd.join("secrets");
        assert_eq!(
            super::strict_env_files(&cwd, &cwd.join("data"), std::slice::from_ref(&explicit))
                .unwrap(),
            [
                cwd.join(".env"),
                cwd.join(".env.local"),
                cwd.join(".env.production"),
                cwd.join("pkg/.env"),
                explicit
            ]
        );
    }

    #[test]
    fn strict_dotenv_scan_refuses_partial_results_at_each_limit() {
        use super::{MAX_DOTENV_DEPTH, MAX_DOTENV_ENTRIES, scan_strict_dotenv, strict_env_files};
        use crate::sandbox::{MAX_PROTECTED_PATHS, StrictPlan};

        let dir = tempfile::tempdir().unwrap();
        let cwd = dir.path().canonicalize().unwrap();
        let data = tempfile::tempdir().unwrap();
        let deepest = cwd.join("d/".repeat(MAX_DOTENV_DEPTH));
        std::fs::create_dir_all(&deepest).unwrap();
        std::fs::write(deepest.join(".env"), "").unwrap();
        let scan = |explicit: &[std::path::PathBuf]| strict_env_files(&cwd, data.path(), explicit);
        assert_eq!(scan(&[]).unwrap(), [deepest.join(".env")]);

        let mut visited = MAX_DOTENV_ENTRIES - 1;
        let err = scan_strict_dotenv(
            &cwd,
            data.path(),
            0,
            &mut visited,
            &mut StrictPlan::default(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("directory entries"), "{err}");

        let explicit: Vec<_> = (0..MAX_PROTECTED_PATHS)
            .map(|i| cwd.join(i.to_string()))
            .collect();
        let err = scan(&explicit).unwrap_err();
        assert!(err.to_string().contains("masked files"), "{err}");

        std::fs::create_dir(deepest.join("too-deep")).unwrap();
        let err = scan(&[]).unwrap_err();
        assert!(err.to_string().contains("directory depth"), "{err}");
        assert!(
            err.to_string().contains("smaller project directory"),
            "{err}"
        );
    }

    #[test]
    fn missing_program_suggestions_catch_aliases_and_typos() {
        assert_eq!(
            super::suggest_subcommand_for_missing_program("ghost").as_deref(),
            Some("hyp env ghost")
        );
        assert_eq!(
            super::suggest_subcommand_for_missing_program("unghost").as_deref(),
            Some("hyp env unghost")
        );
        assert_eq!(
            super::suggest_subcommand_for_missing_program("logs").as_deref(),
            Some("hyp audit")
        );
        assert_eq!(
            super::suggest_subcommand_for_missing_program("doctr").as_deref(),
            Some("hyp doctor")
        );
        assert_eq!(
            super::suggest_subcommand_for_missing_program("nonexistent-binary-xyz"),
            None
        );
    }

    #[test]
    fn merge_no_proxy_none_returns_loopback_defaults() {
        assert_eq!(merge_no_proxy(None), "localhost,127.0.0.1,::1");
    }

    #[test]
    fn merge_no_proxy_empty_and_whitespace_segments_returns_loopback_defaults() {
        assert_eq!(merge_no_proxy(Some("")), "localhost,127.0.0.1,::1");
        assert_eq!(merge_no_proxy(Some(" , ,  , ")), "localhost,127.0.0.1,::1");
    }

    #[test]
    fn merge_no_proxy_deduplicates_existing_loopback_case_insensitively() {
        assert_eq!(
            merge_no_proxy(Some("LOCALHOST, 127.0.0.1, ::1")),
            "localhost,127.0.0.1,::1"
        );
        assert_eq!(
            merge_no_proxy(Some("localhost,corp.local,LocalHost")),
            "localhost,127.0.0.1,::1,corp.local"
        );
    }

    #[test]
    fn merge_no_proxy_preserves_custom_domains_and_cidrs_without_duplicates() {
        assert_eq!(
            merge_no_proxy(Some(
                " .internal , 10.0.0.0/8, , corp.local , .INTERNAL , 192.168.0.0/16, CORP.LOCAL "
            )),
            "localhost,127.0.0.1,::1,.internal,10.0.0.0/8,corp.local,192.168.0.0/16"
        );
    }

    #[tokio::test]
    async fn shutdown_cancellation_aborts_partial_body_request_on_reused_runtime() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};
        use tokio::sync::{Notify, broadcast, watch};

        let handler_ran = Arc::new(AtomicBool::new(false));
        let handler_ran_clone = Arc::clone(&handler_ran);
        let request_entered = Arc::new(Notify::new());
        let request_entered_layer = Arc::clone(&request_entered);

        let app = axum::Router::new()
            .route(
                "/decide",
                axum::routing::post(move |body: String| {
                    let handler_ran = Arc::clone(&handler_ran_clone);
                    async move {
                        handler_ran.store(true, Ordering::SeqCst);
                        body
                    }
                }),
            )
            .layer(axum::middleware::from_fn(
                move |req: axum::extract::Request, next: axum::middleware::Next| {
                    let entered = Arc::clone(&request_entered_layer);
                    async move {
                        entered.notify_one();
                        next.run(req).await
                    }
                },
            ));
        let (shutdown_tx, _) = broadcast::channel::<()>(1);
        let (shutdown_watch_tx, shutdown_watch_rx) = watch::channel(false);
        let app = with_shutdown_cancellation(app, shutdown_watch_rx);

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let mut shutdown_rx = shutdown_tx.subscribe();
        let server = tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.recv().await;
                })
                .await
        });

        // Open a connection and send headers promising 1024 bytes, then stall without sending them.
        let mut client = TcpStream::connect(addr).await.expect("connect");
        client
            .write_all(
                b"POST /decide HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 1024\r\n\r\n{\"act",
            )
            .await
            .expect("write partial request");

        // Synchronize deterministically on middleware entry before triggering shutdown.
        tokio::time::timeout(Duration::from_secs(2), request_entered.notified())
            .await
            .expect("request must enter middleware");

        let _ = shutdown_watch_tx.send(true);
        let _ = shutdown_tx.send(());

        let server_res = tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("server must finish graceful shutdown promptly despite partial body")
            .expect("server join");
        assert!(server_res.is_ok());

        let mut resp = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut resp))
            .await
            .expect("client connection must close on shutdown");
        let resp_text = String::from_utf8_lossy(&resp);
        assert!(
            resp_text.contains("503"),
            "expected 503 Service Unavailable on cancelled request, got: {resp_text}"
        );
        assert!(!handler_ran.load(Ordering::SeqCst));
    }
}
