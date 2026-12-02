use std::collections::HashSet;
use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use hyperion_core::{
    AuditEvent, AuditLedger, CA_BUNDLE_ENV_VARS, CapabilityTokenService, EscalationStatus,
    GHOST_PLACEHOLDER_PREFIX, PROXY_ENV_VARS, PolicyAction, SecretValue, SecretVault,
};
use hyperion_proxy::{
    ControlState, DEFAULT_CA_CACHE_SIZE, EscalationCoordinator, HyperionProxyHandler,
    LEASE_AUDIT_RULE_ID, LocalCa, ProxyShared, local_router, relay_router, start_proxy,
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
    InitArgs, McpArgs, PromptArgs, RunArgs, SecretArgs, SecretCommand, SecretRmArgs, SecretSetArgs,
    UpArgs,
};
use crate::env_cmd::cmd_env;
use crate::lease_cmd::{DEFAULT_SESSION_LEASE_TTL, SessionLease, cmd_lease};
use crate::mcp::run_stdio_mcp_server;
use crate::popup::{ResolvedSurface, SurfaceContext, resolve_surface};
use crate::prompt::{PromptOutcome, run_prompt_standalone};
use crate::pty::{PtyRunConfig, run_child_in_pty};
use crate::storage::{
    AUDIT_DB_FILENAME, CONFIG_FILENAME, STARTER_CONFIG_TOML, ensure_data_dir,
    load_env_file_vault_with_auto, load_policy_engine_with_options, normalize_secret_name,
    open_vault, parse_secret_binding, resolve_data_dir,
};
use crate::term::{self, ACCENT, BOLD, DIM, ERR, GHOST, Hint, LINK, OK, SessionStats, WARN, paint};
use crate::tunnel::{DEFAULT_TUNNEL_STARTUP_TIMEOUT, TunnelHandle};
use crate::ui::ui_static_router;

/// Loopback entries always included in `NO_PROXY` / `no_proxy` so local dev servers
/// and Hyperion's own control plane never loop back through the MITM proxy.
const LOOPBACK_NO_PROXY_ENTRIES: [&str; 3] = ["localhost", "127.0.0.1", "::1"];

/// Environment variables injected into child processes to bypass the proxy for loopback targets.
pub const NO_PROXY_ENV_VARS: [&str; 2] = ["NO_PROXY", "no_proxy"];

/// Additional runtime CA bundle environment variables injected alongside
/// [`hyperion_core::CA_BUNDLE_ENV_VARS`] (e.g. Deno/Bun coverage).
pub const EXTRA_CA_BUNDLE_ENV_VARS: [&str; 1] = ["DENO_CERT"];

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
        Command::Init(args) => {
            cmd_init(&data_dir, args)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Secret(args) => {
            cmd_secret(&data_dir, args)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Env(args) => {
            cmd_env(&data_dir, args)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Up(args) => {
            cmd_up(&data_dir, args).await?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Run(args) => cmd_run(&data_dir, args).await,
        Command::Audit(args) => {
            cmd_audit(&data_dir, args)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Lease(args) => cmd_lease(&data_dir, args),
        Command::Gateway(args) => {
            crate::gateway_cmd::cmd_gateway(&data_dir, args).await?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Mcp(args) => {
            cmd_mcp(args).await?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Adapter(args) => {
            cmd_adapter(args)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Prompt(args) => cmd_prompt(args).await,
        Command::External(cmd) => {
            if cmd.is_empty() {
                bail!("missing command to execute");
            }
            let default_addr: SocketAddr = "127.0.0.1:0".parse()?;
            let args = RunArgs {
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
                sandbox_agent: false,
                no_pty: false,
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
                cmd,
            };
            cmd_run(&data_dir, args).await
        }
    }
}

async fn cmd_prompt(args: PromptArgs) -> Result<ExitCode> {
    let outcome =
        run_prompt_standalone(&args.escalation_id, &args.url, args.token_file.as_deref()).await?;

    match outcome {
        PromptOutcome::Decided(_)
        | PromptOutcome::ResolvedExternally(_)
        | PromptOutcome::Dismissed
        | PromptOutcome::Expired => Ok(ExitCode::SUCCESS),
    }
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
        paint(BOLD, "hyperion secret set OPENAI_API_KEY"),
        paint(DIM, "store a real key; agents only ever see a ghost")
    );
    anstream::println!(
        "    {}  {}  {}",
        paint(ACCENT, "2"),
        paint(
            BOLD,
            "hyperion run -s OPENAI_API_KEY=OPENAI_API_KEY -- <agent>"
        ),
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
        SecretCommand::Set(set_args) => cmd_secret_set(data_dir, set_args),
        SecretCommand::List => cmd_secret_list(data_dir),
        SecretCommand::Rm(rm_args) => cmd_secret_rm(data_dir, rm_args),
    }
}

fn cmd_secret_set(data_dir: &Path, args: SecretSetArgs) -> Result<()> {
    let (_name, placeholder) = normalize_secret_name(&args.name)?;

    let raw_secret: Zeroizing<String> = if let Some(val) = args.value {
        Zeroizing::new(val)
    } else if args.from_stdin {
        let mut buf = Zeroizing::new(String::new());
        io::stdin()
            .read_to_string(&mut buf)
            .context("failed to read secret value from stdin")?;
        trim_trailing_newlines_in_place(&mut buf);
        buf
    } else {
        anstream::eprint!(
            "  {} {} {} ",
            paint(ACCENT, "?"),
            paint(
                BOLD,
                format!("value for {}", term::ghost_name(&placeholder))
            ),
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
            format!(
                "secret value for {} cannot be empty",
                term::ghost_name(&placeholder)
            ),
            "paste the real key at the prompt, or pipe it in with --from-stdin",
        )
        .into());
    }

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
        paint(DIM, format!("hyperion run -s {name}={name} -- <agent>"))
    );
    Ok(())
}

fn cmd_secret_list(data_dir: &Path) -> Result<()> {
    let vault = open_vault(data_dir)?;
    let keys = vault.list().context("failed to list secrets from vault")?;

    if keys.is_empty() {
        anstream::println!(
            "  {}  {}",
            paint(DIM, "no secrets stored yet"),
            paint(DIM, "→ hyperion secret set <NAME>")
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
            "see what is stored with: hyperion secret list",
        )
        .into())
    }
}

pub(crate) struct RunningDaemon {
    pub(crate) proxy_addr: SocketAddr,
    pub(crate) control_addr: SocketAddr,
    relay_addr: Option<SocketAddr>,
    tunnel: Option<TunnelHandle>,
    pub(crate) ca_cert_path: PathBuf,
    coordinator: Arc<EscalationCoordinator>,
    shutdown_tx: broadcast::Sender<()>,
    server_task: JoinHandle<Result<()>>,
    feed: term::Feed,
    policy: PolicyInfo,
    surface: ResolvedSurface,
}

/// What the banner says about the active policy.
struct PolicyInfo {
    path: Option<PathBuf>,
    rule_count: usize,
    unmatched: PolicyAction,
    presets: Vec<String>,
    default_preset_auto_applied: bool,
}

impl RunningDaemon {
    fn tunnel_url(&self) -> Option<&str> {
        self.tunnel.as_ref().map(TunnelHandle::public_url)
    }

    /// Stops the daemon and returns the session stats once the feed has drained.
    pub(crate) async fn shutdown(self) -> Result<SessionStats> {
        if let Some(tunnel) = self.tunnel {
            tunnel.shutdown().await;
        }
        self.coordinator.cancel_all_pending();
        let _ = self.shutdown_tx.send(());
        let server_result = self
            .server_task
            .await
            .context("daemon background task panicked")?;
        // Dropping the last coordinator handle closes the event channel, letting the feed
        // render any final audit rows (e.g. cancelled escalations) before it exits.
        drop(self.coordinator);
        let stats = self.feed.finish(Duration::from_millis(500)).await;
        server_result.map(|()| stats)
    }

    /// Builds a crisp 1-line summary title for `hyperion run` (active preset + ghost count).
    fn run_summary_title(&self, ghosts: &[(String, String)], auto_env_loaded: bool) -> String {
        let mut parts: Vec<String> = vec!["session".to_owned()];
        if self.policy.default_preset_auto_applied {
            parts.push("default preset".to_owned());
        } else if !self.policy.presets.is_empty() {
            parts.push(format!("preset: {}", self.policy.presets.join(", ")));
        }
        if !ghosts.is_empty() {
            let noun = if ghosts.len() == 1 { "ghost" } else { "ghosts" };
            if auto_env_loaded {
                parts.push(format!("{} {noun} (auto .env)", ghosts.len()));
            } else {
                parts.push(format!("{} {noun}", ghosts.len()));
            }
        }
        parts.join(&format!(" {} ", paint(DIM, "·")))
    }

    /// Prints the session banner (addresses, policy, optional ghost bindings, plaintext config
    /// names from `.env`, and optional session lease).
    pub(crate) fn print_banner(
        &self,
        title: &str,
        ghosts: &[(String, String)],
        config_env: &[(String, SecretValue)],
        auto_env_loaded: bool,
        lease: Option<&SessionLease>,
    ) {
        let proxy = format!("http://{}", self.proxy_addr);
        let dashboard = paint(LINK, format!("http://{}", self.control_addr));
        self.print_banner_with(
            title,
            &[("proxy", proxy), ("dashboard", dashboard)],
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
        address_rows: &[(&str, String)],
        ghosts: &[(String, String)],
        config_env: &[(String, SecretValue)],
        auto_env_loaded: bool,
        lease: Option<&SessionLease>,
    ) {
        anstream::eprintln!();
        anstream::eprintln!("{}", term::header(title));
        anstream::eprintln!();
        for (key, value) in address_rows {
            anstream::eprintln!("{}", term::kv(key, value));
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
            PolicyAction::Allow => paint(DIM, "unmatched → allow"),
            PolicyAction::Deny => paint(WARN, "unmatched → deny"),
            PolicyAction::Freeze => paint(WARN, "unmatched → freeze"),
        };
        let source = self
            .policy
            .path
            .as_ref()
            .map(|p| term::tilde(p))
            .unwrap_or_else(|| "built-in defaults".to_owned());
        let sep = paint(DIM, "·");
        let policy_desc = if self.policy.default_preset_auto_applied {
            format!("{source} {sep} default preset {sep} {rules} {sep} {unmatched}")
        } else if !self.policy.presets.is_empty() {
            let preset_list = self.policy.presets.join(", ");
            format!("{source} {sep} preset: {preset_list} {sep} {rules} {sep} {unmatched}")
        } else {
            format!("{source} {sep} {rules} {sep} {unmatched}")
        };
        anstream::eprintln!("{}", term::kv("policy", policy_desc));
        if !ghosts.is_empty() {
            const MAX_PREVIEW: usize = 3;
            let mut preview_names: Vec<String> = ghosts
                .iter()
                .take(MAX_PREVIEW)
                .map(|(env_var, _)| paint(GHOST, env_var))
                .collect();
            if ghosts.len() > MAX_PREVIEW {
                preview_names.push(paint(DIM, format!("+{} more", ghosts.len() - MAX_PREVIEW)));
            }
            let count = format!("{} loaded", ghosts.len());
            let origin = if auto_env_loaded { " (auto .env)" } else { "" };
            anstream::eprintln!(
                "{}",
                term::kv(
                    "ghosts",
                    format!("{count}{origin} {sep} {}", preview_names.join(", "))
                )
            );
        }
        if let Some(lease) = lease {
            anstream::eprintln!("{}", term::kv("lease", lease.banner()));
        }
        if !config_env.is_empty() {
            // Names only: these values are non-secret config, but the banner never prints values.
            const MAX_PREVIEW: usize = 3;
            let mut preview_names: Vec<String> = config_env
                .iter()
                .take(MAX_PREVIEW)
                .map(|(env_var, _)| paint(DIM, env_var))
                .collect();
            if config_env.len() > MAX_PREVIEW {
                preview_names.push(paint(
                    DIM,
                    format!("+{} more", config_env.len() - MAX_PREVIEW),
                ));
            }
            anstream::eprintln!(
                "{}",
                term::kv(
                    "config",
                    format!(
                        "{} plaintext {sep} {}",
                        config_env.len(),
                        preview_names.join(", ")
                    )
                )
            );
        }
        anstream::eprintln!();
    }
}

pub(crate) struct DaemonStartParams<'a> {
    pub(crate) data_dir: &'a Path,
    pub(crate) config_path: Option<&'a Path>,
    pub(crate) presets: &'a [String],
    pub(crate) no_default_preset: bool,
    pub(crate) proxy_addr: SocketAddr,
    /// Already-bound proxy listener; when set, `proxy_addr` is ignored.
    pub(crate) proxy_listener: Option<TcpListener>,
    pub(crate) control_addr: SocketAddr,
    pub(crate) relay_addr: Option<SocketAddr>,
    pub(crate) public_url: Option<&'a str>,
    pub(crate) tunnel: bool,
    pub(crate) surface: ResolvedSurface,
    pub(crate) vault: Arc<dyn SecretVault>,
    /// Capability Lease every proxied request must satisfy (`hyperion run --lease-scope`).
    pub(crate) session_lease_id: Option<&'a str>,
    /// Run the proxy as a lease-authenticated gateway data plane (`hyperion gateway`,
    /// `hyperion docker run`). The control plane must then be on loopback.
    pub(crate) gateway: bool,
}

pub(crate) async fn start_daemon(params: DaemonStartParams<'_>) -> Result<RunningDaemon> {
    if params.tunnel && params.public_url.is_some() {
        bail!("--tunnel cannot be combined with --public-url");
    }
    // CRITICAL SECURITY INVARIANT: the gateway's data plane may face containers or the
    // network, but its control plane (approvals, audit, events) stays on host loopback.
    if params.gateway && !params.control_addr.ip().is_loopback() {
        bail!(
            "refusing to bind the gateway control plane on non-loopback address {}",
            params.control_addr
        );
    }

    ensure_data_dir(params.data_dir)?;

    let loaded_policy = load_policy_engine_with_options(
        params.config_path,
        params.data_dir,
        params.presets,
        params.no_default_preset,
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
    let ca = LocalCa::load_or_generate(params.data_dir)
        .with_context(|| format!("failed to load local CA in {}", params.data_dir.display()))?;
    let ca_cert_path = ca.cert_pem_path().to_path_buf();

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

    let mut shared = ProxyShared::new(
        Arc::new(policy),
        params.vault,
        Arc::clone(&coordinator),
        ledger,
    );
    if let Some(lease_id) = params.session_lease_id {
        shared = shared.with_session_lease(lease_id);
    }
    if params.gateway {
        shared = shared.with_gateway_mode();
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
    let control_state = ControlState::new(Arc::clone(&coordinator));
    let ui_router = ui_static_router();
    let local_app = local_router(control_state.clone(), Some(ui_router.clone()));

    let mut control_rx = shutdown_tx.subscribe();
    let mut proxy_rx = shutdown_tx.subscribe();
    let mut relay_rx = shutdown_tx.subscribe();

    let server_task = tokio::spawn(async move {
        let control_fut = async move {
            axum::serve(control_listener, local_app)
                .with_graceful_shutdown(async move {
                    let _ = control_rx.recv().await;
                })
                .await
                .context("control-plane server error")
        };

        let handler = HyperionProxyHandler::new(shared);
        let proxy_fut = async move {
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
        };

        if let Some(relay_listener) = relay_listener {
            let relay_app = relay_router(control_state, Some(ui_router));
            let relay_fut = async move {
                axum::serve(relay_listener, relay_app)
                    .with_graceful_shutdown(async move {
                        let _ = relay_rx.recv().await;
                    })
                    .await
                    .context("relay server error")
            };

            let (proxy_res, control_res, relay_res) =
                tokio::join!(proxy_fut, control_fut, relay_fut);
            proxy_res?;
            control_res?;
            relay_res?;
        } else {
            let (proxy_res, control_res) = tokio::join!(proxy_fut, control_fut);
            proxy_res?;
            control_res?;
        }

        Ok(())
    });

    let tunnel = if params.tunnel {
        let relay_addr = bound_relay_addr
            .context("internal error: relay listener must be bound when --tunnel is enabled")?;
        match TunnelHandle::start(relay_addr, DEFAULT_TUNNEL_STARTUP_TIMEOUT).await {
            Ok(handle) => Some(handle),
            Err(err) => {
                coordinator.cancel_all_pending();
                let _ = shutdown_tx.send(());
                let _ = server_task.await;
                return Err(err);
            }
        }
    } else {
        None
    };

    let control_url = format!("http://{bound_control_addr}");
    let base_url = if let Some(ref tunnel) = tunnel {
        tunnel.public_url().trim_end_matches('/').to_owned()
    } else if let Some(url) = params.public_url {
        url.trim_end_matches('/').to_owned()
    } else {
        control_url.clone()
    };
    let feed = term::Feed::spawn_with_surface(
        coordinator.subscribe(),
        base_url,
        control_url,
        params.surface,
        params.data_dir.to_path_buf(),
    );

    Ok(RunningDaemon {
        proxy_addr: bound_proxy_addr,
        control_addr: bound_control_addr,
        relay_addr: bound_relay_addr,
        tunnel,
        ca_cert_path,
        coordinator,
        shutdown_tx,
        server_task,
        feed,
        policy: policy_info,
        surface: params.surface,
    })
}

pub(crate) fn warn_auto_dotenv(reason: &str) {
    anstream::eprintln!(
        "  {} {}",
        paint(WARN, "!"),
        paint(
            DIM,
            format!(
                "skipped ./.env ({reason}); pass --env-file .env to require it or --no-env-file to silence"
            )
        )
    );
}

async fn cmd_up(data_dir: &Path, args: UpArgs) -> Result<()> {
    ensure_initialized(data_dir, false)?;
    let base_vault = open_vault(data_dir)?;
    let loaded_env = load_env_file_vault_with_auto(&args.env_files, args.no_env_file, base_vault)?;
    if let Some(ref warning) = loaded_env.auto_dotenv_warning {
        warn_auto_dotenv(warning);
    }
    let surface_ctx = SurfaceContext::detect(args.no_popup, false);
    let surface = resolve_surface(args.surface, &surface_ctx);
    let daemon = start_daemon(DaemonStartParams {
        data_dir,
        config_path: args.config.as_deref(),
        presets: &args.presets,
        no_default_preset: args.no_default_preset,
        proxy_addr: args.proxy_addr,
        proxy_listener: None,
        control_addr: args.control_addr,
        relay_addr: args.relay_addr,
        public_url: args.public_url.as_deref(),
        tunnel: args.tunnel,
        surface,
        vault: loaded_env.vault,
        session_lease_id: None,
        gateway: false,
    })
    .await?;

    // `hyperion up` has no child process, so non-secret config has nowhere to go.
    daemon.print_banner(
        &paint(OK, "ready"),
        &loaded_env.bindings,
        &[],
        loaded_env.auto_loaded_dotenv,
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
    let no_proxy = merge_no_proxy(current_no_proxy_env().as_deref());
    anstream::eprintln!("  {}", paint(DIM, "point an agent at it:"));
    anstream::eprintln!(
        "    {}",
        paint(
            BOLD,
            format!("export HTTPS_PROXY={proxy_url} HTTP_PROXY={proxy_url}")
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
                "export SSL_CERT_FILE={ca} NODE_EXTRA_CA_CERTS={ca} REQUESTS_CA_BUNDLE={ca} CURL_CA_BUNDLE={ca} DENO_CERT={ca}"
            )
        )
    );
    anstream::eprintln!();
    anstream::eprintln!("  {}", paint(DIM, "watching for requests · ctrl-c to stop"));
    anstream::eprintln!("{}", term::rule());
    let started = Instant::now();

    wait_for_shutdown_signal().await;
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

async fn cmd_run(data_dir: &Path, args: RunArgs) -> Result<ExitCode> {
    if args.cmd.is_empty() {
        return Err(Hint::new(
            "no command given to `hyperion run`",
            "hyperion run -s ENV_VAR=SECRET_NAME -- <agent command>",
        )
        .into());
    }

    ensure_initialized(data_dir, false)?;

    let base_vault = open_vault(data_dir)?;
    let loaded_env = load_env_file_vault_with_auto(&args.env_files, args.no_env_file, base_vault)?;
    if let Some(ref warning) = loaded_env.auto_dotenv_warning {
        warn_auto_dotenv(warning);
    }
    let vault = loaded_env.vault;
    let mut secret_env_bindings = loaded_env.bindings;
    let mut config_env = loaded_env.config_env;
    let auto_env_loaded = loaded_env.auto_loaded_dotenv;

    // Parse and verify every explicit --secret binding exists in the vault BEFORE spawning.
    for spec in &args.secrets {
        let (env_var, _name, placeholder) = parse_secret_binding(spec)?;
        let name = term::ghost_name(&placeholder).to_owned();
        vault.get(&placeholder).map_err(|err| {
            anyhow::Error::new(err).context(Hint::new(
                format!("secret {name} is not in the vault (needed by --secret {spec})"),
                format!("store it first: hyperion secret set {name}"),
            ))
        })?;
        // An explicit --secret wins over a plaintext config value for the same variable.
        config_env.retain(|(k, _)| k != &env_var);
        if let Some(existing) = secret_env_bindings.iter_mut().find(|(k, _)| k == &env_var) {
            existing.1 = placeholder;
        } else {
            secret_env_bindings.push((env_var, placeholder));
        }
    }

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

    let daemon = start_daemon(DaemonStartParams {
        data_dir,
        config_path: args.config.as_deref(),
        presets: &args.presets,
        no_default_preset: args.no_default_preset,
        proxy_addr: args.proxy_addr,
        proxy_listener: None,
        control_addr: args.control_addr,
        relay_addr: args.relay_addr,
        public_url: args.public_url.as_deref(),
        tunnel: args.tunnel,
        surface,
        vault,
        session_lease_id: session_lease.as_ref().map(SessionLease::id),
        gateway: false,
    })
    .await?;

    let title = daemon.run_summary_title(&secret_env_bindings, auto_env_loaded);
    daemon.print_banner(
        &title,
        &secret_env_bindings,
        &config_env,
        auto_env_loaded,
        session_lease.as_ref(),
    );
    anstream::eprintln!(
        "  {} {}",
        paint(ACCENT, "▸"),
        paint(BOLD, display_command(&args.cmd, args.sandbox_agent))
    );
    anstream::eprintln!("{}", term::rule());
    let started = Instant::now();

    let proxy_url = format!("http://{}", daemon.proxy_addr);
    let no_proxy = merge_no_proxy(current_no_proxy_env().as_deref());

    let (exit_code, raw_code) = if surface == ResolvedSurface::Terminal {
        let (program, child_args): (&str, &[String]) = if args.sandbox_agent {
            ("sandbox-agent", &args.cmd)
        } else {
            (args.cmd[0].as_str(), &args.cmd[1..])
        };
        match run_child_in_pty(PtyRunConfig {
            program,
            args: child_args,
            proxy_url: &proxy_url,
            no_proxy: &no_proxy,
            ca_cert_path: &daemon.ca_cert_path,
            config_env: &config_env,
            secret_env_bindings: &secret_env_bindings,
            coordinator: Arc::clone(&daemon.coordinator),
        })
        .await
        {
            Ok(codes) => codes,
            Err(err) => {
                let _ = daemon.shutdown().await;
                return Err(err);
            }
        }
    } else {
        let mut command = if args.sandbox_agent {
            let mut cmd = TokioCommand::new("sandbox-agent");
            cmd.args(&args.cmd);
            cmd
        } else {
            let mut cmd = TokioCommand::new(&args.cmd[0]);
            cmd.args(&args.cmd[1..]);
            cmd
        };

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
        for var in PROXY_ENV_VARS {
            command.env(var, &proxy_url);
        }
        for var in NO_PROXY_ENV_VARS {
            command.env(var, &no_proxy);
        }
        for var in CA_BUNDLE_ENV_VARS {
            command.env(var, &daemon.ca_cert_path);
        }
        for var in EXTRA_CA_BUNDLE_ENV_VARS {
            command.env(var, &daemon.ca_cert_path);
        }

        let mut child = match command.spawn() {
            Ok(child) => child,
            Err(err) => {
                let _ = daemon.shutdown().await;
                let program = if args.sandbox_agent {
                    "sandbox-agent"
                } else {
                    args.cmd[0].as_str()
                };
                return Err(err).with_context(|| format!("failed to spawn command '{program}'"));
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
                    "· it still expires on its TTL; run `hyperion lease revoke` to retry"
                )
            );
        }
        None => {}
    }
    Ok(exit_code)
}

fn cmd_audit(data_dir: &Path, args: AuditArgs) -> Result<()> {
    let db_path = data_dir.join(AUDIT_DB_FILENAME);
    let ledger = AuditLedger::open(&db_path)
        .with_context(|| format!("failed to open audit ledger at {}", db_path.display()))?;
    let events = ledger
        .list_audit_events(args.limit)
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
            paint(DIM, "→ hyperion run -- <agent>")
        );
        return Ok(());
    }

    print_audit_table(&events);
    Ok(())
}

fn print_audit_table(events: &[AuditEvent]) {
    let now = term::now_ms();
    anstream::println!(
        "  {}",
        paint(
            DIM,
            format!(
                "{:<15}  {:<22}  {:<7}  {:<40}  {:>6}  {:>8}  {}",
                "TIME", "RESULT", "METHOD", "TARGET", "STATUS", "LATENCY", "GHOSTS"
            )
        )
    );
    for ev in events {
        let (result_text, style) = audit_result(ev);
        let status = ev
            .status_code
            .map(|c| c.to_string())
            .unwrap_or_else(|| "—".to_owned());
        let latency = ev
            .latency_ms
            .map(term::duration_ms)
            .unwrap_or_else(|| "—".to_owned());
        let host = ev
            .host
            .strip_suffix(":443")
            .or_else(|| ev.host.strip_suffix(":80"))
            .unwrap_or(&ev.host);
        let target = truncate_cell(&format!("{host}{}", ev.path), 40);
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
            format!("{target:<40}"),
            paint(DIM, format!("{status:>6}")),
            paint(DIM, format!("{latency:>8}")),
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
            EscalationStatus::Approved => ("⏸ frozen → approved".to_owned(), OK),
            EscalationStatus::EditedAndApproved => ("⏸ frozen → edited".to_owned(), OK),
            EscalationStatus::Denied => ("⏸ frozen → denied".to_owned(), ERR),
            EscalationStatus::TimedOut => ("⏸ frozen → timed out".to_owned(), ERR),
            EscalationStatus::Cancelled => ("⏸ frozen → cancelled".to_owned(), WARN),
            EscalationStatus::Pending => ("⏸ frozen".to_owned(), WARN),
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

/// Shell-ish rendering of the wrapped command for the banner.
pub(crate) fn display_command(cmd: &[String], sandbox_agent: bool) -> String {
    let mut parts: Vec<String> = Vec::with_capacity(cmd.len() + 1);
    if sandbox_agent {
        parts.push("sandbox-agent".to_owned());
    }
    for arg in cmd {
        if arg.is_empty()
            || arg
                .chars()
                .any(|c| c.is_whitespace() || "'\"$`".contains(c))
        {
            parts.push(format!("'{}'", arg.replace('\'', "'\\''")));
        } else {
            parts.push(arg.clone());
        }
    }
    truncate_cell(&parts.join(" ").replace('\n', " "), 72)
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

async fn cmd_mcp(args: McpArgs) -> Result<()> {
    run_stdio_mcp_server(args.control_url).await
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
            "hyperion adapter show <claude|codex|opencode|cursor|vscode|t3>"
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
                format!("hyperion adapter install {} --apply", outcome.kind.as_str())
            )
        );
    }
    anstream::println!();

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::merge_no_proxy;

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
}
