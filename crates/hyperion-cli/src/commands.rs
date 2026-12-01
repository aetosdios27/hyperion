use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use hyperion_core::{
    AuditEvent, AuditLedger, CA_BUNDLE_ENV_VARS, CapabilityTokenService, GHOST_PLACEHOLDER_PREFIX,
    PROXY_ENV_VARS, SecretValue, SecretVault, WsServerEvent,
};
use hyperion_proxy::{
    ControlState, DEFAULT_CA_CACHE_SIZE, EscalationCoordinator, HyperionProxyHandler, LocalCa,
    ProxyShared, local_router, relay_router, start_proxy,
};
use rand::RngCore;
use rand::rngs::OsRng;
use tokio::net::TcpListener;
use tokio::process::Command as TokioCommand;
use tokio::sync::broadcast;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::cli::{
    AuditArgs, Cli, Command, InitArgs, RunArgs, SecretArgs, SecretCommand, SecretRmArgs,
    SecretSetArgs, UpArgs,
};
use crate::storage::{
    AUDIT_DB_FILENAME, CONFIG_FILENAME, STARTER_CONFIG_TOML, ensure_data_dir, load_policy_engine,
    normalize_secret_name, open_vault, parse_secret_binding, resolve_data_dir,
};
use crate::tunnel::{DEFAULT_TUNNEL_STARTUP_TIMEOUT, TunnelHandle};
use crate::ui::ui_static_router;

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
        Command::Up(args) => {
            cmd_up(&data_dir, args).await?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Run(args) => cmd_run(&data_dir, args).await,
        Command::Audit(args) => {
            cmd_audit(&data_dir, args)?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn cmd_init(data_dir: &Path, args: InitArgs) -> Result<()> {
    ensure_data_dir(data_dir)?;

    let ca = LocalCa::load_or_generate(data_dir)
        .with_context(|| format!("failed to initialize local CA in {}", data_dir.display()))?;

    let config_path = data_dir.join(CONFIG_FILENAME);
    let config_written = if !config_path.exists() || args.force {
        fs::write(&config_path, STARTER_CONFIG_TOML)
            .with_context(|| format!("failed to write {}", config_path.display()))?;
        true
    } else {
        false
    };

    let db_path = data_dir.join(AUDIT_DB_FILENAME);
    let _ledger = AuditLedger::open(&db_path)
        .with_context(|| format!("failed to initialize audit ledger at {}", db_path.display()))?;

    println!("Initialized Hyperion in {}", data_dir.display());
    println!("  CA cert:      {}", ca.cert_pem_path().display());
    println!("  CA key:       {}", ca.key_pem_path().display());
    println!(
        "  Policy file:  {} ({})",
        config_path.display(),
        if config_written {
            "written"
        } else {
            "kept existing; pass --force to overwrite"
        }
    );
    println!("  Audit ledger: {}", db_path.display());
    println!();
    println!("Next steps:");
    println!("  1. Store a secret:  hyperion secret set STRIPE_API_KEY --from-stdin");
    println!("  2. Edit policy:     {}", config_path.display());
    println!(
        "  3. Run an agent:    hyperion run --secret STRIPE_API_KEY=STRIPE_API_KEY -- <command>"
    );
    println!("  4. Or start daemon: hyperion up");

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

    let raw_secret = Zeroizing::new(if let Some(val) = args.value {
        val
    } else if args.from_stdin {
        let mut buf = String::new();
        io::stdin()
            .read_to_string(&mut buf)
            .context("failed to read secret value from stdin")?;
        trim_trailing_newlines(buf)
    } else {
        eprint!("Enter secret value for {placeholder}: ");
        io::stderr().flush().ok();
        let mut line = String::new();
        io::stdin()
            .lock()
            .read_line(&mut line)
            .context("failed to read secret value from stdin")?;
        trim_trailing_newlines(line)
    });

    if raw_secret.is_empty() {
        bail!("secret value for {placeholder} cannot be empty");
    }

    let vault = open_vault(data_dir)?;
    vault
        .set(&placeholder, SecretValue::new(raw_secret.as_str()))
        .with_context(|| format!("failed to store secret {placeholder}"))?;

    // NEVER echo or log the secret value.
    println!("Stored secret as {placeholder}");
    Ok(())
}

fn cmd_secret_list(data_dir: &Path) -> Result<()> {
    let vault = open_vault(data_dir)?;
    let keys = vault.list().context("failed to list secrets from vault")?;

    if keys.is_empty() {
        println!("No secrets stored.");
        return Ok(());
    }

    println!("{:<32} PLACEHOLDER", "NAME");
    for placeholder in keys {
        let short_name = placeholder
            .strip_prefix(GHOST_PLACEHOLDER_PREFIX)
            .unwrap_or(&placeholder);
        println!("{short_name:<32} {placeholder}");
    }
    Ok(())
}

fn cmd_secret_rm(data_dir: &Path, args: SecretRmArgs) -> Result<()> {
    let (_name, placeholder) = normalize_secret_name(&args.name)?;
    let vault = open_vault(data_dir)?;
    let removed = vault
        .remove(&placeholder)
        .with_context(|| format!("failed to remove secret {placeholder}"))?;

    if removed {
        println!("Removed {placeholder}");
        Ok(())
    } else {
        bail!("secret {placeholder} not found");
    }
}

struct RunningDaemon {
    proxy_addr: SocketAddr,
    control_addr: SocketAddr,
    relay_addr: Option<SocketAddr>,
    tunnel: Option<TunnelHandle>,
    ca_cert_path: PathBuf,
    coordinator: Arc<EscalationCoordinator>,
    shutdown_tx: broadcast::Sender<()>,
    server_task: JoinHandle<Result<()>>,
    escalation_printer: JoinHandle<()>,
}

impl RunningDaemon {
    fn tunnel_url(&self) -> Option<&str> {
        self.tunnel.as_ref().map(TunnelHandle::public_url)
    }

    async fn shutdown(self) -> Result<()> {
        if let Some(tunnel) = self.tunnel {
            tunnel.shutdown().await;
        }
        self.coordinator.cancel_all_pending();
        let _ = self.shutdown_tx.send(());
        self.escalation_printer.abort();
        let _ = self.escalation_printer.await;
        self.server_task
            .await
            .context("daemon background task panicked")?
    }
}

struct DaemonStartParams<'a> {
    data_dir: &'a Path,
    config_path: Option<&'a Path>,
    proxy_addr: SocketAddr,
    control_addr: SocketAddr,
    relay_addr: Option<SocketAddr>,
    public_url: Option<&'a str>,
    tunnel: bool,
    vault: Arc<dyn SecretVault>,
}

async fn start_daemon(params: DaemonStartParams<'_>) -> Result<RunningDaemon> {
    if params.tunnel && params.public_url.is_some() {
        bail!("--tunnel cannot be combined with --public-url");
    }

    ensure_data_dir(params.data_dir)?;

    let (policy, _loaded_config) = load_policy_engine(params.config_path, params.data_dir)?;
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

    let shared = Arc::new(ProxyShared::new(
        Arc::new(policy),
        params.vault,
        Arc::clone(&coordinator),
        ledger,
    ));

    let proxy_listener = TcpListener::bind(params.proxy_addr)
        .await
        .with_context(|| format!("failed to bind proxy listener on {}", params.proxy_addr))?;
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

    let base_url = if let Some(ref tunnel) = tunnel {
        tunnel.public_url().trim_end_matches('/').to_owned()
    } else if let Some(url) = params.public_url {
        url.trim_end_matches('/').to_owned()
    } else {
        format!("http://{bound_control_addr}")
    };
    let escalation_printer = spawn_escalation_printer(coordinator.subscribe(), base_url);

    Ok(RunningDaemon {
        proxy_addr: bound_proxy_addr,
        control_addr: bound_control_addr,
        relay_addr: bound_relay_addr,
        tunnel,
        ca_cert_path,
        coordinator,
        shutdown_tx,
        server_task,
        escalation_printer,
    })
}

fn spawn_escalation_printer(
    mut rx: broadcast::Receiver<WsServerEvent>,
    base_url: String,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            match rx.recv().await {
                Ok(WsServerEvent::EscalationCreated { escalation }) => {
                    let url = match &escalation.capability_path {
                        Some(path) => format!("{base_url}{path}"),
                        None => format!("{base_url}/escalate/{}", escalation.id),
                    };
                    eprintln!(
                        "[hyperion] FROZEN {} {}{} -> {}",
                        escalation.method, escalation.host, escalation.path, url
                    );
                }
                Ok(_) => {}
                Err(broadcast::error::RecvError::Lagged(skipped)) => {
                    eprintln!("[hyperion] warning: missed {skipped} live events");
                }
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    })
}

async fn cmd_up(data_dir: &Path, args: UpArgs) -> Result<()> {
    let vault: Arc<dyn SecretVault> = Arc::from(open_vault(data_dir)?);
    let daemon = start_daemon(DaemonStartParams {
        data_dir,
        config_path: args.config.as_deref(),
        proxy_addr: args.proxy_addr,
        control_addr: args.control_addr,
        relay_addr: args.relay_addr,
        public_url: args.public_url.as_deref(),
        tunnel: args.tunnel,
        vault,
    })
    .await?;

    println!("Hyperion daemon running:");
    println!("  Proxy:     http://{}", daemon.proxy_addr);
    println!("  Dashboard: http://{}", daemon.control_addr);
    println!("  CA cert:   {}", daemon.ca_cert_path.display());
    if let Some(relay_addr) = daemon.relay_addr {
        println!("  Relay:     http://{relay_addr}");
    }
    if let Some(tunnel_url) = daemon.tunnel_url() {
        println!("  Tunnel:    {tunnel_url}");
    } else if let Some(public_url) = &args.public_url {
        println!("  Public:    {}", public_url.trim_end_matches('/'));
    }
    println!("Press Ctrl-C to stop.");

    wait_for_shutdown_signal().await;
    eprintln!("[hyperion] shutting down...");
    daemon.shutdown().await
}

async fn cmd_run(data_dir: &Path, args: RunArgs) -> Result<ExitCode> {
    if args.cmd.is_empty() {
        bail!("no command provided to `hyperion run`");
    }

    let vault: Arc<dyn SecretVault> = Arc::from(open_vault(data_dir)?);

    // Parse and verify every --secret binding exists in the vault BEFORE spawning.
    let mut secret_env_bindings: Vec<(String, String)> = Vec::with_capacity(args.secrets.len());
    for spec in &args.secrets {
        let (env_var, _name, placeholder) = parse_secret_binding(spec)?;
        vault.get(&placeholder).with_context(|| {
            format!(
                "secret {placeholder} is not stored in the vault; run `hyperion secret set {}` first",
                placeholder
                    .strip_prefix(GHOST_PLACEHOLDER_PREFIX)
                    .unwrap_or(&placeholder)
            )
        })?;
        secret_env_bindings.push((env_var, placeholder));
    }

    let daemon = start_daemon(DaemonStartParams {
        data_dir,
        config_path: args.config.as_deref(),
        proxy_addr: args.proxy_addr,
        control_addr: args.control_addr,
        relay_addr: args.relay_addr,
        public_url: args.public_url.as_deref(),
        tunnel: args.tunnel,
        vault,
    })
    .await?;

    eprintln!(
        "[hyperion] proxy=http://{} dashboard=http://{}",
        daemon.proxy_addr, daemon.control_addr
    );
    if let Some(relay_addr) = daemon.relay_addr {
        eprintln!("[hyperion] relay=http://{relay_addr}");
    }
    if let Some(tunnel_url) = daemon.tunnel_url() {
        eprintln!("[hyperion] tunnel={tunnel_url}");
    }

    let proxy_url = format!("http://{}", daemon.proxy_addr);

    let mut command = if args.sandbox_agent {
        let mut cmd = TokioCommand::new("sandbox-agent");
        cmd.args(&args.cmd);
        cmd
    } else {
        let mut cmd = TokioCommand::new(&args.cmd[0]);
        cmd.args(&args.cmd[1..]);
        cmd
    };

    for var in PROXY_ENV_VARS {
        command.env(var, &proxy_url);
    }
    for var in CA_BUNDLE_ENV_VARS {
        command.env(var, &daemon.ca_cert_path);
    }
    // Inject ONLY the Ghost placeholder — NEVER the real secret value.
    for (env_var, placeholder) in &secret_env_bindings {
        command.env(env_var, placeholder);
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

    let exit_code = tokio::select! {
        status = child.wait() => {
            let status = status.context("failed while waiting for child process")?;
            exit_code_from_status(status)
        }
        () = wait_for_shutdown_signal() => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            ExitCode::from(130)
        }
    };

    daemon.shutdown().await?;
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
        println!("No audit events recorded.");
        return Ok(());
    }

    print_audit_table(&events);
    Ok(())
}

fn print_audit_table(events: &[AuditEvent]) {
    println!(
        "{:<15} {:<7} {:<8} {:<6} {:<26} {:<28} {:<8}",
        "TS_MS", "ACTION", "METHOD", "STATUS", "HOST", "PATH", "LATENCY"
    );
    for ev in events {
        let status = ev
            .status_code
            .map(|c| c.to_string())
            .unwrap_or_else(|| "-".to_owned());
        let latency = ev
            .latency_ms
            .map(|ms| format!("{ms}ms"))
            .unwrap_or_else(|| "-".to_owned());
        let host = truncate_cell(&ev.host, 26);
        let path = truncate_cell(&ev.path, 28);
        println!(
            "{:<15} {:<7} {:<8} {:<6} {:<26} {:<28} {:<8}",
            ev.ts_ms,
            ev.action.as_str(),
            ev.method,
            status,
            host,
            path,
            latency
        );
    }
}

fn truncate_cell(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_owned();
    }
    let keep = max_chars.saturating_sub(3);
    let prefix: String = s.chars().take(keep).collect();
    format!("{prefix}...")
}

fn trim_trailing_newlines(mut s: String) -> String {
    while s.ends_with('\n') || s.ends_with('\r') {
        s.pop();
    }
    s
}

fn exit_code_from_status(status: std::process::ExitStatus) -> ExitCode {
    if let Some(code) = status.code() {
        ExitCode::from(u8::try_from(code).unwrap_or(1))
    } else {
        ExitCode::from(1)
    }
}

async fn wait_for_shutdown_signal() {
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
