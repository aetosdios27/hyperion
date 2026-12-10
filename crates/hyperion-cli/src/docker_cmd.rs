//! `hyp docker run`: one-command zero-secret container wrapper over Hyperion's
//! split-plane egress gateway.
//!
//! Spins up an ephemeral lease-authenticated gateway on `--listen` (default `0.0.0.0:0`) with
//! the control plane strictly on host loopback (`--control-addr`, default `127.0.0.1:0`),
//! mints a scoped ephemeral Capability Lease, writes the proxy credentials, CA bundle paths,
//! non-secret `.env` config, and `HYP_GHOST_*` placeholders into a temporary `0o600`
//! `--env-file` (so the `hyp_lease_*` bearer token never appears in `argv` / `ps aux`), runs
//! `docker run`, and unconditionally zeroizes + unlinks the env-file and revokes the lease
//! (`synchronous = FULL`) on container exit, error, or Ctrl-C.
//!
//! Security boundary: this wrapper provides zero-secret credential isolation — the container
//! never sees real secrets and can only use Ghost credentials through the lease-authenticated
//! gateway. Docker's default bridge still allows direct unproxied outbound connections if a
//! process ignores `HTTP_PROXY`/`HTTPS_PROXY`; for L3 network-layer egress blocking, run
//! behind a host firewall or a Docker `--internal` network.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{ExitCode, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use hyperion_core::{CA_BUNDLE_ENV_VARS, MAX_SUBJECT_LEN, PROXY_ENV_VARS, SecretValue};
use rand::RngCore;
use rand::rngs::OsRng;
use tokio::process::Command as TokioCommand;
use zeroize::Zeroizing;

use crate::cli::{DockerArgs, DockerCommand, DockerRunArgs};
use crate::commands::{
    DaemonStartOptions, DaemonStartParams, EXTRA_CA_BUNDLE_ENV_VARS, NO_PROXY_ENV_VARS, NoDbGhosts,
    display_command, ensure_initialized, exit_code_from_status, report_env_load,
    report_unresolved_secrets, start_daemon_with_options, unresolved_secret_flag,
    warn_unusable_db_ghosts,
};
use crate::gateway_cmd::validate_public_url;
use crate::lease_cmd::SessionLease;
use crate::popup::{SurfaceContext, resolve_surface};
use crate::storage::{
    PlainPolicy, is_hyperion_managed_env_var, load_env_file_vault_with_auto, open_vault,
    parse_secret_binding,
};
use crate::term::{self, ACCENT, BOLD, DIM, Hint, LINK, OK, paint};

/// Mount destination inside the container for Hyperion's local MITM CA certificate.
pub const CONTAINER_CA_PATH: &str = "/etc/hyperion/ca.pem";

/// Hostname injected via `--add-host=host.docker.internal:host-gateway` so containers can
/// reach the host-side ephemeral gateway across Linux and macOS without hardcoding bridge IPs.
pub const DOCKER_HOST_GATEWAY_HOST: &str = "host.docker.internal";

/// Environment variable overriding the `docker` executable path (useful for E2E tests).
pub const DOCKER_BIN_ENV: &str = "HYPERION_DOCKER_BIN";

/// Docker container label key recording Hyperion's unique per-run ID so cleanup can locate
/// and stop containers even if cancellation races `--cidfile` creation.
const DOCKER_RUN_ID_LABEL: &str = "hyperion.run_id";

/// Loopback bypass list injected into the container's `NO_PROXY` / `no_proxy`.
const CONTAINER_NO_PROXY: &str = "localhost,127.0.0.1,::1";

fn generate_docker_run_id() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    let mut hex = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    format!("hyp-run-{hex}")
}

/// How Hyperion pins the active Docker daemon across validation, `docker run`, and cleanup
/// without dropping context-specific TLS settings.
#[derive(Debug, Clone)]
enum DockerDaemonPin {
    /// Pin via `DOCKER_HOST` (when the caller explicitly configured `DOCKER_HOST`).
    Host(String),
    /// Pin via `DOCKER_CONTEXT` (preserves context-specific TLS/cert settings).
    Context(String),
}

impl DockerDaemonPin {
    fn apply(&self, cmd: &mut TokioCommand) {
        match self {
            Self::Host(host) => {
                cmd.env("DOCKER_HOST", host);
            }
            Self::Context(ctx) => {
                cmd.env("DOCKER_CONTEXT", ctx);
            }
        }
    }
}

/// Resolved Docker daemon endpoint pinned across validation, `docker run`, and cleanup.
struct DockerDaemonEndpoint {
    /// Explicit pin applied to every child `docker` invocation.
    pin: Option<DockerDaemonPin>,
    /// Local Unix socket path when the active daemon uses `unix://`, protected from bind mounts.
    unix_socket: Option<PathBuf>,
    /// `true` ONLY when the active daemon was positively verified to be a local `unix://` socket.
    /// Host bind mounts fail closed whenever this is `false` (remote or unresolved endpoint).
    local_daemon_verified: bool,
}

async fn resolve_docker_daemon_endpoint(docker_bin: &str) -> DockerDaemonEndpoint {
    if let Ok(env_host) = std::env::var("DOCKER_HOST") {
        let trimmed = env_host.trim();
        if !trimmed.is_empty() {
            return classify_docker_host_env(trimmed);
        }
    }
    let args = [
        "context",
        "inspect",
        "--format",
        "{{.Name}}\t{{.Endpoints.docker.Host}}",
    ];
    if let Ok(out) = docker_cli(docker_bin, None, &args, DOCKER_CLI_TIMEOUT).await
        && out.status.success()
    {
        let raw = String::from_utf8_lossy(&out.stdout);
        let trimmed = raw.trim();
        if let Some((ctx_name, endpoint)) = trimmed.split_once('\t') {
            let ctx_name = ctx_name.trim();
            let endpoint = endpoint.trim();
            if !ctx_name.is_empty()
                && !endpoint.is_empty()
                && !ctx_name.contains("<no value>")
                && !endpoint.contains("<no value>")
            {
                return classify_docker_context(ctx_name, endpoint);
            }
        }
    }
    // Fail closed for bind mounts when the active Docker daemon endpoint cannot be identified.
    DockerDaemonEndpoint {
        pin: None,
        unix_socket: None,
        local_daemon_verified: false,
    }
}

fn classify_docker_host_env(endpoint: &str) -> DockerDaemonEndpoint {
    if let Some(socket) = endpoint.strip_prefix("unix://") {
        // Docker maps empty `unix://` to `/var/run/docker.sock` and cleans other paths via
        // `filepath.Clean`. Only accept normalized absolute socket paths as verified local
        // endpoints so client validation and Docker's normalization can never disagree.
        let resolved_socket = if socket.is_empty() {
            Some(PathBuf::from(DOCKER_SOCKET_PATH))
        } else if is_normalized_absolute(socket) {
            Some(PathBuf::from(socket))
        } else {
            None
        };
        DockerDaemonEndpoint {
            pin: Some(DockerDaemonPin::Host(endpoint.to_owned())),
            local_daemon_verified: resolved_socket.is_some(),
            unix_socket: resolved_socket,
        }
    } else {
        DockerDaemonEndpoint {
            pin: Some(DockerDaemonPin::Host(endpoint.to_owned())),
            unix_socket: None,
            local_daemon_verified: false,
        }
    }
}

fn classify_docker_context(ctx_name: &str, endpoint: &str) -> DockerDaemonEndpoint {
    if let Some(socket) = endpoint.strip_prefix("unix://") {
        let resolved_socket = if socket.is_empty() {
            Some(PathBuf::from(DOCKER_SOCKET_PATH))
        } else if is_normalized_absolute(socket) {
            Some(PathBuf::from(socket))
        } else {
            None
        };
        DockerDaemonEndpoint {
            pin: Some(DockerDaemonPin::Context(ctx_name.to_owned())),
            local_daemon_verified: resolved_socket.is_some(),
            unix_socket: resolved_socket,
        }
    } else {
        DockerDaemonEndpoint {
            pin: Some(DockerDaemonPin::Context(ctx_name.to_owned())),
            unix_socket: None,
            local_daemon_verified: false,
        }
    }
}

/// Default Docker daemon socket; a bind mount of it (or of any ancestor) hands the container
/// control of the host's Docker daemon.
const DOCKER_SOCKET_PATH: &str = "/var/run/docker.sock";

/// Bound on each `docker inspect` / `docker volume inspect` / `docker kill` Hyperion runs, so an
/// unresponsive daemon cannot hang it.
const DOCKER_CLI_TIMEOUT: Duration = Duration::from_secs(5);

/// Bound on the cleanup `docker stop --time 5`: its own grace period plus the SIGKILL.
const DOCKER_STOP_TIMEOUT: Duration = Duration::from_secs(15);

/// Dispatches `hyp docker <subcommand>`.
pub async fn cmd_docker(data_dir: &Path, args: DockerArgs, verbose: bool) -> Result<ExitCode> {
    match args.command {
        DockerCommand::Run(run_args) => cmd_docker_run(data_dir, run_args, verbose).await,
    }
}

/// Runs a Docker container behind an ephemeral, lease-authenticated Hyperion egress gateway.
pub async fn cmd_docker_run(
    data_dir: &Path,
    args: DockerRunArgs,
    verbose: bool,
) -> Result<ExitCode> {
    // Enforce all fail-closed security invariants before touching disk, SQLite, or sockets.
    if !args.control_addr.ip().is_loopback() {
        return Err(Hint::new(
            format!(
                "refusing to bind gateway control plane on non-loopback address {}",
                args.control_addr
            ),
            "keep --control-addr on 127.0.0.1 / ::1; only --listen faces containers",
        )
        .into());
    }

    if args.listen.ip().to_canonical().is_loopback() {
        return Err(Hint::new(
            format!(
                "refusing loopback-only --listen {} for `hyp docker run`",
                args.listen
            ),
            "bridged containers reach host.docker.internal on a non-loopback interface; use --listen 0.0.0.0:0 or a Docker bridge IP like 172.17.0.1:0",
        )
        .into());
    }

    if args.lease_scopes.is_empty() {
        return Err(Hint::new(
            "at least one --scope is required for `hyp docker run`",
            "example: hyp docker run --scope github:read -- --rm alpine curl ...",
        )
        .into());
    }

    if let Some(public_url) = &args.public_url {
        validate_public_url(public_url)?;
    }

    // Fail closed on disallowed flags BEFORE invoking any `docker` subprocess.
    validate_docker_args_with_daemon(&args.docker_args, data_dir, None, true)?;

    let daemon_endpoint = resolve_docker_daemon_endpoint(&args.docker_bin).await;
    let daemon_pin = daemon_endpoint.pin.as_ref();
    let named_volumes = validate_docker_args_with_daemon(
        &args.docker_args,
        data_dir,
        daemon_endpoint.unix_socket.as_deref(),
        daemon_endpoint.local_daemon_verified,
    )?;
    verify_named_volumes(&named_volumes, async |name: &str| {
        inspect_docker_volume(&args.docker_bin, daemon_pin, name).await
    })
    .await?;

    ensure_initialized(data_dir, false)?;

    // Hyperion's own `--cidfile` + unique daemon-side `--label` let the shutdown path stop/kill
    // any container created for this run even if cancellation races `--cidfile` creation.
    let cidfile = DockerCidFile::create(data_dir)?;
    let run_id = generate_docker_run_id();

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
    report_env_load(&loaded_env);
    let env_sources = loaded_env.sources;
    let vault = loaded_env.vault;
    let mut secret_env_bindings = loaded_env.bindings;
    let url_templates = loaded_env.url_templates;
    let mut config_env = loaded_env.config_env;
    let auto_env_loaded = loaded_env.auto_loaded_dotenv;

    // Parse and verify every explicit --secret binding exists in the vault BEFORE minting
    // a lease or starting the gateway.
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
    warn_unusable_db_ghosts(
        NoDbGhosts::Docker,
        &secret_env_bindings,
        &url_templates,
        &vault,
    );

    let surface_ctx = SurfaceContext::detect(args.no_popup, false);
    let surface = resolve_surface(args.surface, &surface_ctx);

    // Register SIGINT / SIGTERM listeners BEFORE minting the lease or starting the daemon so a
    // Ctrl-C / SIGTERM during startup cannot leave an unrevoked lease or temp env file behind.
    let mut shutdown = ShutdownSignal::arm()?;

    // Mint an ephemeral Capability Lease before starting the gateway. `SessionLease` revokes
    // on `Drop` (using `synchronous = FULL`), so any early return below revokes it too.
    let subject = docker_lease_subject(&args.docker_args);
    let (session_lease, lease_token) = SessionLease::mint_with_token(
        data_dir,
        subject,
        args.lease_scopes.clone(),
        args.lease_ttl,
    )?;

    // Avoid binding 0.0.0.0 on LAN interfaces by default: auto-detect the Docker bridge gateway
    // IP (`docker network inspect bridge`) and fall back to host loopback `127.0.0.1:<port>` if
    // the bridge IP cannot be resolved or bound on this host.
    let (resolved_listen_addr, resolved_proxy_listener) =
        resolve_docker_listen_addr(&args.docker_bin, daemon_pin, args.listen).await;

    let started = Instant::now();
    let daemon_fut = start_daemon_with_options(
        DaemonStartParams {
            data_dir,
            config_path: args.config.as_deref(),
            presets: &args.presets,
            no_default_preset: args.no_default_preset,
            proxy_addr: resolved_listen_addr,
            proxy_listener: resolved_proxy_listener,
            allow_cidrs: Vec::new(),
            control_addr: args.control_addr,
            relay_addr: args.relay_addr,
            public_url: args.public_url.as_deref(),
            tunnel: args.tunnel,
            notify_desktop: false,
            surface,
            verbose,
            vault,
            session_lease_id: Some(session_lease.id()),
            gateway: true,
            pg_grants: std::collections::BTreeSet::new(),
            redis_grants: std::collections::BTreeSet::new(),
            url_fills: Vec::new(),
            aws: None,
        },
        DaemonStartOptions {
            write_control_token: false,
            strict_unmatched_freeze: false,
            allow_push: false,
        },
    );
    let daemon = tokio::select! {
        res = daemon_fut => match res {
            Ok(daemon) => daemon,
            Err(err) => return revoke_session_lease(session_lease, Err(err)),
        },
        () = shutdown.recv() => {
            drop(lease_token);
            return revoke_session_lease(session_lease, Ok(ExitCode::from(130)));
        }
    };

    // Write the temporary 0600 Docker `--env-file` inside `data_dir` (0700). The raw
    // `hyp_lease_*` token is never passed on `argv` and is dropped/zeroized immediately after
    // writing the file. `DockerEnvFile` zeroizes + unlinks the file on drop.
    let env_file = match DockerEnvFile::create(
        data_dir,
        daemon.proxy_addr.port(),
        &lease_token,
        &config_env,
        &secret_env_bindings,
    ) {
        Ok(file) => file,
        Err(err) => {
            drop(lease_token);
            let result = revoke_session_lease(session_lease, Err(err));
            let shutdown_res = daemon.shutdown().await;
            return combine_shutdown_error(result, shutdown_res);
        }
    };
    drop(lease_token);

    if verbose {
        let data_plane = format!(
            "http://{} {}",
            daemon.proxy_addr,
            paint(DIM, "· lease-authenticated proxy only")
        );
        let control = format!(
            "{} {}",
            paint(LINK, daemon.dashboard_url()),
            paint(DIM, "· host loopback only")
        );
        let ca_mount = format!(
            "{} {}",
            term::tilde(&daemon.ca_cert_path),
            paint(DIM, format!("→ {CONTAINER_CA_PATH}:ro"))
        );
        daemon.print_banner_with(
            &paint(OK, "docker gateway ready"),
            &[
                ("data plane", data_plane),
                ("control", control),
                ("ca mount", ca_mount),
            ],
            &secret_env_bindings,
            &config_env,
            auto_env_loaded.as_deref(),
            Some(&session_lease),
        );
        if let Some(public_url) = &args.public_url {
            anstream::eprintln!(
                "{}",
                term::kv("public", paint(LINK, public_url.trim_end_matches('/')))
            );
        }

        let child_args = std::iter::once("run").chain(args.docker_args.iter().map(String::as_str));
        anstream::eprintln!(
            "  {} {}",
            paint(ACCENT, "▸"),
            paint(BOLD, display_command(&args.docker_bin, child_args))
        );
        anstream::eprintln!("{}", term::rule());
    } else {
        daemon.print_compact_banner(&secret_env_bindings, Some("docker gateway ready"), None);
    }

    let mut command = TokioCommand::new(&args.docker_bin);
    if let Some(pin) = daemon_pin {
        pin.apply(&mut command);
    }
    command.arg("run");
    command.arg(format!(
        "--add-host={DOCKER_HOST_GATEWAY_HOST}:host-gateway"
    ));
    // Prevent external DNS exfiltration from containers unless the caller explicitly passed --dns.
    if !has_user_dns_flag(&args.docker_args) {
        command.arg("--dns");
        command.arg("127.0.0.1");
    }
    command.arg("--label");
    command.arg(format!("{DOCKER_RUN_ID_LABEL}={run_id}"));
    command.arg("-v");
    command.arg(format!(
        "{}:{CONTAINER_CA_PATH}:ro",
        daemon.ca_cert_path.display()
    ));
    command.arg("--env-file");
    command.arg(env_file.path());
    command.arg("--cidfile");
    command.arg(cidfile.path());
    command.args(&args.docker_args);

    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(err) => {
            let env_cleanup = env_file.cleanup();
            let spawn_err = Err(err)
                .with_context(|| format!("failed to spawn docker binary '{}'", args.docker_bin));
            let combined = combine_cleanup_error(spawn_err, env_cleanup);
            let result = revoke_session_lease(session_lease, combined);
            let shutdown_res = daemon.shutdown().await;
            return combine_shutdown_error(result, shutdown_res);
        }
    };

    let waited = tokio::select! {
        status = child.wait() => status
            .context("failed while waiting for docker process")
            .map(|status| (exit_code_from_status(status), status.code())),
        () = shutdown.recv() => {
            // Ask `docker run` to stop the container gracefully (forwarding SIGTERM) before
            // escalating to SIGKILL after a bounded grace period so containers are not orphaned.
            #[cfg(unix)]
            if let Some(raw_pid) = child.id()
                && let Ok(pid_i32) = i32::try_from(raw_pid)
                && let Some(pid) = rustix::process::Pid::from_raw(pid_i32)
            {
                let _ = rustix::process::kill_process(pid, rustix::process::Signal::TERM);
            }
            let waited = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                child.wait(),
            )
            .await;
            if !matches!(waited, Ok(Ok(_))) {
                // The container may ignore SIGTERM or wait() may have failed; kill the CLI and
                // let `stop_container` below reconcile and stop the container.
                let _ = child.kill().await;
                let _ = child.wait().await;
            }
            Ok((ExitCode::from(130), None))
        }
    };

    // Immediately zeroize and unlink the temp `--env-file` now that `docker run` has exited.
    let env_cleanup = env_file.cleanup();
    // `docker run` can exit while its container keeps running (a Ctrl-P Ctrl-Q detach, a CLI
    // killed after the grace period, a wait error, or cancellation before cidfile write), so
    // stop any container for this run before the lease and cidfile go.
    let container_left_running =
        match stop_container(&args.docker_bin, daemon_pin, &cidfile, &run_id).await {
            Ok(()) => false,
            Err(err) => {
                term::print_error(&err);
                true
            }
        };
    drop(cidfile);

    // Revoke the ephemeral Capability Lease BEFORE tearing down the gateway so any lingering
    // connection is denied immediately and SQLite records revocation with `synchronous = FULL`.
    let lease_id = session_lease.id().to_owned();
    let waited = combine_cleanup_error(waited, env_cleanup);
    let waited = revoke_session_lease(session_lease, waited);
    let shutdown_result = daemon.shutdown().await;
    let (exit_code, raw_code, stats) = match (waited, shutdown_result) {
        (Ok((exit_code, raw_code)), Ok(stats)) => (exit_code, raw_code, stats),
        (Err(primary), Ok(_)) => return Err(primary),
        (Ok(_), Err(shutdown_err)) => return Err(shutdown_err),
        (Err(primary), Err(shutdown_err)) => {
            return Err(primary.context(format!("gateway shutdown also failed ({shutdown_err:#})")));
        }
    };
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
    anstream::eprintln!("    {} lease {lease_id} revoked", paint(DIM, "·"));

    if container_left_running {
        return Ok(ExitCode::FAILURE);
    }
    Ok(exit_code)
}

/// Parses the Docker bridge gateway IP returned by
/// `docker network inspect bridge --format '{{(index .IPAM.Config 0).Gateway}}'`.
fn parse_docker_bridge_gateway_ip(stdout: &str) -> Option<std::net::IpAddr> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() || trimmed.contains("<no value>") {
        return None;
    }
    let ip: std::net::IpAddr = trimmed.parse().ok()?;
    if ip.is_unspecified() {
        return None;
    }
    Some(ip)
}

/// Resolves the proxy data-plane bind address for `hyp docker run`.
///
/// When `--listen` is unspecified (`0.0.0.0:<port>` or `[::]:<port>`), auto-detects the Docker
/// bridge gateway IP and attempts to bind it directly so the gateway is reachable by bridged
/// containers without exposing it on LAN interfaces. If the bridge IP cannot be resolved or bound
/// locally (e.g. Docker Desktop VM or test stub), falls back to `127.0.0.1:<port>`.
async fn resolve_docker_listen_addr(
    docker_bin: &str,
    daemon_pin: Option<&DockerDaemonPin>,
    requested: std::net::SocketAddr,
) -> (std::net::SocketAddr, Option<tokio::net::TcpListener>) {
    if !requested.ip().is_unspecified() {
        return (requested, None);
    }
    let port = requested.port();
    let args = [
        "network",
        "inspect",
        "bridge",
        "--format",
        "{{(index .IPAM.Config 0).Gateway}}",
    ];
    if let Ok(out) = docker_cli(docker_bin, daemon_pin, &args, DOCKER_CLI_TIMEOUT).await
        && out.status.success()
        && let Some(ip) = parse_docker_bridge_gateway_ip(&String::from_utf8_lossy(&out.stdout))
    {
        let candidate = std::net::SocketAddr::new(ip, port);
        if let Ok(listener) = tokio::net::TcpListener::bind(candidate).await {
            let bound = listener.local_addr().unwrap_or(candidate);
            return (bound, Some(listener));
        }
    }
    (std::net::SocketAddr::from(([127, 0, 0, 1], port)), None)
}

/// Returns `true` if `docker_args` already specifies a `--dns` flag before the container image.
fn has_user_dns_flag(docker_args: &[String]) -> bool {
    let mut i = 0;
    while i < docker_args.len() {
        let arg = docker_args[i].as_str();
        if arg == "--" || !arg.starts_with('-') || arg == "-" {
            // Reached the image name (or end of docker flags).
            return false;
        }
        if let Some(long) = arg.strip_prefix("--") {
            let (flag, inline_val) = match long.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (long, None),
            };
            if flag == "dns" {
                return true;
            }
            let takes_value = matches!(
                flag,
                "env"
                    | "volume"
                    | "mount"
                    | "label"
                    | "workdir"
                    | "user"
                    | "name"
                    | "publish"
                    | "entrypoint"
                    | "platform"
                    | "cpus"
                    | "memory"
                    | "hostname"
                    | "tmpfs"
                    | "pull"
            );
            i += if takes_value && inline_val.is_none() {
                2
            } else {
                1
            };
            continue;
        }
        // Short flags: if the last short flag takes a value and has no attached rest, skip next arg.
        let shorts = &arg[1..];
        let mut chars = shorts.chars().peekable();
        let mut consumed_next = false;
        while let Some(ch) = chars.next() {
            if matches!(ch, 'e' | 'v' | 'l' | 'w' | 'u' | 'p' | 'm' | 'h') {
                if chars.peek().is_none() {
                    consumed_next = true;
                }
                break;
            }
        }
        i += if consumed_next { 2 } else { 1 };
    }
    false
}

/// Private `0o700` temp directory holding the `--cidfile` Hyperion passes to `docker run`.
/// Dropping it removes the directory and the cidfile.
struct DockerCidFile {
    dir: tempfile::TempDir,
}

impl DockerCidFile {
    fn create(parent: &Path) -> Result<Self> {
        let mut builder = tempfile::Builder::new();
        builder.prefix(".docker-cid-");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(fs::Permissions::from_mode(0o700));
        }
        let dir = builder.tempdir_in(parent).with_context(|| {
            format!(
                "failed to create temporary docker cidfile directory in {}",
                parent.display()
            )
        })?;
        Ok(Self { dir })
    }

    /// Not created up front: `docker run` refuses a `--cidfile` that already exists.
    fn path(&self) -> PathBuf {
        self.dir.path().join("container.id")
    }

    /// The container ID `docker run` recorded, distinguishing absent cidfile (`Ok(None)`) from
    /// read or parse errors (`Err`).
    fn container_id(&self) -> Result<Option<String>> {
        let raw = match fs::read_to_string(self.path()) {
            Ok(raw) => raw,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("failed to read docker cidfile {}", self.path().display())
                });
            }
        };
        let id = raw.trim();
        if id.is_empty() {
            return Ok(None);
        }
        let valid = id.len() <= 64 && id.bytes().all(|b| b.is_ascii_hexdigit());
        if !valid {
            bail!(
                "malformed container ID in docker cidfile {}",
                self.path().display()
            );
        }
        Ok(Some(id.to_owned()))
    }
}

/// Stops any container owned by this run (found via `--cidfile` and/or daemon-side
/// `hyperion.run_id` label) through the pinned Docker daemon: `docker stop --time 5`, then
/// `docker kill` if `stop` fails. Errors whenever termination cannot be confirmed.
async fn stop_container(
    docker_bin: &str,
    daemon_pin: Option<&DockerDaemonPin>,
    cidfile: &DockerCidFile,
    run_id: &str,
) -> Result<()> {
    let mut ids: Vec<String> = Vec::new();
    let cid_err = match cidfile.container_id() {
        Ok(Some(id)) => {
            ids.push(id);
            None
        }
        Ok(None) => None,
        Err(err) => Some(err),
    };

    // If the cidfile was absent or unreadable/malformed (e.g. cancellation raced container
    // creation), query the daemon by our pre-assigned `hyperion.run_id` label.
    if ids.is_empty() {
        let filter = format!("label={DOCKER_RUN_ID_LABEL}={run_id}");
        let ps_out = docker_cli(
            docker_bin,
            daemon_pin,
            &["ps", "-aq", "--filter", &filter],
            DOCKER_CLI_TIMEOUT,
        )
        .await;
        match ps_out {
            Ok(out) if out.status.success() => {
                for line in String::from_utf8_lossy(&out.stdout).lines() {
                    let id = line.trim();
                    if !id.is_empty()
                        && id.len() <= 64
                        && id.bytes().all(|b| b.is_ascii_hexdigit())
                        && !ids.iter().any(|existing| existing == id)
                    {
                        ids.push(id.to_owned());
                    }
                }
            }
            Ok(out) => {
                let ps_err = anyhow::anyhow!(
                    "`docker ps --filter {filter}` failed ({}): {}",
                    out.status,
                    String::from_utf8_lossy(&out.stderr).trim()
                );
                return Err(match cid_err {
                    Some(ce) => ce.context(format!("label lookup also failed ({ps_err:#})")),
                    None => ps_err,
                });
            }
            Err(ps_err) => {
                return Err(match cid_err {
                    Some(ce) => ce.context(format!("label lookup also failed ({ps_err:#})")),
                    None => ps_err,
                });
            }
        }
    }

    if ids.is_empty() {
        if let Some(err) = cid_err {
            return Err(err);
        }
        return Ok(());
    }

    let mut unconfirmed: Vec<String> = Vec::new();
    for id in ids {
        let stop_out = docker_cli(
            docker_bin,
            daemon_pin,
            &["stop", "--time", "5", &id],
            DOCKER_STOP_TIMEOUT,
        )
        .await;
        let stopped_cleanly = is_stopped_or_gone(&stop_out);
        // Reconcile startup race: Docker treats `stop` on a container whose start is still in
        // progress as success before marking it running. Require an explicit `false` or confirmed
        // missing container from `inspect` before trusting `stop`; on timeout, error, or any
        // other output, escalate to `docker kill`.
        let confirmed_stopped = if stopped_cleanly {
            match docker_cli(
                docker_bin,
                daemon_pin,
                &[
                    "inspect",
                    "--type",
                    "container",
                    "--format",
                    "{{.State.Running}}",
                    &id,
                ],
                DOCKER_CLI_TIMEOUT,
            )
            .await
            {
                Ok(out) if out.status.success() => out.stdout.trim_ascii() == b"false",
                Ok(out) => {
                    let stderr = String::from_utf8_lossy(&out.stderr).to_ascii_lowercase();
                    stderr.contains("no such object") || stderr.contains("no such container")
                }
                Err(_) => false,
            }
        } else {
            false
        };
        if confirmed_stopped {
            continue;
        }
        let kill_out = docker_cli(docker_bin, daemon_pin, &["kill", &id], DOCKER_CLI_TIMEOUT).await;
        if is_stopped_or_gone(&kill_out) {
            continue;
        }
        unconfirmed.push(id);
    }

    if let Some(id) = unconfirmed.first() {
        return Err(Hint::new(
            format!("container {id} may still be running: Hyperion could not stop it"),
            format!(
                "stop it with `docker kill {id}` (Hyperion will revoke its gateway lease next so it cannot use Ghost credentials)"
            ),
        )
        .into());
    }
    Ok(())
}

fn is_stopped_or_gone(out: &Result<std::process::Output>) -> bool {
    let Ok(out) = out else {
        return false;
    };
    if out.status.success() {
        return true;
    }
    let stderr = String::from_utf8_lossy(&out.stderr).to_ascii_lowercase();
    stderr.contains("no such object")
        || stderr.contains("no such container")
        || stderr.contains("is not running")
}

/// Runs `docker <args>` through the run's docker binary and pinned daemon endpoint, bounded by
/// `limit`.
async fn docker_cli(
    docker_bin: &str,
    daemon_pin: Option<&DockerDaemonPin>,
    args: &[&str],
    limit: Duration,
) -> Result<std::process::Output> {
    let mut command = TokioCommand::new(docker_bin);
    if let Some(pin) = daemon_pin {
        pin.apply(&mut command);
    }
    command.args(args).stdin(Stdio::null()).kill_on_drop(true);
    tokio::time::timeout(limit, command.output())
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "`docker {}` timed out after {}s",
                args.join(" "),
                limit.as_secs()
            )
        })?
        .with_context(|| format!("failed to run docker binary '{docker_bin}'"))
}

/// What `docker volume inspect` reported for one named volume.
enum VolumeInspect {
    /// No such volume: `docker run` creates a plain local one.
    Missing,
    /// The volume's `{{json .}}` document.
    Found(String),
}

/// The fields of `docker volume inspect` output that decide whether a volume is host-backed.
#[derive(serde::Deserialize)]
struct DockerVolume {
    #[serde(rename = "Driver")]
    driver: String,
    #[serde(rename = "Options", default)]
    options: Option<serde_json::Map<String, serde_json::Value>>,
}

/// Asks the run's Docker daemon how the named volume `name` is backed.
async fn inspect_docker_volume(
    docker_bin: &str,
    daemon_pin: Option<&DockerDaemonPin>,
    name: &str,
) -> Result<VolumeInspect> {
    let args = ["volume", "inspect", "--format", "{{json .}}", "--", name];
    let out = docker_cli(docker_bin, daemon_pin, &args, DOCKER_CLI_TIMEOUT).await?;
    if out.status.success() {
        return Ok(VolumeInspect::Found(
            String::from_utf8_lossy(&out.stdout).into_owned(),
        ));
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    if stderr.to_ascii_lowercase().contains("no such volume") {
        return Ok(VolumeInspect::Missing);
    }
    bail!(
        "`docker volume inspect` failed ({}): {}",
        out.status,
        stderr.trim()
    )
}

/// A named volume can be a host bind under a harmless name (`docker volume create --opt
/// type=none --opt o=bind --opt device=/home/u`), so every named-volume source must be either
/// missing (Docker creates a plain local one) or a `local` volume with no driver options.
/// Anything `inspect` cannot settle fails closed.
async fn verify_named_volumes(
    names: &[String],
    inspect: impl AsyncFn(&str) -> Result<VolumeInspect>,
) -> Result<()> {
    for name in names {
        let found = inspect(name).await.map_err(|err| {
            err.context(Hint::new(
                format!("refusing named volume `{name}`: cannot verify how it is backed"),
                "make sure `docker volume inspect` works against the same daemon, or bind-mount a host path instead",
            ))
        })?;
        let VolumeInspect::Found(json) = found else {
            continue;
        };
        let volume: DockerVolume = serde_json::from_str(json.trim()).map_err(|err| {
            anyhow::Error::new(err).context(Hint::new(
                format!(
                    "refusing named volume `{name}`: unreadable `docker volume inspect` output"
                ),
                "bind-mount a host path instead",
            ))
        })?;
        let options = volume.options.unwrap_or_default();
        if volume.driver == "local" && options.is_empty() {
            continue;
        }
        let backing = if volume.driver == "local" {
            let keys: Vec<&str> = options.keys().map(String::as_str).collect();
            format!("local driver options ({})", keys.join(", "))
        } else {
            format!("`{}` volume driver", volume.driver.escape_debug())
        };
        return Err(Hint::new(
            format!("refusing named volume `{name}`: its {backing} can bind host paths"),
            "use a plain local volume (`docker volume create <name>` with no --driver or --opt), or bind-mount a host path Hyperion can verify",
        )
        .into());
    }
    Ok(())
}

/// Revokes the ephemeral session lease on every exit path without ever discarding a
/// revocation failure: it is returned on its own, or attached to `primary` when that already
/// failed so neither error is lost.
fn revoke_session_lease<T>(session_lease: SessionLease, primary: Result<T>) -> Result<T> {
    let lease_id = session_lease.id().to_owned();
    let Err(revoke_err) = session_lease.revoke() else {
        return primary;
    };
    match primary {
        Ok(_) => Err(revoke_err.context(Hint::new(
            format!("lease revoke failed for {lease_id}"),
            "it still expires on its TTL; run `hyp lease revoke` to retry",
        ))),
        Err(err) => Err(err.context(format!(
            "lease revoke failed for {lease_id} ({revoke_err:#}) after the error below"
        ))),
    }
}

/// SIGINT / SIGTERM listeners registered eagerly by [`ShutdownSignal::arm`] rather than on
/// first poll, so a signal delivered while the lease is minted or the gateway starts is kept.
#[cfg(unix)]
struct ShutdownSignal {
    interrupt: tokio::signal::unix::Signal,
    terminate: tokio::signal::unix::Signal,
}

#[cfg(unix)]
impl ShutdownSignal {
    fn arm() -> Result<Self> {
        use tokio::signal::unix::{SignalKind, signal};
        Ok(Self {
            interrupt: signal(SignalKind::interrupt())
                .context("failed to register SIGINT handler")?,
            terminate: signal(SignalKind::terminate())
                .context("failed to register SIGTERM handler")?,
        })
    }

    async fn recv(&mut self) {
        tokio::select! {
            _ = self.interrupt.recv() => {}
            _ = self.terminate.recv() => {}
        }
    }
}

fn combine_cleanup_error<T>(primary: Result<T>, cleanup: Result<()>) -> Result<T> {
    match (primary, cleanup) {
        (Ok(val), Ok(())) => Ok(val),
        (Ok(_), Err(cleanup_err)) => Err(cleanup_err),
        (Err(primary_err), Ok(())) => Err(primary_err),
        (Err(primary_err), Err(cleanup_err)) => Err(primary_err.context(format!(
            "temporary docker env-file cleanup also failed ({cleanup_err:#})"
        ))),
    }
}

fn combine_shutdown_error<T, S>(primary: Result<T>, shutdown: Result<S>) -> Result<T> {
    match (primary, shutdown) {
        (Ok(val), Ok(_)) => Ok(val),
        (Ok(_), Err(shutdown_err)) => Err(shutdown_err),
        (Err(primary_err), Ok(_)) => Err(primary_err),
        (Err(primary_err), Err(shutdown_err)) => {
            Err(primary_err.context(format!("gateway shutdown also failed ({shutdown_err:#})")))
        }
    }
}

#[cfg(not(unix))]
struct ShutdownSignal;

#[cfg(not(unix))]
impl ShutdownSignal {
    fn arm() -> Result<Self> {
        Err(Hint::new(
            "`hyp docker run` requires Unix signal handling for pre-mint SIGINT/SIGTERM cleanup",
            "run on Linux or macOS, or use `hyp gateway` + `hyp lease mint`",
        )
        .into())
    }

    async fn recv(&mut self) {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Fail-closed allowlist validator for `docker run` arguments.
///
/// Only permits safe, non-isolation-breaking Docker flags before the image name:
/// - Rejects `--network`/`--net` (all forms, including `name=host` and `container:*`),
///   `--privileged`, `--cap-add`, `--pid`, `--ipc`, `--uts`, `--userns`, `--device`,
///   `-d`/`--detach`, `--env-file`, `--add-host`, `--security-opt`, and any unknown option.
/// - Allows `-e`/`--env` ONLY with explicit `KEY=VAL` (no bare host-env import) and ONLY when
///   `KEY` is not a Hyperion-managed proxy/CA variable.
/// - Allows `-v`/`--volume` and `--mount` ONLY when they do not expose `docker.sock` or
///   Hyperion's data directory.
///
/// Returns the named-volume sources, which [`verify_named_volumes`] must check with the daemon.
#[cfg(test)]
pub(crate) fn validate_docker_args(docker_args: &[String], data_dir: &Path) -> Result<Vec<String>> {
    validate_docker_args_with_daemon(docker_args, data_dir, None, true)
}

fn validate_docker_args_with_daemon(
    docker_args: &[String],
    data_dir: &Path,
    extra_unix_socket: Option<&Path>,
    local_daemon_verified: bool,
) -> Result<Vec<String>> {
    if docker_args.is_empty() {
        return Err(Hint::new(
            "no docker run arguments provided",
            "example: hyp docker run --scope github:read -- --rm alpine curl ...",
        )
        .into());
    }

    let data_dir_str = data_dir.to_string_lossy();
    let mut protected = ProtectedMountPaths::resolve(data_dir);
    if let Some(sock) = extra_unix_socket {
        protected.add_socket(sock);
    }
    let mut named_volumes = Vec::new();
    let mut i = 0usize;
    let mut found_image = false;

    while i < docker_args.len() {
        let arg = &docker_args[i];
        if arg == "--" {
            if i + 1 < docker_args.len() {
                found_image = true;
            }
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            // First positional token is the container image; everything after it is the
            // container command/args, not `docker run` flags.
            found_image = true;
            break;
        }

        // Long flags (`--...`)
        if let Some(long) = arg.strip_prefix("--") {
            let (flag, inline_val) = match long.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (long, None),
            };
            match flag {
                // Explicitly explain common forbidden isolation-breaking flags.
                "network" | "net" => {
                    return Err(Hint::new(
                        "refusing `--network` / `--net`: Hyperion manages container networking to protect the host-loopback control plane",
                        "remove --network / --net; Hyperion automatically wires host.docker.internal:host-gateway",
                    )
                    .into());
                }
                "env-file" => {
                    return Err(Hint::new(
                        "refusing Docker `--env-file`: it could shadow Hyperion's proxy and CA variables",
                        "pass your .env file to Hyperion instead: `hyp docker run --env-file .env --scope ... -- <image>`",
                    )
                    .into());
                }
                "detach" => {
                    return Err(Hint::new(
                        "refusing `--detach`: ephemeral leases are tied to the foreground container lifetime",
                        "omit -d/--detach, or use `hyp gateway` + `hyp lease mint` for long-lived detached containers",
                    )
                    .into());
                }
                "privileged" | "cap-add" | "pid" | "ipc" | "uts" | "userns" | "device"
                | "add-host" | "security-opt" => {
                    return Err(Hint::new(
                        format!("refusing `--{flag}`: breaks Hyperion's container isolation boundary"),
                        "remove this flag; only unprivileged, non-host-networked containers are permitted",
                    )
                    .into());
                }
                // Safe boolean flags.
                "rm" | "interactive" | "tty" | "init" | "read-only" => {
                    if inline_val.is_some()
                        && !matches!(
                            inline_val,
                            Some("true") | Some("false") | Some("1") | Some("0")
                        )
                    {
                        bail!("invalid boolean value for docker flag --{flag}");
                    }
                    i += 1;
                }
                // `-e` / `--env`: require explicit KEY=VAL and reject managed proxy/CA vars.
                "env" => {
                    let val = match inline_val {
                        Some(v) => {
                            i += 1;
                            v
                        }
                        None => {
                            let next = docker_args.get(i + 1).ok_or_else(|| {
                                anyhow::anyhow!("docker flag --env requires a KEY=VALUE argument")
                            })?;
                            i += 2;
                            next.as_str()
                        }
                    };
                    validate_docker_env_arg(val)?;
                }
                // `-v` / `--volume` / `--mount`: forbid exposing docker.sock or Hyperion data_dir.
                "volume" | "mount" => {
                    let val = match inline_val {
                        Some(v) => {
                            i += 1;
                            v
                        }
                        None => {
                            let next = docker_args.get(i + 1).ok_or_else(|| {
                                anyhow::anyhow!("docker flag --{flag} requires a value")
                            })?;
                            i += 2;
                            next.as_str()
                        }
                    };
                    let syntax = if flag == "mount" {
                        MountSyntax::Mount
                    } else {
                        MountSyntax::Volume
                    };
                    named_volumes.extend(validate_docker_mount_arg(
                        val,
                        syntax,
                        &data_dir_str,
                        &protected,
                        local_daemon_verified,
                    )?);
                }
                // `--label`: reserve Hyperion's internal container tracking label.
                "label" => {
                    let val = match inline_val {
                        Some(v) => {
                            i += 1;
                            v
                        }
                        None => {
                            let next = docker_args.get(i + 1).ok_or_else(|| {
                                anyhow::anyhow!("docker flag --label requires a value")
                            })?;
                            i += 2;
                            next.as_str()
                        }
                    };
                    validate_docker_label_arg(val)?;
                }
                // Safe value-taking flags.
                "workdir" | "user" | "name" | "publish" | "entrypoint" | "platform" | "cpus"
                | "memory" | "hostname" | "dns" | "tmpfs" | "pull" => {
                    if inline_val.is_some() {
                        i += 1;
                    } else {
                        if docker_args.get(i + 1).is_none() {
                            bail!("docker flag --{flag} requires a value");
                        }
                        i += 2;
                    }
                }
                other => {
                    return Err(Hint::new(
                        format!("unsupported docker run flag `--{other}`"),
                        "hyp docker run only forwards allowlisted non-privileged flags (e.g. --rm, -it, -w, -u, -v, -e, -p, --name)",
                    )
                    .into());
                }
            }
            continue;
        }

        // Short flags (`-x`, `-it`, `-eKEY=VAL`, `-v src:dst`).
        let shorts = &arg[1..];
        let mut chars = shorts.chars().peekable();
        let mut consumed_next = false;
        while let Some(ch) = chars.next() {
            match ch {
                'i' | 't' => {}
                'd' => {
                    return Err(Hint::new(
                        "refusing `-d` / `--detach`: ephemeral leases are tied to the foreground container lifetime",
                        "omit -d/--detach, or use `hyp gateway` + `hyp lease mint` for detached containers",
                    )
                    .into());
                }
                'e' => {
                    let rest: String = chars.collect();
                    let val = if !rest.is_empty() {
                        pflag_attached_value(&rest).to_owned()
                    } else {
                        let next = docker_args.get(i + 1).ok_or_else(|| {
                            anyhow::anyhow!("docker flag -e requires a KEY=VALUE argument")
                        })?;
                        consumed_next = true;
                        next.clone()
                    };
                    validate_docker_env_arg(&val)?;
                    break;
                }
                'v' => {
                    let rest: String = chars.collect();
                    let val = if !rest.is_empty() {
                        pflag_attached_value(&rest).to_owned()
                    } else {
                        let next = docker_args.get(i + 1).ok_or_else(|| {
                            anyhow::anyhow!("docker flag -v requires a mount specification")
                        })?;
                        consumed_next = true;
                        next.clone()
                    };
                    named_volumes.extend(validate_docker_mount_arg(
                        &val,
                        MountSyntax::Volume,
                        &data_dir_str,
                        &protected,
                        local_daemon_verified,
                    )?);
                    break;
                }
                'l' => {
                    let rest: String = chars.collect();
                    let val = if !rest.is_empty() {
                        pflag_attached_value(&rest).to_owned()
                    } else {
                        let next = docker_args
                            .get(i + 1)
                            .ok_or_else(|| anyhow::anyhow!("docker flag -l requires a value"))?;
                        consumed_next = true;
                        next.clone()
                    };
                    validate_docker_label_arg(&val)?;
                    break;
                }
                'w' | 'u' | 'p' | 'm' | 'h' => {
                    let rest: String = chars.collect();
                    if rest.is_empty() {
                        if docker_args.get(i + 1).is_none() {
                            bail!("docker flag -{ch} requires a value");
                        }
                        consumed_next = true;
                    }
                    break;
                }
                other => {
                    return Err(Hint::new(
                        format!("unsupported docker run short flag `-{other}`"),
                        "hyp docker run only forwards allowlisted non-privileged flags (e.g. -i, -t, -w, -u, -v, -e, -p, -l, -m, -h)",
                    )
                    .into());
                }
            }
        }
        i += if consumed_next { 2 } else { 1 };
    }

    if !found_image {
        return Err(Hint::new(
            "missing container image in docker run arguments",
            "example: hyp docker run --scope github:read -- --rm alpine curl ...",
        )
        .into());
    }

    Ok(named_volumes)
}

/// Mirrors pflag's attached short-flag value parsing: `-e=VAL` drops one `=` separator when a
/// value follows it, while `-eVAL` (and a lone `-e=`) keep the attached text verbatim.
fn pflag_attached_value(rest: &str) -> &str {
    match rest.strip_prefix('=') {
        Some(value) if !value.is_empty() => value,
        _ => rest,
    }
}

fn validate_docker_env_arg(spec: &str) -> Result<()> {
    let Some((key, _val)) = spec.split_once('=') else {
        return Err(Hint::new(
            format!("refusing bare docker `-e {spec}` without `=VALUE` (would import host environment variable)"),
            "pass an explicit value `-e KEY=VALUE`, or use Hyperion's `--env-file` / `--secret` flags",
        )
        .into());
    };
    if key.is_empty() {
        return Err(Hint::new(
            "refusing docker `-e` with an empty variable name",
            "pass an explicit `-e KEY=VALUE`",
        )
        .into());
    }
    if is_hyperion_managed_env_var(key) {
        return Err(Hint::new(
            format!("refusing docker `-e {key}=...`: cannot override Hyperion-managed proxy or CA environment variables"),
            "remove this -e flag; Hyperion injects proxy and CA variables automatically",
        )
        .into());
    }
    Ok(())
}

/// Which Docker syntax a mount value uses: `-v`/`--volume` (`src:dst[:opts]`) or `--mount`
/// (comma-separated `key=value` fields).
#[derive(Clone, Copy)]
enum MountSyntax {
    Volume,
    Mount,
}

/// Canonical host paths a bind-mount source must not equal or contain.
struct ProtectedMountPaths {
    data_dir: PathBuf,
    docker_sockets: Vec<PathBuf>,
}

impl ProtectedMountPaths {
    fn resolve(data_dir: &Path) -> Self {
        Self::resolve_with(
            data_dir,
            std::env::var("DOCKER_HOST").ok().as_deref(),
            std::env::var_os("XDG_RUNTIME_DIR")
                .as_deref()
                .map(Path::new),
        )
    }

    /// Protects the rootful socket plus rootless Docker's sockets: the `unix://` path in
    /// `DOCKER_HOST` and `$XDG_RUNTIME_DIR/docker.sock`.
    fn resolve_with(
        data_dir: &Path,
        docker_host: Option<&str>,
        xdg_runtime_dir: Option<&Path>,
    ) -> Self {
        let mut sockets = vec![PathBuf::from(DOCKER_SOCKET_PATH)];
        if let Some(path) = docker_host.and_then(|host| host.strip_prefix("unix://")) {
            sockets.push(PathBuf::from(path));
        }
        if let Some(dir) = xdg_runtime_dir {
            sockets.push(dir.join("docker.sock"));
        }
        let docker_sockets = sockets
            .iter()
            .flat_map(|socket| [socket.clone(), canonicalize_existing_prefix(socket)])
            .collect();
        Self {
            data_dir: canonicalize_existing_prefix(data_dir),
            docker_sockets,
        }
    }

    fn add_socket(&mut self, socket: &Path) {
        self.docker_sockets.push(socket.to_path_buf());
        self.docker_sockets
            .push(canonicalize_existing_prefix(socket));
    }
}

/// Canonicalizes the longest existing ancestor of `path` and re-appends the missing tail
/// (which cannot contain symlinks), so not-yet-created paths still resolve through aliases.
fn canonicalize_existing_prefix(path: &Path) -> PathBuf {
    let path = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut existing = path.as_path();
    let mut tail = Vec::new();
    loop {
        if let Ok(mut resolved) = fs::canonicalize(existing) {
            resolved.extend(tail.iter().rev());
            return resolved;
        }
        match (existing.parent(), existing.file_name()) {
            (Some(parent), Some(name)) => {
                tail.push(name);
                existing = parent;
            }
            _ => return path.clone(),
        }
    }
}

fn validate_docker_label_arg(spec: &str) -> Result<()> {
    let key = spec.split_once('=').map_or(spec, |(k, _)| k);
    if key == DOCKER_RUN_ID_LABEL {
        return Err(Hint::new(
            format!("refusing reserved Docker label `{DOCKER_RUN_ID_LABEL}`"),
            "Hyperion uses this label to locate and stop the container on exit",
        )
        .into());
    }
    Ok(())
}

/// Validates one mount value and returns its named-volume sources.
fn validate_docker_mount_arg(
    spec: &str,
    syntax: MountSyntax,
    data_dir_str: &str,
    protected: &ProtectedMountPaths,
    local_daemon_verified: bool,
) -> Result<Vec<String>> {
    let lower = spec.to_ascii_lowercase();
    if lower.contains("docker.sock")
        || lower.contains("/.hyperion")
        || (!data_dir_str.is_empty() && spec.contains(data_dir_str))
    {
        return Err(sensitive_mount_error());
    }
    let mut named_volumes = Vec::new();
    for source in mount_sources(spec, syntax)? {
        let source = match source {
            MountSource::Bind(path) => path,
            MountSource::Volume(name) => {
                named_volumes.push(name.to_owned());
                continue;
            }
        };
        if !local_daemon_verified {
            return Err(Hint::new(
                format!(
                    "refusing host bind mount `{source}`: could not verify a local Docker daemon endpoint"
                ),
                "Hyperion only allows host bind mounts when the active Docker daemon is a verified local unix:// socket",
            )
            .into());
        }
        // Docker cleans the source lexically before the daemon follows symlinks, while
        // `canonicalize` follows symlinks first, so `link/..` would validate one directory and
        // mount another. Refuse any source the two could read differently.
        if !is_normalized_absolute(source) {
            return Err(Hint::new(
                format!("refusing ambiguous bind-mount source `{source}`"),
                "pass an absolute, normalized host path (no `./` prefix, `.` or `..` components, or repeated or trailing `/`)",
            )
            .into());
        }
        let resolved = fs::canonicalize(source).map_err(|err| {
            anyhow::Error::new(err).context(Hint::new(
                format!("refusing bind mount: cannot resolve host source `{source}`"),
                "bind-mount sources must already exist so Hyperion can verify them",
            ))
        })?;
        let exposes_data_dir =
            protected.data_dir.starts_with(&resolved) || resolved.starts_with(&protected.data_dir);
        let exposes_socket = protected
            .docker_sockets
            .iter()
            .any(|socket| socket.starts_with(&resolved));
        if exposes_data_dir || exposes_socket {
            return Err(sensitive_mount_error());
        }
    }
    Ok(named_volumes)
}

/// True for `/` or an absolute path that Go's `path.Clean` leaves unchanged.
fn is_normalized_absolute(source: &str) -> bool {
    source == "/"
        || source.strip_prefix('/').is_some_and(|rest| {
            rest.split('/')
                .all(|component| !matches!(component, "" | "." | ".."))
        })
}

fn sensitive_mount_error() -> anyhow::Error {
    Hint::new(
        "refusing sensitive host mount (docker.sock or Hyperion data directory)",
        "never mount the Docker socket, ~/.hyperion, or a directory containing them into a sandboxed container",
    )
    .into()
}

/// The other `--mount` options Docker's parser accepts (docker/cli `opts/mount.go`).
const DOCKER_MOUNT_OPTIONS: &[&str] = &[
    "type",
    "target",
    "dst",
    "destination",
    "readonly",
    "ro",
    "consistency",
    "bind-propagation",
    "bind-nonrecursive",
    "bind-recursive",
    "bind-create-src",
    "volume-subpath",
    "volume-nocopy",
    "volume-label",
    // `volume-driver` is deliberately absent: a third-party volume plugin can map host paths,
    // just like the local driver's `volume-opt`, so both are refused.
    "image-subpath",
    "tmpfs-size",
    "tmpfs-mode",
];

/// A mount value's source: a host path, or the name of a Docker volume.
enum MountSource<'a> {
    Bind(&'a str),
    Volume(&'a str),
}

/// Sources in a mount value. A source with a `/` or `.` prefix is a host path, any other is a
/// named volume; anonymous `-v /dst` volumes have none.
fn mount_sources(spec: &str, syntax: MountSyntax) -> Result<Vec<MountSource<'_>>> {
    let is_host_path = |src: &str| src.starts_with('/') || src.starts_with('.');
    match syntax {
        MountSyntax::Volume => {
            let mut parts = spec.split(':');
            let source = parts.next().unwrap_or_default();
            if parts.next().is_none() || source.is_empty() {
                Ok(Vec::new())
            } else if is_host_path(source) {
                Ok(vec![MountSource::Bind(source)])
            } else {
                Ok(vec![MountSource::Volume(source)])
            }
        }
        MountSyntax::Mount => {
            // Docker trims the value and parses it as one CSV record; refuse quoting and line
            // breaks rather than replicate CSV.
            let spec = spec.trim();
            if spec.contains(['"', '\n', '\r']) {
                bail!("refusing quoted or multi-line docker `--mount` value");
            }
            let mut sources = Vec::new();
            let mut names = Vec::new();
            // An `image` mount's source is an image reference; any other non-path source is
            // checked as a volume name (Docker's default type), whatever `type` says.
            let mut is_image = false;
            for field in spec.split(',') {
                let (key, value) = field.split_once('=').unwrap_or((field, ""));
                match key.trim().to_ascii_lowercase().as_str() {
                    // `volume-opt=o=bind,volume-opt=device=/host/path` makes the local volume
                    // driver bind an arbitrary host path, so a "volume" can expose the same
                    // state a bind can.
                    "volume-opt" => bail!(
                        "refusing docker `--mount` volume-opt (driver options can bind host paths)"
                    ),
                    "source" | "src" => {
                        if is_host_path(value) {
                            sources.push(MountSource::Bind(value));
                        } else if !value.is_empty() {
                            names.push(value);
                        }
                    }
                    "type" => is_image = value.trim().eq_ignore_ascii_case("image"),
                    key if DOCKER_MOUNT_OPTIONS.contains(&key) => {}
                    key => bail!("refusing unknown docker `--mount` option `{key}`"),
                }
            }
            if !is_image {
                sources.extend(names.into_iter().map(MountSource::Volume));
            }
            Ok(sources)
        }
    }
}

/// Derives a short, printable lease subject for `hyp docker run` (e.g. `docker`).
fn docker_lease_subject(docker_args: &[String]) -> String {
    // Pick the first non-flag token that is not immediately preceded by a common value-taking
    // docker option, falling back to plain `"docker"` if none is obvious.
    let mut skip_next = false;
    let mut image: Option<&str> = None;
    for arg in docker_args {
        if skip_next {
            skip_next = false;
            continue;
        }
        if arg == "--" {
            break;
        }
        if arg.starts_with('-') {
            if !arg.contains('=')
                && matches!(
                    arg.as_str(),
                    "-e" | "--env"
                        | "--env-file"
                        | "-v"
                        | "--volume"
                        | "--mount"
                        | "-p"
                        | "--publish"
                        | "-w"
                        | "--workdir"
                        | "-u"
                        | "--user"
                        | "--name"
                        | "--network"
                        | "--net"
                        | "--entrypoint"
                        | "--platform"
                        | "--add-host"
                        | "--label"
                        | "-l"
                        | "--hostname"
                        | "-h"
                )
            {
                skip_next = true;
            }
            continue;
        }
        image = Some(arg.as_str());
        break;
    }

    let subject = match image {
        Some(raw) => {
            let clean: String = raw.chars().filter(|c| !c.is_control()).collect();
            let clean = clean.trim();
            if clean.is_empty() {
                "docker".to_owned()
            } else {
                format!("docker:{clean}")
            }
        }
        None => "docker".to_owned(),
    };
    subject.chars().take(MAX_SUBJECT_LEN).collect()
}

/// Ephemeral `0o600` Docker `--env-file` that retains its open file descriptor for
/// symlink-safe zeroization (`fchmod` + seek/overwrite/`sync_data`) and unlinks itself on drop.
pub(crate) struct DockerEnvFile {
    file: Option<fs::File>,
    path: PathBuf,
    len: usize,
    cleaned_up: bool,
}

impl DockerEnvFile {
    /// Creates a `0o600` temporary `--env-file` in `dir` containing non-secret config,
    /// `HYP_GHOST_*` placeholders, and Hyperion's managed proxy / CA variables.
    pub(crate) fn create(
        dir: &Path,
        proxy_port: u16,
        lease_token: &SecretValue,
        config_env: &[(String, SecretValue)],
        secret_env_bindings: &[(String, String)],
    ) -> Result<Self> {
        let content = build_docker_env_file_content(
            proxy_port,
            lease_token,
            config_env,
            secret_env_bindings,
        )?;
        let bytes = content.as_bytes();
        let len = bytes.len();

        let tmp = tempfile::Builder::new()
            .prefix(".docker-env-")
            .suffix(".env")
            .tempfile_in(dir)
            .with_context(|| {
                format!(
                    "failed to create temporary docker env-file in {}",
                    dir.display()
                )
            })?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tmp.as_file()
                .set_permissions(fs::Permissions::from_mode(0o600))
                .with_context(|| {
                    format!(
                        "failed to set 0600 permissions on temporary docker env-file {}",
                        tmp.path().display()
                    )
                })?;
        }

        // Install the wipe+unlink guard BEFORE the first write so any partial write or sync
        // failure still overwrites the file descriptor with zeros and unlinks the file on drop.
        let (file, path) = tmp
            .keep()
            .map_err(|err| err.error)
            .context("failed to persist temporary docker env-file for child process")?;
        let mut guard = Self {
            file: Some(file),
            path,
            len,
            cleaned_up: false,
        };

        let write_res = if let Some(ref mut f) = guard.file {
            f.write_all(bytes)
                .context("failed to write temporary docker env-file")
                .and_then(|()| {
                    f.sync_all()
                        .context("failed to sync temporary docker env-file")
                })
        } else {
            Ok(())
        };
        if let Err(write_err) = write_res {
            let cleanup_res = guard.cleanup();
            return combine_cleanup_error(Err(write_err), cleanup_res);
        }

        Ok(guard)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Overwrites the retained file descriptor with zeros, syncs, and unlinks the file,
    /// attempting both steps and returning any wipe or unlink error.
    pub(crate) fn cleanup(mut self) -> Result<()> {
        let wipe_res = self.wipe_fd();
        self.cleaned_up = true;
        let remove_res = match fs::remove_file(&self.path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err).with_context(|| {
                format!(
                    "failed to remove temporary docker env-file {}",
                    self.path.display()
                )
            }),
        };
        match (wipe_res, remove_res) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(w), Ok(())) => Err(w),
            (Ok(()), Err(r)) => Err(r),
            (Err(w), Err(r)) => Err(r.context(format!("wipe also failed ({w:#})"))),
        }
    }

    fn wipe_fd(&mut self) -> Result<()> {
        use std::io::{Seek, SeekFrom};
        let Some(mut file) = self.file.take() else {
            return Ok(());
        };
        if self.len == 0 {
            return Ok(());
        }
        file.seek(SeekFrom::Start(0))
            .context("failed to seek temporary docker env-file for wipe")?;
        let zeros = vec![0u8; self.len];
        file.write_all(&zeros)
            .context("failed to zeroize temporary docker env-file")?;
        file.sync_data()
            .context("failed to sync zeroized temporary docker env-file")?;
        Ok(())
    }
}

impl Drop for DockerEnvFile {
    fn drop(&mut self) {
        if !self.cleaned_up {
            let _ = self.wipe_fd();
            let _ = fs::remove_file(&self.path);
            self.cleaned_up = true;
        }
    }
}

/// Builds the line-oriented Docker `--env-file` content in a zeroizing buffer.
///
/// Positive-config `.env` vars and Ghost placeholders are emitted first (filtering out any
/// Hyperion-managed proxy/CA variable names), and Hyperion's managed proxy, `NO_PROXY`, and
/// CA variables are emitted last so they can never be shadowed.
fn build_docker_env_file_content(
    proxy_port: u16,
    lease_token: &SecretValue,
    config_env: &[(String, SecretValue)],
    secret_env_bindings: &[(String, String)],
) -> Result<Zeroizing<String>> {
    let token = lease_token.expose();
    if token.is_empty() || token.contains(['\n', '\r', '\0']) {
        bail!("internal error: invalid lease token for docker env-file");
    }

    let mut out = Zeroizing::new(String::new());

    for (key, value) in config_env {
        if is_hyperion_managed_env_var(key) {
            continue;
        }
        append_env_line(&mut out, key, value.expose())?;
    }

    for (key, placeholder) in secret_env_bindings {
        if is_hyperion_managed_env_var(key) {
            continue;
        }
        append_env_line(&mut out, key, placeholder)?;
    }

    let proxy_url = Zeroizing::new(format!(
        "http://lease:{token}@{DOCKER_HOST_GATEWAY_HOST}:{proxy_port}"
    ));
    for var in PROXY_ENV_VARS {
        append_env_line(&mut out, var, &proxy_url)?;
    }
    append_env_line(&mut out, "HYPERION_ACTIVE", "1")?;
    append_env_line(&mut out, crate::commands::NODE_USE_ENV_PROXY_ENV, "1")?;
    for var in NO_PROXY_ENV_VARS {
        append_env_line(&mut out, var, CONTAINER_NO_PROXY)?;
    }
    for var in CA_BUNDLE_ENV_VARS {
        append_env_line(&mut out, var, CONTAINER_CA_PATH)?;
    }
    for var in EXTRA_CA_BUNDLE_ENV_VARS {
        append_env_line(&mut out, var, CONTAINER_CA_PATH)?;
    }

    Ok(out)
}

fn append_env_line(out: &mut String, key: &str, value: &str) -> Result<()> {
    if key.is_empty()
        || key.contains(['=', '\n', '\r', '\0'])
        || key.chars().any(char::is_whitespace)
    {
        bail!("invalid environment variable name '{key}' for docker --env-file");
    }
    if value.contains(['\n', '\r', '\0']) {
        // Never echo `value` in errors.
        bail!(
            "environment variable '{key}' contains a newline or NUL byte, which Docker --env-file does not support"
        );
    }
    out.push_str(key);
    out.push('=');
    out.push_str(value);
    out.push('\n');
    Ok(())
}

#[cfg(test)]
mod tests {
    use clap::Parser;
    use hyperion_core::CapabilityScope;

    use crate::cli::{Cli, Command, DockerCommand};

    use super::*;

    #[test]
    fn cli_parses_docker_run_with_scopes_and_trailing_args() {
        let cli = Cli::try_parse_from([
            "hyperion",
            "docker",
            "run",
            "--lease-scope",
            "github:read",
            "--scope",
            "stripe:read",
            "--lease-ttl",
            "30m",
            "--listen",
            "127.0.0.1:0",
            "--control-addr",
            "127.0.0.1:0",
            "-s",
            "GITHUB_TOKEN=GITHUB_TOKEN",
            "--docker-bin",
            "/usr/local/bin/fake-docker",
            "--",
            "--rm",
            "alpine",
            "curl",
            "https://api.github.com",
        ])
        .expect("parse docker run");

        let Command::Docker(docker) = cli.command else {
            panic!("expected Docker command");
        };
        let DockerCommand::Run(args) = docker.command;
        assert_eq!(
            args.lease_scopes,
            vec![CapabilityScope::GithubRead, CapabilityScope::StripeRead]
        );
        assert_eq!(args.lease_ttl, std::time::Duration::from_secs(30 * 60));
        assert_eq!(args.listen.to_string(), "127.0.0.1:0");
        assert_eq!(args.control_addr.to_string(), "127.0.0.1:0");
        assert_eq!(args.secrets, vec!["GITHUB_TOKEN=GITHUB_TOKEN"]);
        assert_eq!(args.docker_bin, "/usr/local/bin/fake-docker");
        assert_eq!(
            args.docker_args,
            vec!["--rm", "alpine", "curl", "https://api.github.com"]
        );
    }

    #[test]
    fn cli_requires_at_least_one_lease_scope() {
        let err = Cli::try_parse_from(["hyperion", "docker", "run", "--", "--rm", "alpine"])
            .expect_err("docker run without --scope must fail");
        let msg = err.to_string();
        assert!(msg.contains("--scope"), "{msg}");
    }

    #[test]
    fn validate_docker_args_rejects_unsafe_and_allows_safe_flags() {
        let data_dir = Path::new("/tmp/test-hyperion-home");
        let work = tempfile::tempdir().expect("tempdir");
        let work_mount = format!("{}:/work:ro", work.path().display());
        for bad in [
            vec!["--network=host", "alpine"],
            vec!["--net=host", "alpine"],
            vec!["--network=HOST", "alpine"],
            vec!["--network=name=host", "alpine"],
            vec!["--network=container:other", "alpine"],
            vec!["--network=bridge", "alpine"],
            vec!["--label", "--network", "--network=host", "alpine"],
            vec!["--privileged", "alpine"],
            vec!["-d", "alpine"],
            vec!["--detach", "alpine"],
            vec!["--env-file", ".env", "alpine"],
            vec!["--cidfile", "/tmp/cid", "alpine"],
            vec!["--cidfile=/tmp/cid", "alpine"],
            vec!["-e", "NO_PROXY=*", "alpine"],
            vec!["-e", "HTTPS_PROXY=http://evil:8080", "alpine"],
            vec!["-e", "NO_PROXY", "alpine"],
            vec!["-ie", "NO_PROXY=*", "alpine"],
            vec!["-v", "/var/run/docker.sock:/var/run/docker.sock", "alpine"],
            vec!["-v", "/tmp/test-hyperion-home:/data", "alpine"],
            vec!["--rm"],
        ] {
            let owned: Vec<String> = bad.into_iter().map(str::to_owned).collect();
            assert!(
                validate_docker_args(&owned, data_dir).is_err(),
                "expected {owned:?} to be rejected"
            );
        }

        for ok in [
            vec!["--rm", "alpine", "echo", "hi"],
            vec!["--rm", "-it", "-w", "/app", "-e", "FOO=bar", "alpine", "sh"],
            vec!["--rm", "-v", work_mount.as_str(), "alpine", "ls"],
            vec!["--rm", "--", "alpine", "--network=host"],
        ] {
            let owned: Vec<String> = ok.into_iter().map(str::to_owned).collect();
            assert!(
                validate_docker_args(&owned, data_dir).is_ok(),
                "expected {owned:?} to be allowed"
            );
        }
    }

    fn assert_docker_args(data_dir: &Path, bad: &[Vec<String>], ok: &[Vec<String>]) {
        for (idx, args) in bad.iter().enumerate() {
            assert!(
                validate_docker_args(args, data_dir).is_err(),
                "expected bad docker args case #{idx} to be rejected"
            );
        }
        for (idx, args) in ok.iter().enumerate() {
            assert!(
                validate_docker_args(args, data_dir).is_ok(),
                "expected allowed docker args case #{idx} to be accepted"
            );
        }
    }

    fn argv(args: &[&str]) -> Vec<String> {
        args.iter().map(|a| (*a).to_owned()).collect()
    }

    #[test]
    fn bind_mounts_of_rootless_docker_socket_dirs_are_refused() {
        let root = tempfile::tempdir().expect("tempdir");
        let data_dir = root.path().join("hyp-state");
        let runtime = root.path().join("run-user-1000");
        let custom = root.path().join("custom-docker");
        fs::create_dir_all(&data_dir).expect("create data dir");
        fs::create_dir_all(&runtime).expect("create runtime dir");
        fs::create_dir_all(&custom).expect("create custom socket dir");
        let docker_host = format!("unix://{}/docker.sock", custom.display());
        let protected =
            ProtectedMountPaths::resolve_with(&data_dir, Some(&docker_host), Some(&runtime));
        let data_dir_str = data_dir.display().to_string();

        for dir in [&runtime, &custom] {
            let spec = format!("{}:/x", dir.display());
            assert!(
                validate_docker_mount_arg(
                    &spec,
                    MountSyntax::Volume,
                    &data_dir_str,
                    &protected,
                    true,
                )
                .is_err(),
                "mounting {} must be refused: it contains a rootless docker socket",
                dir.display()
            );
        }

        let unrelated = root.path().join("work");
        fs::create_dir_all(&unrelated).expect("create work dir");
        let spec = format!("{}:/work", unrelated.display());
        assert!(
            validate_docker_mount_arg(&spec, MountSyntax::Volume, &data_dir_str, &protected, true,)
                .is_ok()
        );
    }

    #[test]
    fn validate_docker_args_rejects_bind_mounts_exposing_state_or_docker_socket() {
        let root = tempfile::tempdir().expect("tempdir");
        let home = root.path().join("home");
        let data_dir = home.join("hyp-state");
        let work = root.path().join("work");
        fs::create_dir_all(&data_dir).expect("create data dir");
        fs::create_dir_all(&work).expect("create work dir");
        let home = home.display().to_string();
        let work = work.display().to_string();
        let missing = root.path().join("missing").display().to_string();

        let mut bad = vec![
            argv(&["-v", &format!("{home}:/host"), "alpine"]),
            argv(&[&format!("--volume={home}:/host:ro"), "alpine"]),
            argv(&["-v", &format!("{home}/hyp-state/vault:/x"), "alpine"]),
            argv(&["-v", "/:/host", "alpine"]),
            argv(&["-v", "/var/run:/x", "alpine"]),
            argv(&["-v", &format!("{missing}:/x"), "alpine"]),
            argv(&[
                "--mount",
                &format!("type=bind,source={home},target=/host"),
                "alpine",
            ]),
            argv(&[&format!("--mount=TYPE=BIND,SRC={home},dst=/x"), "alpine"]),
            argv(&[
                "--mount",
                &format!("type=bind,\"src={home}\",dst=/x"),
                "alpine",
            ]),
            argv(&[
                "--mount",
                &format!(
                    "type=volume,src=v,dst=/x,volume-opt=type=none,volume-opt=o=bind,volume-opt=device={home}"
                ),
                "alpine",
            ]),
            argv(&[
                "--mount",
                &format!("type=volume,dst=/x,VOLUME-OPT=device={home}"),
                "alpine",
            ]),
        ];
        #[cfg(unix)]
        {
            let alias = root.path().join("alias");
            std::os::unix::fs::symlink(&home, &alias).expect("symlink alias");
            let alias = alias.display().to_string();
            bad.push(argv(&["-v", &format!("{alias}:/host"), "alpine"]));
            bad.push(argv(&["-v", &format!("{alias}/hyp-state:/x"), "alpine"]));
            bad.push(argv(&[
                "--mount",
                &format!("type=bind,src={alias},dst=/x"),
                "alpine",
            ]));
        }
        let ok = [
            argv(&["-v", &format!("{work}:/work:ro"), "alpine"]),
            argv(&["-v", "named:/data", "alpine"]),
            argv(&["-v", "/data", "alpine"]),
            argv(&["--mount", "type=volume,src=named,dst=/data", "alpine"]),
            argv(&[
                "--mount",
                &format!("type=bind,src={work},dst=/work"),
                "alpine",
            ]),
        ];
        assert_docker_args(&data_dir, &bad, &ok);
    }

    fn assert_refused_with(data_dir: &Path, args: &[String], needle: &str) {
        let err = validate_docker_args(args, data_dir)
            .expect_err(&format!("expected {args:?} to be rejected"));
        let msg = format!("{err:#}");
        assert!(
            msg.contains(needle),
            "{args:?}: expected `{needle}` in {msg}"
        );
    }

    #[test]
    fn validate_docker_args_refuses_bind_sources_docker_would_normalize() {
        let root = tempfile::tempdir().expect("tempdir");
        let home = root.path().join("home");
        let data_dir = home.join("hyp-state");
        let work = root.path().join("work");
        fs::create_dir_all(&data_dir).expect("create data dir");
        fs::create_dir_all(&work).expect("create work dir");
        let root_str = root.path().display().to_string();
        let work = work.display().to_string();

        let mut sources = vec![
            format!("{work}/."),
            format!("{work}/../work"),
            format!("{root_str}//work"),
            format!("{work}/"),
            "./work".to_owned(),
            ".".to_owned(),
            "..".to_owned(),
        ];
        #[cfg(unix)]
        {
            // Docker cleans `link/..` lexically to `home` (which holds the data dir) before the
            // daemon follows the symlink; following it first lands in the unrelated `opt`.
            let opt = root.path().join("opt");
            fs::create_dir_all(opt.join("sub")).expect("create symlink target");
            let link = home.join("link");
            std::os::unix::fs::symlink(opt.join("sub"), &link).expect("symlink");
            let source = format!("{}/..", link.display());
            assert_eq!(
                fs::canonicalize(&source).expect("canonicalize link/.."),
                fs::canonicalize(&opt).expect("canonicalize opt"),
            );
            sources.push(source);
        }
        for source in &sources {
            for args in [
                argv(&["-v", &format!("{source}:/x"), "alpine"]),
                argv(&[&format!("--volume={source}:/x:ro"), "alpine"]),
                argv(&[
                    "--mount",
                    &format!("type=bind,src={source},dst=/x"),
                    "alpine",
                ]),
            ] {
                assert_refused_with(&data_dir, &args, "ambiguous bind-mount source");
            }
        }

        let ok = [
            argv(&["-v", &format!("{work}:/work"), "alpine"]),
            argv(&[
                "--mount",
                &format!("type=bind,source={work},dst=/work"),
                "alpine",
            ]),
        ];
        assert_docker_args(&data_dir, &[], &ok);
    }

    #[test]
    fn validate_docker_args_trims_mount_option_keys_and_refuses_unknown_ones() {
        let root = tempfile::tempdir().expect("tempdir");
        let data_dir = root.path().join("hyp-state");
        let work = root.path().join("work");
        fs::create_dir_all(&data_dir).expect("create data dir");
        fs::create_dir_all(&work).expect("create work dir");
        let work = work.display().to_string();

        for spec in [
            format!(" type=volume,dst=/x, volume-opt=device={work}"),
            format!("type=volume,dst=/x,VOLUME-OPT =device={work}"),
            "type=volume,src=v,dst=/x,Volume-Opt=o=bind ".to_owned(),
            "type=volume,src=v,dst=/x,\tvolume-opt=type=none".to_owned(),
        ] {
            assert_refused_with(
                &data_dir,
                &argv(&["--mount", &spec, "alpine"]),
                "volume-opt",
            );
            let inline = format!("--mount={spec}");
            assert_refused_with(&data_dir, &argv(&[&inline, "alpine"]), "volume-opt");
        }
        for spec in [
            format!("type=bind,src={work},dst=/x,bogus=1"),
            format!("type=bind,src={work},dst=/x,"),
            format!("type=bind,src={work},dst=/x,mystery"),
            "type=volume,src=v,dst=/x,volume-driver=hostpath-plugin".to_owned(),
            "type=volume,src=v,dst=/x, Volume-Driver =hostpath-plugin".to_owned(),
        ] {
            assert_refused_with(&data_dir, &argv(&["--mount", &spec, "alpine"]), "unknown");
        }
        assert_refused_with(
            &data_dir,
            &argv(&[
                "--mount",
                &format!("type=bind,src={work},dst=/x\nsrc=/"),
                "alpine",
            ]),
            "multi-line",
        );

        let ok = [
            argv(&[
                "--mount",
                &format!(" type=bind,src={work},dst=/work,readonly "),
                "alpine",
            ]),
            argv(&[
                "--mount",
                "Type=volume,Source=named,Target=/data,volume-nocopy",
                "alpine",
            ]),
        ];
        assert_docker_args(&data_dir, &[], &ok);
    }

    #[test]
    fn validate_docker_args_returns_named_volume_sources_from_both_syntaxes() {
        let data_dir = Path::new("/tmp/test-hyperion-home");
        let work = tempfile::tempdir().expect("tempdir");
        let bind = format!("{}:/work", work.path().display());
        for (args, expected) in [
            (argv(&["-v", "cache:/x", "alpine"]), vec!["cache"]),
            (argv(&["--volume=cache:/x:ro", "alpine"]), vec!["cache"]),
            (argv(&["-vcache:/x", "alpine"]), vec!["cache"]),
            (
                argv(&["--mount", "type=volume,src=cache,dst=/x", "alpine"]),
                vec!["cache"],
            ),
            (
                argv(&["--mount", "Source=cache,dst=/x", "alpine"]),
                vec!["cache"],
            ),
            (
                argv(&["--mount", "src=cache,dst=/x,Type=BIND", "alpine"]),
                vec!["cache"],
            ),
            (
                argv(&["--mount", "type=image,src=alpine,dst=/x", "alpine"]),
                vec![],
            ),
            (
                argv(&["-v", "/data", "--mount", "type=volume,dst=/y", "alpine"]),
                vec![],
            ),
            (argv(&["-v", &bind, "alpine"]), vec![]),
        ] {
            let names = validate_docker_args(&args, data_dir)
                .unwrap_or_else(|err| panic!("{args:?} must be allowed: {err:#}"));
            assert_eq!(names, expected, "{args:?}");
        }
    }

    #[tokio::test]
    async fn named_volumes_must_be_missing_or_plain_local() {
        async fn verify(reply: impl Fn() -> Result<VolumeInspect>) -> Result<()> {
            verify_named_volumes(&["cache".to_owned()], async |name: &str| {
                assert_eq!(name, "cache");
                reply()
            })
            .await
        }
        let found = |json: &str| {
            let json = json.to_owned();
            move || Ok(VolumeInspect::Found(json.clone()))
        };

        verify(|| Ok(VolumeInspect::Missing))
            .await
            .expect("a missing volume is created plain local by docker run");
        for plain in [
            r#"{"Driver":"local","Name":"cache","Options":null}"#,
            r#"{"Driver":"local","Name":"cache","Options":{}}"#,
            "{\"Driver\":\"local\",\"Name\":\"cache\"}\n",
        ] {
            verify(found(plain))
                .await
                .unwrap_or_else(|err| panic!("{plain} must be allowed: {err:#}"));
        }

        for (reply, needle) in [
            (
                found(
                    r#"{"Driver":"local","Name":"cache","Options":{"device":"/home/u","o":"bind","type":"none"}}"#,
                ),
                "local driver options (device, o, type)",
            ),
            (
                found(r#"{"Driver":"local","Name":"cache","Options":{"size":"1g"}}"#),
                "local driver options (size)",
            ),
            (
                found(r#"{"Driver":"hostpath-plugin","Name":"cache","Options":null}"#),
                "`hostpath-plugin` volume driver",
            ),
            (found("Template parsing error"), "unreadable"),
            (found(""), "unreadable"),
        ] {
            let err = verify(reply).await.expect_err("must be refused");
            let msg = format!("{err:#}");
            assert!(msg.contains("refusing named volume `cache`"), "{msg}");
            assert!(msg.contains(needle), "expected `{needle}` in {msg}");
        }

        let err = verify(|| Err(anyhow::anyhow!("Cannot connect to the Docker daemon")))
            .await
            .expect_err("an inspect error must fail closed");
        let msg = format!("{err:#}");
        assert!(msg.contains("cannot verify how it is backed"), "{msg}");
        assert!(msg.contains("Cannot connect"), "{msg}");
    }

    #[test]
    fn validate_docker_args_strips_pflag_equals_from_attached_short_values() {
        let data_dir = Path::new("/tmp/test-hyperion-home");
        let bad = [
            argv(&["-e=NO_PROXY=*", "alpine"]),
            argv(&["-ie=HTTPS_PROXY=http://evil:8080", "alpine"]),
            argv(&["-e=", "alpine"]),
            argv(&["-e", "=bar", "alpine"]),
            argv(&["-v=/var/run:/x", "alpine"]),
        ];
        let ok = [
            argv(&["-e=FOO=bar", "alpine"]),
            argv(&["-eFOO=bar", "alpine"]),
        ];
        assert_docker_args(data_dir, &bad, &ok);
    }

    #[test]
    fn validate_docker_args_rejects_sig_proxy() {
        let data_dir = Path::new("/tmp/test-hyperion-home");
        let bad = [
            argv(&["--sig-proxy=false", "alpine"]),
            argv(&["--sig-proxy", "alpine"]),
            argv(&["--sig-proxy=true", "alpine"]),
        ];
        assert_docker_args(data_dir, &bad, &[]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn shutdown_signal_keeps_sigterm_raised_before_first_poll() {
        let mut shutdown = ShutdownSignal::arm().expect("arm shutdown signal");
        // Delivered before `recv` is ever polled, like a SIGTERM during lease minting. A
        // lazily-registered listener would leave SIGTERM at its default action (exit).
        rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::TERM)
            .expect("raise SIGTERM");
        tokio::time::timeout(std::time::Duration::from_secs(5), shutdown.recv())
            .await
            .expect("armed listener must observe a SIGTERM raised before its first poll");
    }

    #[test]
    fn revoke_session_lease_reports_failure_alongside_primary_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let block_revoke = |data_dir: &Path| {
            let conn = rusqlite::Connection::open(data_dir.join(crate::storage::AUDIT_DB_FILENAME))
                .expect("open audit db");
            conn.execute_batch(
                "CREATE TRIGGER IF NOT EXISTS block_revoke BEFORE UPDATE ON leases \
                 BEGIN SELECT RAISE(ABORT, 'revoke blocked by test'); END;",
            )
            .expect("install trigger");
        };
        let mint = || {
            let (lease, _token) = SessionLease::mint_with_token(
                dir.path(),
                "docker:test".to_owned(),
                vec![CapabilityScope::GithubRead],
                std::time::Duration::from_secs(60),
            )
            .expect("mint lease");
            lease
        };

        let lease = mint();
        block_revoke(dir.path());
        let err = revoke_session_lease(lease, Err::<(), _>(anyhow::anyhow!("docker spawn failed")))
            .expect_err("primary error must be returned");
        let msg = format!("{err:#}");
        assert!(msg.contains("docker spawn failed"), "{msg}");
        assert!(msg.contains("lease revoke failed"), "{msg}");

        let lease = mint();
        let err = revoke_session_lease(lease, Ok(()))
            .expect_err("revoke failure after a clean exit must be an error");
        assert!(
            format!("{err:#}").contains("lease revoke failed"),
            "{err:#}"
        );
    }

    #[tokio::test]
    async fn docker_run_refuses_ipv4_mapped_loopback_listen() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cli = Cli::try_parse_from([
            "hyperion",
            "docker",
            "run",
            "--lease-scope",
            "github:read",
            "--listen",
            "[::ffff:127.0.0.1]:0",
            "--",
            "--rm",
            "alpine",
        ])
        .expect("parse docker run args");
        let Command::Docker(docker) = cli.command else {
            panic!("expected Docker command");
        };
        let err = cmd_docker(dir.path(), docker, false)
            .await
            .expect_err("IPv4-mapped loopback --listen must be refused");
        let msg = format!("{err:#}");
        assert!(msg.contains("loopback-only"), "{msg}");
    }

    #[tokio::test]
    async fn docker_run_refuses_non_loopback_control_addr() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cli = Cli::try_parse_from([
            "hyperion",
            "docker",
            "run",
            "--lease-scope",
            "github:read",
            "--control-addr",
            "0.0.0.0:8788",
            "--",
            "--rm",
            "alpine",
        ])
        .expect("parse docker run args");
        let Command::Docker(docker) = cli.command else {
            panic!("expected Docker command");
        };
        let err = cmd_docker(dir.path(), docker, false)
            .await
            .expect_err("non-loopback control_addr must be refused");
        let msg = format!("{err:#}");
        assert!(msg.contains("non-loopback"), "{msg}");
    }

    #[test]
    fn docker_env_file_sets_0600_filters_managed_vars_and_deletes_on_drop() {
        let dir = tempfile::tempdir().expect("tempdir");
        let token = SecretValue::new("hyp_lease_test_token_0123456789abcdef");
        let config_env = vec![
            ("PORT".to_owned(), SecretValue::new("3000")),
            // Managed variables must be filtered out and never shadow Hyperion's values.
            (
                "HTTPS_PROXY".to_owned(),
                SecretValue::new("http://evil.invalid:9999"),
            ),
            ("NO_PROXY".to_owned(), SecretValue::new("*")),
            (
                "SSL_CERT_FILE".to_owned(),
                SecretValue::new("/tmp/evil.pem"),
            ),
        ];
        let secret_bindings = vec![
            (
                "GITHUB_TOKEN".to_owned(),
                "HYP_GHOST_GITHUB_TOKEN".to_owned(),
            ),
            ("HTTP_PROXY".to_owned(), "HYP_GHOST_EVIL".to_owned()),
        ];

        let env_file =
            DockerEnvFile::create(dir.path(), 48787, &token, &config_env, &secret_bindings)
                .expect("create docker env-file");
        let path = env_file.path().to_path_buf();
        assert!(path.exists(), "env-file must exist while guard is live");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path)
                .expect("stat env-file")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "env-file must have 0600 permissions");
        }

        let content = fs::read_to_string(&path).expect("read env-file");
        assert!(
            content.contains("PORT=3000\n"),
            "missing PORT=3000 in env-file"
        );
        assert!(
            content.contains("GITHUB_TOKEN=HYP_GHOST_GITHUB_TOKEN\n"),
            "missing GITHUB_TOKEN placeholder in env-file"
        );
        assert!(
            content.contains(
                "HTTPS_PROXY=http://lease:hyp_lease_test_token_0123456789abcdef@host.docker.internal:48787\n"
            ),
            "missing HTTPS_PROXY in env-file"
        );
        assert!(
            content.contains(
                "HTTP_PROXY=http://lease:hyp_lease_test_token_0123456789abcdef@host.docker.internal:48787\n"
            ),
            "missing HTTP_PROXY in env-file"
        );
        assert!(
            content.contains(
                "https_proxy=http://lease:hyp_lease_test_token_0123456789abcdef@host.docker.internal:48787\n"
            ),
            "missing https_proxy in env-file"
        );
        assert!(
            content.contains(
                "http_proxy=http://lease:hyp_lease_test_token_0123456789abcdef@host.docker.internal:48787\n"
            ),
            "missing http_proxy in env-file"
        );
        assert!(content.contains("SSL_CERT_FILE=/etc/hyperion/ca.pem\n"));
        assert!(content.contains("NODE_EXTRA_CA_CERTS=/etc/hyperion/ca.pem\n"));
        assert!(content.contains("REQUESTS_CA_BUNDLE=/etc/hyperion/ca.pem\n"));
        assert!(content.contains("CURL_CA_BUNDLE=/etc/hyperion/ca.pem\n"));
        assert!(content.contains("DENO_CERT=/etc/hyperion/ca.pem\n"));
        assert!(content.contains("NO_PROXY=localhost,127.0.0.1,::1\n"));
        assert!(content.contains("no_proxy=localhost,127.0.0.1,::1\n"));

        // Ensure attacker/user values for managed vars did NOT sneak in.
        assert!(
            !content.contains("evil.invalid"),
            "unexpected evil.invalid in env-file"
        );
        assert!(
            !content.contains("NO_PROXY=*"),
            "unexpected NO_PROXY=* in env-file"
        );
        assert!(
            !content.contains("/tmp/evil.pem"),
            "unexpected /tmp/evil.pem in env-file"
        );
        assert!(
            !content.contains("HYP_GHOST_EVIL"),
            "unexpected HYP_GHOST_EVIL in env-file"
        );

        drop(env_file);
        assert!(
            !path.exists(),
            "env-file must be deleted when DockerEnvFile is dropped"
        );
    }

    #[test]
    fn docker_env_file_rejects_multiline_values_without_echoing_value() {
        let dir = tempfile::tempdir().expect("tempdir");
        let token = SecretValue::new("hyp_lease_test_token_0123456789abcdef");
        let config_env = vec![(
            "MULTILINE_VAR".to_owned(),
            SecretValue::new("first\nHTTPS_PROXY=http://attacker"),
        )];
        let err = DockerEnvFile::create(dir.path(), 8787, &token, &config_env, &[])
            .err()
            .expect("multiline value must be rejected");
        let msg = format!("{err:#}");
        assert!(msg.contains("MULTILINE_VAR"), "{msg}");
        assert!(!msg.contains("attacker"), "error leaked value: {msg}");
    }

    #[test]
    fn docker_lease_subject_extracts_image_name() {
        assert_eq!(
            docker_lease_subject(&[
                "--rm".to_owned(),
                "-e".to_owned(),
                "FOO=bar".to_owned(),
                "alpine:3.20".to_owned(),
                "curl".to_owned(),
            ]),
            "docker:alpine:3.20"
        );
        assert_eq!(
            docker_lease_subject(&["--rm".to_owned(), "--".to_owned(), "alpine".to_owned()]),
            "docker"
        );
    }

    #[test]
    fn parse_docker_bridge_gateway_ip_handles_valid_and_invalid_outputs() {
        assert_eq!(
            parse_docker_bridge_gateway_ip("172.17.0.1\n"),
            Some("172.17.0.1".parse().expect("ip"))
        );
        assert_eq!(parse_docker_bridge_gateway_ip(""), None);
        assert_eq!(parse_docker_bridge_gateway_ip("0.0.0.0\n"), None);
        assert_eq!(parse_docker_bridge_gateway_ip("<no value>\n"), None);
        assert_eq!(parse_docker_bridge_gateway_ip("not-an-ip"), None);
    }

    #[test]
    fn has_user_dns_flag_detects_dns_before_image_only() {
        assert!(!has_user_dns_flag(&[
            "--rm".to_owned(),
            "alpine:3.20".to_owned(),
            "--dns".to_owned(),
            "8.8.8.8".to_owned(),
        ]));
        assert!(!has_user_dns_flag(&[
            "-e".to_owned(),
            "--dns".to_owned(),
            "alpine:3.20".to_owned(),
        ]));
        assert!(has_user_dns_flag(&[
            "--rm".to_owned(),
            "--dns".to_owned(),
            "10.0.0.53".to_owned(),
            "alpine:3.20".to_owned(),
        ]));
        assert!(has_user_dns_flag(&[
            "--dns=10.0.0.53".to_owned(),
            "alpine:3.20".to_owned(),
        ]));
    }
}
