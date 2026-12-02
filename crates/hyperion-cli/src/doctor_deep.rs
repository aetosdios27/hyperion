//! Tier 2 (`hyp doctor --deep` local-only live loopback MITM wire probes) and
//! Tier 3 (`hyp doctor --fix` safe deterministic auto-remediation).

use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use hyperion_core::{
    AuditLedger, CapabilityTokenService, InMemoryVault, PROXY_ENV_VARS, PolicyEngine, SecretValue,
    SecretVault,
};
use hyperion_proxy::{
    CA_BUNDLE_FILENAME, CA_CERT_FILENAME, CA_KEY_FILENAME, DEFAULT_CA_CACHE_SIZE,
    EscalationCoordinator, HyperionProxyHandler, LocalCa, ProxyShared,
    build_client_tls_config_for_ca, start_doctor_echo_server, start_proxy_with_tls_config,
};
use tokio::net::TcpListener;
use tokio::process::Command as TokioCommand;
use tokio::sync::oneshot;

use crate::commands::{
    ADDITIVE_CA_CERT_ENV_VARS, NODE_USE_ENV_PROXY_ENV, REPLACEMENT_CA_BUNDLE_ENV_VARS,
    STRIPPED_CHILD_ENV_VARS,
};
use crate::storage::{
    AUDIT_DB_FILENAME, CONFIG_FILENAME, STARTER_CONFIG_TOML, VAULT_FILE_FILENAME,
    VAULT_KEY_FILENAME, ensure_data_dir, list_control_token_paths,
};
use crate::ux_cmd::{CheckStatus, DoctorCheck, find_on_path};

const PROBE_PLACEHOLDER: &str = "HYP_GHOST_DOCTOR_PROBE";
const PROBE_SECRET: &str = "hyp_doctor_secret_probe_999";
const RUNTIME_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Tier 3 (`hyp doctor --fix`): safely auto-repairs deterministic, non-destructive issues.
///
/// Never modifies custom `hyperion.toml` rules or `.env` files.
pub fn apply_safe_fixes(data_dir: &Path) -> Vec<String> {
    let mut actions = Vec::new();

    if !data_dir.is_dir() && ensure_data_dir(data_dir).is_ok() {
        actions.push(format!("created data directory {}", data_dir.display()));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        if data_dir.is_dir()
            && let Ok(meta) = fs::metadata(data_dir)
            && (meta.permissions().mode() & 0o077) != 0
            && fs::set_permissions(data_dir, fs::Permissions::from_mode(0o700)).is_ok()
        {
            actions.push(format!("set 0700 permissions on {}", data_dir.display()));
        }

        let sensitive = [CA_KEY_FILENAME, VAULT_KEY_FILENAME, VAULT_FILE_FILENAME]
            .into_iter()
            .map(|file| data_dir.join(file))
            .chain(list_control_token_paths(data_dir));
        for path in sensitive {
            if path.is_file()
                && let Ok(meta) = fs::metadata(&path)
                && (meta.permissions().mode() & 0o077) != 0
                && fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).is_ok()
            {
                actions.push(format!("set 0600 permissions on {}", path.display()));
            }
        }
    }

    let cert_path = data_dir.join(CA_CERT_FILENAME);
    let key_path = data_dir.join(CA_KEY_FILENAME);
    let bundle_path = data_dir.join(CA_BUNDLE_FILENAME);

    if !cert_path.is_file() || !key_path.is_file() {
        if LocalCa::load_or_generate(data_dir).is_ok() {
            actions.push(format!(
                "generated local MITM CA and ca-bundle.pem in {}",
                data_dir.display()
            ));
        }
    } else if matches!(LocalCa::is_legacy_unbounded_expiry(data_dir), Ok(true)) {
        // Detect a running daemon before rotating: live daemons publish a per-port operator
        // token (removed on shutdown), and the default `hyp up` holds the control port.
        let daemon_running = !list_control_token_paths(data_dir).is_empty()
            || std::net::TcpListener::bind(hyperion_core::DEFAULT_CONTROL_ADDR).is_err();
        if LocalCa::rotate(data_dir).is_ok() {
            actions.push(
                "rotated legacy 4096-01-01 root CA to 10-year validity and refreshed ca-bundle.pem"
                    .to_owned(),
            );
            if daemon_running {
                anstream::eprintln!(
                    "{}",
                    crate::term::paint(
                        crate::term::WARN,
                        "warning: a Hyperion daemon is running with the old root CA; restart `hyp up` (and any `hyp <agent>` sessions) to load the new CA"
                    )
                );
            }
        }
    } else if !bundle_path.is_file() && LocalCa::load_or_generate(data_dir).is_ok() {
        actions.push(format!("generated combined {}", bundle_path.display()));
    }

    let config_path = data_dir.join(CONFIG_FILENAME);
    if !config_path.is_file() && fs::write(&config_path, STARTER_CONFIG_TOML).is_ok() {
        actions.push(format!("created starter {}", config_path.display()));
    }

    let ledger_path = data_dir.join(AUDIT_DB_FILENAME);
    if !ledger_path.is_file() && AuditLedger::open(&ledger_path).is_ok() {
        actions.push(format!(
            "initialized audit ledger {}",
            ledger_path.display()
        ));
    }

    #[cfg(unix)]
    if let Ok(exe) = std::env::current_exe()
        && let Ok(canon) = fs::canonicalize(&exe)
        && canon.file_name().and_then(|n| n.to_str()) == Some("hyperion")
        && let Some(bin_dir) = canon.parent()
    {
        let hyp_link = bin_dir.join("hyp");
        // Only repair a dangling `hyp` symlink; never create one where the user has none.
        let broken = fs::symlink_metadata(&hyp_link)
            .is_ok_and(|meta| meta.file_type().is_symlink() && !hyp_link.exists());
        if broken {
            let _ = fs::remove_file(&hyp_link);
            if std::os::unix::fs::symlink("hyperion", &hyp_link).is_ok() {
                actions.push(format!("repaired `hyp` symlink at {}", hyp_link.display()));
            }
        }
    }

    actions
}

/// Tier 2 (`hyp doctor --deep`): boots an ephemeral in-process Hyperion MITM proxy and
/// local-only HTTPS echo + SSE server on `127.0.0.1:0`, then probes installed runtimes
/// (`curl`, `python3`, `node`, `bun`, `deno`) and SSE flush latency.
pub async fn run_deep_loopback_probes(data_dir: &Path) -> Vec<DoctorCheck> {
    let mut checks = Vec::new();

    if !data_dir.join(CA_CERT_FILENAME).is_file() || !data_dir.join(CA_KEY_FILENAME).is_file() {
        checks.push(DoctorCheck {
            id: "deep_probe".to_owned(),
            status: CheckStatus::Fail,
            message: "cannot run --deep loopback probe before local CA is initialized".to_owned(),
            remediation: Some("hyp init".to_owned()),
        });
        return checks;
    }

    let ca = match LocalCa::load_or_generate(data_dir) {
        Ok(ca) => ca,
        Err(err) => {
            checks.push(DoctorCheck {
                id: "deep_probe".to_owned(),
                status: CheckStatus::Fail,
                message: format!("failed to load local CA for --deep probe: {err}"),
                remediation: Some("hyp doctor --fix".to_owned()),
            });
            return checks;
        }
    };

    let upstream_tls = match build_client_tls_config_for_ca(&ca) {
        Ok(cfg) => cfg,
        Err(err) => {
            checks.push(DoctorCheck {
                id: "deep_probe".to_owned(),
                status: CheckStatus::Fail,
                message: format!("failed to build probe TLS config: {err}"),
                remediation: None,
            });
            return checks;
        }
    };

    let (echo_shutdown_tx, echo_shutdown_rx) = oneshot::channel::<()>();
    let (echo_addr, echo_handle) =
        match start_doctor_echo_server(&ca, PROBE_SECRET.to_owned(), echo_shutdown_rx).await {
            Ok(pair) => pair,
            Err(err) => {
                checks.push(DoctorCheck {
                    id: "deep_probe".to_owned(),
                    status: CheckStatus::Fail,
                    message: format!("failed to start local HTTPS echo server: {err}"),
                    remediation: None,
                });
                return checks;
            }
        };

    let policy_toml = r#"
version = 1
[defaults]
unmatched_action = "allow"
tofu_pin_unscoped_secrets = false
"#;
    let Ok(policy) = PolicyEngine::from_toml(policy_toml) else {
        let _ = echo_shutdown_tx.send(());
        let _ = echo_handle.await;
        return checks;
    };
    let vault = Arc::new(InMemoryVault::new());
    let _ = vault.set(PROBE_PLACEHOLDER, SecretValue::new(PROBE_SECRET.to_owned()));
    let Ok(ledger) = AuditLedger::open_in_memory() else {
        let _ = echo_shutdown_tx.send(());
        let _ = echo_handle.await;
        return checks;
    };
    let ledger = Arc::new(ledger);
    let token_service = Arc::new(CapabilityTokenService::new([7u8; 32]));
    let coordinator = Arc::new(EscalationCoordinator::new(
        Arc::clone(&ledger),
        token_service,
    ));
    let shared = Arc::new(ProxyShared::new(
        Arc::new(policy),
        vault,
        coordinator,
        ledger,
    ));

    let Ok(proxy_listener) = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await else {
        let _ = echo_shutdown_tx.send(());
        let _ = echo_handle.await;
        return checks;
    };
    let Ok(proxy_addr) = proxy_listener.local_addr() else {
        let _ = echo_shutdown_tx.send(());
        let _ = echo_handle.await;
        return checks;
    };
    let (proxy_shutdown_tx, proxy_shutdown_rx) = oneshot::channel::<()>();
    let handler = HyperionProxyHandler::new(shared);
    let proxy_task = tokio::spawn(async move {
        let _ = start_proxy_with_tls_config(
            proxy_listener,
            &ca,
            DEFAULT_CA_CACHE_SIZE,
            handler,
            Some(upstream_tls),
            async move {
                let _ = proxy_shutdown_rx.await;
            },
        )
        .await;
    });

    let proxy_url = format!("http://{proxy_addr}");
    let echo_url = format!("https://localhost:{}/echo", echo_addr.port());
    let sse_url = format!("https://localhost:{}/sse", echo_addr.port());
    let ca_cert = data_dir.join(CA_CERT_FILENAME);
    let ca_bundle = data_dir.join(CA_BUNDLE_FILENAME);

    // Probe installed runtimes in sequence (each strictly capped at 2s).
    let runtimes: &[(&str, Vec<String>)] = &[
        (
            "curl",
            vec![
                "-fsS".into(),
                "--max-time".into(),
                "2".into(),
                "-H".into(),
                format!("X-Doctor-Token: {PROBE_PLACEHOLDER}"),
                echo_url.clone(),
            ],
        ),
        (
            "python3",
            vec![
                "-c".into(),
                format!(
                    "import urllib.request; r=urllib.request.Request('{echo_url}', headers={{'X-Doctor-Token':'{PROBE_PLACEHOLDER}'}}); print(urllib.request.urlopen(r, timeout=2).read().decode())"
                ),
            ],
        ),
        (
            "node",
            vec![
                "-e".into(),
                format!(
                    "fetch('{echo_url}', {{headers:{{'X-Doctor-Token':'{PROBE_PLACEHOLDER}'}}}}).then(r=>r.text()).then(t=>console.log(t)).catch(e=>{{console.error(e);process.exit(1)}})"
                ),
            ],
        ),
        (
            "bun",
            vec![
                "-e".into(),
                format!(
                    "fetch('{echo_url}', {{headers:{{'X-Doctor-Token':'{PROBE_PLACEHOLDER}'}}}}).then(r=>r.text()).then(t=>console.log(t)).catch(e=>{{console.error(e);process.exit(1)}})"
                ),
            ],
        ),
        (
            "deno",
            vec![
                "eval".into(),
                format!(
                    "const r = await fetch('{echo_url}', {{headers:{{'X-Doctor-Token':'{PROBE_PLACEHOLDER}'}}}}); console.log(await r.text());"
                ),
            ],
        ),
    ];

    for (runtime, args) in runtimes {
        if find_on_path(runtime).is_none() {
            continue;
        }
        checks.push(probe_runtime(runtime, args, &proxy_url, &ca_cert, &ca_bundle).await);
    }

    // Probe SSE first-chunk flush latency (<50ms) through the live MITM proxy + StreamScrubber.
    checks.push(probe_sse_flush_latency(proxy_addr, &sse_url, &ca_cert).await);

    let _ = proxy_shutdown_tx.send(());
    let _ = echo_shutdown_tx.send(());
    let _ = proxy_task.await;
    let _ = echo_handle.await;

    checks
}

async fn probe_runtime(
    runtime: &str,
    args: &[String],
    proxy_url: &str,
    ca_cert: &Path,
    ca_bundle: &Path,
) -> DoctorCheck {
    let id = format!("wire_{runtime}");
    let mut cmd = TokioCommand::new(runtime);
    cmd.args(args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());

    for var in STRIPPED_CHILD_ENV_VARS {
        cmd.env_remove(var);
    }
    for var in PROXY_ENV_VARS {
        cmd.env(var, proxy_url);
    }
    cmd.env(NODE_USE_ENV_PROXY_ENV, "1");
    // Explicitly clear NO_PROXY so the probe routes `localhost` through the local MITM proxy.
    cmd.env("NO_PROXY", "");
    cmd.env("no_proxy", "");
    for var in REPLACEMENT_CA_BUNDLE_ENV_VARS {
        cmd.env(var, ca_bundle);
    }
    for var in ADDITIVE_CA_CERT_ENV_VARS {
        cmd.env(var, ca_cert);
    }

    let started = Instant::now();
    let output = match tokio::time::timeout(RUNTIME_PROBE_TIMEOUT, cmd.output()).await {
        Ok(Ok(out)) => out,
        Ok(Err(err)) => {
            return DoctorCheck {
                id,
                status: CheckStatus::Fail,
                message: format!("{runtime} wire probe failed to spawn: {}", err.kind()),
                remediation: None,
            };
        }
        Err(_) => {
            return DoctorCheck {
                id,
                status: CheckStatus::Fail,
                message: format!("{runtime} wire probe timed out after 2s"),
                remediation: None,
            };
        }
    };

    let elapsed_ms = started.elapsed().as_millis();
    if !output.status.success() {
        return DoctorCheck {
            id,
            status: CheckStatus::Fail,
            message: format!(
                "{runtime} failed HTTPS MITM probe (exit {}) — check CA trust or proxy support",
                output.status.code().unwrap_or(-1)
            ),
            remediation: Some("hyp doctor --fix".to_owned()),
        };
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let swapped = stdout.contains("\"swapped\":true");
    let scrubbed = stdout.contains(&format!("[REDACTED:{PROBE_PLACEHOLDER}]"))
        && !stdout.contains(PROBE_SECRET);

    if swapped && scrubbed {
        DoctorCheck {
            id,
            status: CheckStatus::Ok,
            message: format!("{runtime} passed MITM trust + Ghost swap + scrub ({elapsed_ms}ms)"),
            remediation: None,
        }
    } else if !swapped {
        DoctorCheck {
            id,
            status: CheckStatus::Fail,
            message: format!("{runtime} bypassed HTTPS_PROXY (Ghost placeholder was not swapped)"),
            remediation: Some(format!(
                "ensure {runtime} respects HTTPS_PROXY / NODE_USE_ENV_PROXY=1"
            )),
        }
    } else {
        DoctorCheck {
            id,
            status: CheckStatus::Fail,
            message: format!("{runtime} response scrubbing verification failed"),
            remediation: None,
        }
    }
}

/// Reads until the first complete SSE event (`\n\n`) or EOF, returning the bytes read.
async fn read_first_event(
    stdout: &mut tokio::process::ChildStdout,
    buf: &mut [u8],
) -> std::io::Result<usize> {
    use tokio::io::AsyncReadExt as _;
    let mut filled = 0;
    while filled < buf.len() {
        let n = stdout.read(&mut buf[filled..]).await?;
        if n == 0 {
            break;
        }
        filled += n;
        if buf[..filled].windows(2).any(|w| w == b"\n\n") {
            break;
        }
    }
    Ok(filled)
}

async fn probe_sse_flush_latency(
    proxy_addr: SocketAddr,
    sse_url: &str,
    ca_cert: &Path,
) -> DoctorCheck {
    let id = "wire_sse_flush".to_owned();
    if find_on_path("curl").is_none() {
        return DoctorCheck {
            id,
            status: CheckStatus::Ok,
            message: "SSE flush probe skipped (curl not on PATH)".to_owned(),
            remediation: None,
        };
    }

    let proxy_url = format!("http://{proxy_addr}");
    let mut cmd = TokioCommand::new("curl");
    cmd.args([
        "-fsSN",
        "--max-time",
        "2",
        "-H",
        &format!("X-Doctor-Token: {PROBE_PLACEHOLDER}"),
        sse_url,
    ])
    .stdout(std::process::Stdio::piped())
    .stderr(std::process::Stdio::null())
    .env("HTTPS_PROXY", &proxy_url)
    .env("https_proxy", &proxy_url)
    .env("NO_PROXY", "")
    .env("no_proxy", "")
    .env("CURL_CA_BUNDLE", ca_cert)
    .env("SSL_CERT_FILE", ca_cert);

    let Ok(mut child) = cmd.spawn() else {
        return DoctorCheck {
            id,
            status: CheckStatus::Warn,
            message: "could not spawn curl for SSE flush probe".to_owned(),
            remediation: None,
        };
    };

    let Some(mut stdout) = child.stdout.take() else {
        let _ = child.kill().await;
        return DoctorCheck {
            id,
            status: CheckStatus::Warn,
            message: "SSE probe stdout unavailable".to_owned(),
            remediation: None,
        };
    };

    let started = Instant::now();
    let mut first_buf = [0u8; 256];
    // The echo server waits 150ms between events, so a first read that holds the
    // whole scrubbed first event and none of the second proves the proxy streams instead of
    // buffering. The time to first event includes curl startup and two TLS handshakes, so it is
    // only reported, never compared to a budget.
    let first_read = tokio::time::timeout(
        RUNTIME_PROBE_TIMEOUT,
        read_first_event(&mut stdout, &mut first_buf),
    )
    .await;
    let first_ms = started.elapsed().as_millis();
    let _ = child.kill().await;

    match first_read {
        Ok(Ok(n)) if n > 0 => {
            let chunk = String::from_utf8_lossy(&first_buf[..n]);
            let streamed = chunk.contains("chunk1")
                && chunk.contains(&format!("[REDACTED:{PROBE_PLACEHOLDER}]"))
                && !chunk.contains(PROBE_SECRET)
                && !chunk.contains("chunk2");
            if streamed {
                DoctorCheck {
                    id,
                    status: CheckStatus::Ok,
                    message: format!(
                        "SSE event streamed and scrubbed before the next event ({first_ms}ms to first event)"
                    ),
                    remediation: None,
                }
            } else {
                DoctorCheck {
                    id,
                    status: CheckStatus::Fail,
                    message: "SSE first-chunk did not match expected scrubbed event".to_owned(),
                    remediation: None,
                }
            }
        }
        _ => DoctorCheck {
            id,
            status: CheckStatus::Fail,
            message: "SSE stream buffered or timed out before first chunk arrived".to_owned(),
            remediation: None,
        },
    }
}
