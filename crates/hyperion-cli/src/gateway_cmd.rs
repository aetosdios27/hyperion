use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use hyperion_core::protocol::DEFAULT_PROXY_ADDR;
use hyperion_proxy::CidrNet;
use tokio::io::AsyncReadExt;

use crate::cli::GatewayArgs;
use crate::commands::{
    DaemonStartParams, ensure_initialized, has_operator_terminal, report_env_load,
    report_unresolved_secrets, start_daemon,
};
use crate::popup::{SurfaceContext, resolve_surface};
use crate::storage::{PlainPolicy, load_env_file_vault_with_auto, open_vault};
use crate::term::{self, BOLD, DIM, LINK, OK, paint};

const TAILSCALE_IPV4_CIDR: &str = "100.64.0.0/10";
const TAILSCALE_IPV6_CIDR: &str = "fd7a:115c:a1e0::/48";
const TAILSCALE_TIMEOUT: Duration = Duration::from_secs(5);
const TAILSCALE_SETUP_HINT: &str = "install Tailscale, run `tailscale up`, and verify that `tailscale ip -4` prints this host's tailnet IPv4";

/// Runs Hyperion's split-plane egress gateway (`hyp gateway`).
///
/// The data plane (`--listen`, default `127.0.0.1:8787`) accepts ONLY lease-authenticated HTTP/S
/// proxy traffic (`Proxy-Authorization: Basic base64("lease:<token>")`), rejects host-local
/// targets, and never exposes `/api/audit`, `/api/events`, or the vault. The control plane
/// (`--control-addr`, default `127.0.0.1:8788`) stays strictly on host loopback.
pub async fn cmd_gateway(data_dir: &Path, args: GatewayArgs, verbose: bool) -> Result<()> {
    // Enforce the split-plane invariant immediately before touching disk or sockets.
    if !args.control_addr.ip().is_loopback() {
        return Err(term::Hint::new(
            format!(
                "refusing to bind gateway control plane on non-loopback address {}",
                args.control_addr
            ),
            "keep --control-addr on 127.0.0.1 or ::1; use --listen for remote agents or containers",
        )
        .into());
    }

    if let Some(public_url) = &args.public_url {
        validate_public_url(public_url)?;
    }

    let default_listen: SocketAddr = DEFAULT_PROXY_ADDR.parse()?;
    let mut allow_cidrs = args.allow_cidrs;
    let listen = if args.tailscale {
        let tailnet_v4: CidrNet = TAILSCALE_IPV4_CIDR.parse()?;
        if let Some(explicit) = args.listen
            && !tailnet_v4.contains(explicit.ip())
        {
            return Err(term::Hint::new(
                "--tailscale requires --listen to use the host's Tailscale IPv4",
                "omit --listen to auto-bind, or pass the address from `tailscale ip -4` and a port",
            )
            .into());
        }
        let ip = detect_tailscale_ipv4(tailnet_v4).await?;
        if let Some(explicit) = args.listen
            && explicit.ip() != ip
        {
            return Err(term::Hint::new(
                format!("--listen must use this host's Tailscale IPv4 ({ip})"),
                "omit --listen to auto-bind, or use the detected IP and your desired port",
            )
            .into());
        }
        allow_cidrs.extend([tailnet_v4, TAILSCALE_IPV6_CIDR.parse()?]);
        SocketAddr::from((ip, args.listen.unwrap_or(default_listen).port()))
    } else {
        args.listen.unwrap_or(default_listen)
    };

    if !args.tailscale && !listen.ip().is_loopback() {
        anstream::eprintln!(
            "  {} {}",
            paint(crate::term::WARN, "!"),
            paint(
                DIM,
                format!(
                    "binding plaintext proxy data plane on non-loopback {} — only expose this on a trusted container bridge or encrypted tunnel",
                    listen
                )
            )
        );
    }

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
    let started = Instant::now();
    let daemon = start_daemon(DaemonStartParams {
        data_dir,
        config_path: args.config.as_deref(),
        presets: &args.presets,
        no_default_preset: args.no_default_preset,
        proxy_addr: listen,
        proxy_listener: None,
        allow_cidrs,
        control_addr: args.control_addr,
        relay_addr: args.relay_addr,
        public_url: args.public_url.as_deref(),
        tunnel: args.tunnel,
        notify_desktop: args.notify_desktop,
        surface,
        verbose,
        vault: loaded_env.vault,
        session_lease_id: None,
        gateway: true,
        pg_grants: std::collections::BTreeSet::new(),
        redis_grants: std::collections::BTreeSet::new(),
        url_fills: Vec::new(),
        aws: None,
    })
    .await?;

    let can_open_dashboard = has_operator_terminal();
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
        let ca_cert = term::tilde(&daemon.ca_cert_path);
        daemon.print_banner_with(
            &paint(
                OK,
                if can_open_dashboard {
                    "gateway ready · o: dashboard"
                } else {
                    "gateway ready"
                },
            ),
            &[
                ("data plane", data_plane),
                ("control", control),
                ("ca cert", ca_cert),
            ],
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
        }

        if !args.tailscale {
            print_container_wiring(daemon.proxy_addr, &daemon.ca_cert_path);
        }
        anstream::eprintln!();
        anstream::eprintln!(
            "  {}",
            paint(DIM, "watching gateway traffic · ctrl-c to stop")
        );
        anstream::eprintln!("{}", term::rule());
    } else {
        let label = format!("gateway http://{}", daemon.proxy_addr);
        daemon.print_compact_banner(
            &loaded_env.bindings,
            Some(&label),
            can_open_dashboard.then_some("o"),
        );
    }

    if args.tailscale {
        anstream::eprintln!("  {}", paint(BOLD, "Connect a remote agent"));
        anstream::eprintln!("  On the gateway, mint a scoped lease:");
        anstream::eprintln!("    hyp lease mint --subject remote-agent --scope github:read");
        anstream::eprintln!(
            "  Copy {} to ~/.hyperion/ca.pem on the agent and set TOKEN to the minted lease.",
            term::tilde(&daemon.ca_cert_path)
        );
        anstream::eprintln!(
            "    export HTTPS_PROXY=\"http://lease:$TOKEN@{}\"",
            daemon.proxy_addr
        );
        anstream::eprintln!("    export SSL_CERT_FILE=\"$HOME/.hyperion/ca.pem\"");
    }

    daemon.wait_for_operator(can_open_dashboard).await;

    anstream::eprintln!();
    anstream::eprintln!("  {}", paint(DIM, "shutting down gateway…"));
    let stats = daemon.shutdown().await?;
    anstream::eprintln!(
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

fn print_container_wiring(proxy_addr: SocketAddr, ca_cert_path: &Path) {
    let proxy_port = proxy_addr.port();
    let ca_display = ca_cert_path.display();
    anstream::eprintln!("  {}", paint(BOLD, "Container wiring (Docker / sandbox)"));
    anstream::eprintln!(
        "  {}",
        paint(
            DIM,
            "1. Mint a scoped lease on the host:  TOKEN=$(hyp lease mint --subject sandbox --scope github:read)"
        )
    );
    if proxy_addr.ip().is_loopback() {
        anstream::eprintln!(
            "  {}",
            paint(
                DIM,
                format!(
                    "2. Listening on loopback ({}) — for isolated sandboxes, bind a container bridge instead\n     (never use --network=host for untrusted containers; it exposes the loopback control plane):",
                    proxy_addr
                )
            )
        );
        anstream::eprintln!(
            "  {}",
            paint(
                DIM,
                format!(
                    "   hyp gateway --listen 172.17.0.1:{proxy_port}\n   docker run --add-host=host.docker.internal:host-gateway \\\n     -v {ca_display}:/etc/hyperion/ca.pem:ro \\\n     -e HTTPS_PROXY=http://lease:$TOKEN@host.docker.internal:{proxy_port} \\\n     -e HTTP_PROXY=http://lease:$TOKEN@host.docker.internal:{proxy_port} \\\n     -e SSL_CERT_FILE=/etc/hyperion/ca.pem \\\n     -e NODE_EXTRA_CA_CERTS=/etc/hyperion/ca.pem <image>"
                )
            )
        );
    } else {
        anstream::eprintln!(
            "  {}",
            paint(
                DIM,
                format!(
                    "2. Run container:  docker run --add-host=host.docker.internal:host-gateway \\\n     -v {ca_display}:/etc/hyperion/ca.pem:ro \\\n     -e HTTPS_PROXY=http://lease:$TOKEN@host.docker.internal:{proxy_port} \\\n     -e HTTP_PROXY=http://lease:$TOKEN@host.docker.internal:{proxy_port} \\\n     -e SSL_CERT_FILE=/etc/hyperion/ca.pem \\\n     -e NODE_EXTRA_CA_CERTS=/etc/hyperion/ca.pem <image>"
                )
            )
        );
    }
}

async fn detect_tailscale_ipv4(network: CidrNet) -> Result<Ipv4Addr> {
    const MAX_OUTPUT_BYTES: usize = 64;
    let output = tokio::time::timeout(TAILSCALE_TIMEOUT, async {
        let mut child = tokio::process::Command::new("tailscale")
            .args(["ip", "-4"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        let stdout = child.stdout.take().context("missing Tailscale stdout")?;
        let mut output = Vec::new();
        stdout
            .take((MAX_OUTPUT_BYTES + 1) as u64)
            .read_to_end(&mut output)
            .await?;
        anyhow::ensure!(
            output.len() <= MAX_OUTPUT_BYTES,
            "Tailscale IPv4 output exceeded the expected length"
        );
        let status = child.wait().await?;
        anyhow::ensure!(status.success(), "Tailscale exited with {status}");
        Ok::<_, anyhow::Error>(output)
    })
    .await
    .map_err(|_| term::Hint::new("`tailscale ip -4` timed out", TAILSCALE_SETUP_HINT))?
    .context(term::Hint::new(
        "could not run `tailscale ip -4` successfully",
        TAILSCALE_SETUP_HINT,
    ))?;

    validate_tailscale_ipv4(&output, network).ok_or_else(|| {
        term::Hint::new(
            "`tailscale ip -4` did not report a single IPv4 in 100.64.0.0/10",
            TAILSCALE_SETUP_HINT,
        )
        .into()
    })
}

fn validate_tailscale_ipv4(output: &[u8], network: CidrNet) -> Option<Ipv4Addr> {
    let value: Ipv4Addr = std::str::from_utf8(output).ok()?.trim().parse().ok()?;
    network.contains(value.into()).then_some(value)
}

pub(crate) fn validate_public_url(raw: &str) -> Result<()> {
    let parsed: http::Uri = raw
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid --public-url (expected http(s)://host[:port])"))?;
    let Some(scheme) = parsed.scheme_str() else {
        anyhow::bail!("invalid --public-url: missing http/https scheme");
    };
    if !matches!(scheme, "http" | "https") {
        anyhow::bail!("invalid --public-url: scheme must be http or https");
    }
    let Some(authority) = parsed.authority() else {
        anyhow::bail!("invalid --public-url: missing host");
    };
    let auth_str = authority.as_str();
    if auth_str.contains('@') || parsed.query().is_some() || raw.contains('#') {
        anyhow::bail!(
            "invalid --public-url: must not contain userinfo, query parameters, or fragments"
        );
    }
    let host = authority.host();
    if host.is_empty() {
        anyhow::bail!("invalid --public-url: empty host");
    }
    // Validate the raw port suffix directly because `http::uri::Authority::port()` returns
    // `None` for both absent and malformed/out-of-range ports (e.g. `:abc` or `:65536`).
    let after_host = auth_str
        .strip_prefix(host)
        .ok_or_else(|| anyhow::anyhow!("invalid --public-url: malformed authority"))?;
    if !after_host.is_empty() {
        let port_str = after_host
            .strip_prefix(':')
            .ok_or_else(|| anyhow::anyhow!("invalid --public-url: malformed authority"))?;
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            anyhow::bail!("invalid --public-url: invalid port");
        }
        let port_u16 = port_str
            .parse::<u16>()
            .map_err(|_| anyhow::anyhow!("invalid --public-url: invalid port"))?;
        if port_u16 == 0 {
            anyhow::bail!("invalid --public-url: port must be 1..=65535");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use crate::cli::{Cli, Command};

    use super::*;

    #[tokio::test]
    async fn gateway_refuses_non_loopback_control_addr() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cli = Cli::try_parse_from([
            "hyperion",
            "gateway",
            "--listen",
            "0.0.0.0:8787",
            "--control-addr",
            "0.0.0.0:8788",
        ])
        .expect("parse gateway args");
        let Command::Gateway(args) = cli.command else {
            panic!("expected Gateway command");
        };
        let err = cmd_gateway(dir.path(), args, false)
            .await
            .expect_err("non-loopback control_addr must be refused");
        let msg = format!("{err:#}");
        assert!(msg.contains("non-loopback"), "{msg}");
    }

    #[tokio::test]
    async fn tailscale_refuses_explicit_non_tailnet_binds() {
        let dir = tempfile::tempdir().expect("tempdir");
        for listen in ["0.0.0.0:8787", "127.0.0.1:8787", "[::]:8787"] {
            let cli = Cli::try_parse_from(["hyp", "gateway", "--tailscale", "--listen", listen])
                .expect("parse gateway args");
            let Command::Gateway(args) = cli.command else {
                panic!("expected Gateway command");
            };
            let err = cmd_gateway(dir.path(), args, false)
                .await
                .expect_err("must refuse an explicit non-tailnet bind");
            assert!(err.downcast_ref::<term::Hint>().is_some());
            assert!(err.to_string().contains("--tailscale requires --listen"));
        }
    }

    #[test]
    fn tailscale_ip_output_must_contain_one_ipv4_in_the_tailnet_range() -> Result<()> {
        let network = TAILSCALE_IPV4_CIDR.parse()?;
        assert_eq!(
            validate_tailscale_ipv4(b"100.64.0.0\n", network),
            Some(Ipv4Addr::new(100, 64, 0, 0))
        );
        assert_eq!(
            validate_tailscale_ipv4(b"100.127.255.255\r\n", network),
            Some(Ipv4Addr::new(100, 127, 255, 255))
        );
        for bad in [
            b"".as_slice(),
            b"\xff",
            b"0.0.0.0",
            b"100.63.255.255",
            b"100.128.0.0",
            b"127.0.0.1",
            b"fd7a:115c:a1e0::1",
            b"100.64.0.1\n100.64.0.2",
            b"100.64.0.1/32",
        ] {
            assert!(
                validate_tailscale_ipv4(bad, network).is_none(),
                "accepted {bad:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn validate_public_url_rejects_bad_ports_and_credentials() {
        assert!(validate_public_url("https://relay.example.com").is_ok());
        assert!(validate_public_url("https://relay.example.com:8443/base").is_ok());
        assert!(validate_public_url("http://[::1]:8788").is_ok());
        for bad in [
            "https://example.test:abc",
            "https://example.test:+443",
            "https://example.test:65536",
            "https://example.test:0",
            "https://example.test:",
            "https://:8443",
            "https://user:pass@example.test",
            "https://example.test?token=secret",
            "https://example.test#frag",
            "ftp://example.test",
        ] {
            assert!(
                validate_public_url(bad).is_err(),
                "{bad:?} should be rejected"
            );
        }
    }
}
