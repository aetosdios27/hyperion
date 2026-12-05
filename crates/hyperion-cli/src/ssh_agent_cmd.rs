//! `hyp run` wiring for the per-run ssh-agent proxy (v0.4).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use hyperion_core::ssh_agent_policy::MAX_KNOWN_HOSTS_BYTES;
use hyperion_core::{KnownHosts, PolicyEngine, SshAgentPolicy};
use hyperion_proxy::{
    EscalationCoordinator, SshAgentProxyConfig, SshAgentProxyHandle, start_ssh_agent_proxy,
};

/// Env var the child reads to find its agent.
pub const SSH_AUTH_SOCK_ENV: &str = "SSH_AUTH_SOCK";

/// Starts the proxy when `--ssh-agent` or `[ssh_agent] enabled = true` asks for it.
///
/// Fails closed: when enabled but the real agent is missing or unreachable, the run is
/// refused instead of handing the child the real socket.
pub async fn start_for_run(
    flag: bool,
    policy: &PolicyEngine,
    coordinator: &Arc<EscalationCoordinator>,
) -> Result<Option<SshAgentProxyHandle>> {
    let cfg = policy.ssh_agent();
    if !flag && !cfg.enabled {
        return Ok(None);
    }
    let upstream = std::env::var_os(SSH_AUTH_SOCK_ENV)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .context(
            "the ssh-agent proxy is enabled but SSH_AUTH_SOCK is not set; start ssh-agent or disable [ssh_agent]",
        )?;
    let files = if cfg.known_hosts_files.is_empty() {
        dirs::home_dir()
            .map(|home| {
                vec![
                    home.join(".ssh/known_hosts"),
                    home.join(".ssh/known_hosts2"),
                ]
            })
            .unwrap_or_default()
    } else {
        cfg.known_hosts_files
            .iter()
            .map(|p| expand_home(p))
            .collect()
    };
    // Snapshot before the child starts, so it cannot map a host to its own key mid-run.
    let mut known_hosts = KnownHosts::default();
    for file in &files {
        if let Some(text) = read_bounded(file) {
            known_hosts.parse(&text);
        }
    }
    let handle = start_ssh_agent_proxy(SshAgentProxyConfig {
        upstream_socket: upstream,
        policy: SshAgentPolicy::new(cfg, known_hosts),
        coordinator: Arc::clone(coordinator),
        ledger: Arc::clone(coordinator.ledger()),
        escalation_timeout_secs: policy.defaults().escalation_timeout_secs,
    })
    .await
    .context("failed to start the ssh-agent proxy")?;
    Ok(Some(handle))
}

fn expand_home(raw: &str) -> PathBuf {
    match (raw.strip_prefix("~/"), dirs::home_dir()) {
        (Some(rest), Some(home)) => home.join(rest),
        _ => PathBuf::from(raw),
    }
}

/// Reads a `known_hosts` file up to [`MAX_KNOWN_HOSTS_BYTES`]; missing or unreadable files are
/// skipped (an empty snapshot only means more prompts, never fewer).
fn read_bounded(path: &Path) -> Option<String> {
    use std::io::Read;
    let file = std::fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take(u64::try_from(MAX_KNOWN_HOSTS_BYTES).unwrap_or(u64::MAX))
        .read_to_end(&mut buf)
        .ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}
