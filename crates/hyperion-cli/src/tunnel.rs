use std::ffi::{OsStr, OsString};
use std::io;
use std::net::SocketAddr;
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::process::{Child, Command as TokioCommand};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

/// Environment variable to override the `cloudflared` binary path (useful for testing).
pub const CLOUDFLARED_BIN_ENV: &str = "HYPERION_CLOUDFLARED_BIN";

/// Default timeout while waiting for `cloudflared` to emit a `trycloudflare.com` URL.
pub const DEFAULT_TUNNEL_STARTUP_TIMEOUT: Duration = Duration::from_secs(15);

/// Scans a log line for a `https://<subdomain>.trycloudflare.com` quick-tunnel URL.
///
/// Strictly requires `https://`, a single valid hostname label (`[a-zA-Z0-9-]`, not
/// starting or ending with `-`), and strips trailing whitespace, punctuation, or
/// box-drawing characters such as `|`.
pub fn parse_trycloudflare_url(line: &str) -> Option<String> {
    const SCHEME: &str = "https://";
    const SUFFIX: &str = ".trycloudflare.com";

    for (idx, _) in line.match_indices(SCHEME) {
        if idx > 0
            && line[..idx]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric())
        {
            continue;
        }

        let after_scheme = &line[idx + SCHEME.len()..];
        let host_end = after_scheme
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '.'))
            .unwrap_or(after_scheme.len());
        let candidate = after_scheme[..host_end].trim_end_matches('.');

        let Some(subdomain) = candidate.strip_suffix(SUFFIX) else {
            continue;
        };

        if is_valid_trycloudflare_subdomain(subdomain) {
            return Some(format!("{SCHEME}{subdomain}{SUFFIX}"));
        }
    }

    None
}

fn is_valid_trycloudflare_subdomain(subdomain: &str) -> bool {
    !subdomain.is_empty()
        && !subdomain.starts_with('-')
        && !subdomain.ends_with('-')
        && subdomain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Handle to a running `cloudflared` quick-tunnel subprocess bound to the relay listener.
pub struct TunnelHandle {
    public_url: String,
    child: Child,
    drain_tasks: Vec<JoinHandle<()>>,
}

impl TunnelHandle {
    /// Starts `cloudflared` pointing strictly at `relay_addr` and waits up to
    /// `startup_timeout` for the public `https://<subdomain>.trycloudflare.com` URL.
    pub async fn start(relay_addr: SocketAddr, startup_timeout: Duration) -> Result<Self> {
        let bin = std::env::var_os(CLOUDFLARED_BIN_ENV)
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| OsString::from("cloudflared"));
        Self::start_with_bin(bin, relay_addr, startup_timeout).await
    }

    /// Starts a specific `cloudflared`-compatible binary pointing strictly at `relay_addr`.
    pub async fn start_with_bin(
        bin: impl AsRef<OsStr>,
        relay_addr: SocketAddr,
        startup_timeout: Duration,
    ) -> Result<Self> {
        let target_url = format!("http://{relay_addr}");
        let mut cmd = TokioCommand::new(bin.as_ref());
        cmd.env_remove(hyperion_core::NOTIFY_SIGNING_SECRET_KEY);
        for (key, _) in std::env::vars_os() {
            if key
                .to_string_lossy()
                .eq_ignore_ascii_case(hyperion_core::NOTIFY_SIGNING_SECRET_KEY)
            {
                cmd.env_remove(&key);
            }
        }
        cmd.args(["tunnel", "--url", &target_url, "--no-autoupdate"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let mut child = match cmd.spawn() {
            Ok(child) => child,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                bail!(
                    "cloudflared not found on PATH; install cloudflared \
                     (https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/) \
                     or pass --public-url <url>"
                );
            }
            Err(err) => {
                return Err(err).context("failed to spawn cloudflared tunnel process");
            }
        };

        let (url_tx, mut url_rx) = mpsc::channel::<String>(4);
        let mut drain_tasks = Vec::with_capacity(2);

        if let Some(stdout) = child.stdout.take() {
            drain_tasks.push(spawn_pipe_drain(stdout, url_tx.clone()));
        }
        if let Some(stderr) = child.stderr.take() {
            drain_tasks.push(spawn_pipe_drain(stderr, url_tx.clone()));
        }
        drop(url_tx);

        let wait_result = tokio::time::timeout(startup_timeout, async {
            tokio::select! {
                maybe_url = url_rx.recv() => {
                    match maybe_url {
                        Some(url) => Ok(url),
                        None => {
                            let status = child.wait().await.ok();
                            match status {
                                Some(st) => bail!(
                                    "cloudflared exited ({st}) before publishing a trycloudflare.com URL"
                                ),
                                None => bail!(
                                    "cloudflared closed output before publishing a trycloudflare.com URL"
                                ),
                            }
                        }
                    }
                }
                status = child.wait() => {
                    match status {
                        Ok(st) => bail!(
                            "cloudflared exited early ({st}) before publishing a trycloudflare.com URL"
                        ),
                        Err(err) => Err(err).context("failed while waiting on cloudflared process"),
                    }
                }
            }
        })
        .await;

        let public_url = match wait_result {
            Ok(Ok(url)) => url,
            Ok(Err(err)) => {
                cleanup_failed_child(&mut child, &mut drain_tasks).await;
                return Err(err);
            }
            Err(_) => {
                cleanup_failed_child(&mut child, &mut drain_tasks).await;
                bail!(
                    "timed out after {}s waiting for cloudflared to publish a trycloudflare.com URL",
                    startup_timeout.as_secs()
                );
            }
        };

        Ok(Self {
            public_url,
            child,
            drain_tasks,
        })
    }

    /// Returns the public `https://<subdomain>.trycloudflare.com` base URL.
    pub fn public_url(&self) -> &str {
        &self.public_url
    }

    /// Cleanly terminates and reaps the `cloudflared` child process.
    pub async fn shutdown(mut self) {
        let _ = self.child.kill().await;
        let _ = self.child.wait().await;
        for task in self.drain_tasks.drain(..) {
            task.abort();
        }
    }
}

impl Drop for TunnelHandle {
    fn drop(&mut self) {
        for task in self.drain_tasks.drain(..) {
            task.abort();
        }
    }
}

fn spawn_pipe_drain<R>(reader: R, url_tx: mpsc::Sender<String>) -> JoinHandle<()>
where
    R: AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut lines = BufReader::new(reader).lines();
        let mut tx = Some(url_tx);
        while let Ok(Some(line)) = lines.next_line().await {
            if let Some(sender) = tx.as_ref()
                && let Some(url) = parse_trycloudflare_url(&line)
            {
                let _ = sender.send(url).await;
                tx = None;
            }
        }
    })
}

async fn cleanup_failed_child(child: &mut Child, drain_tasks: &mut Vec<JoinHandle<()>>) {
    let _ = child.kill().await;
    let _ = child.wait().await;
    for task in drain_tasks.drain(..) {
        task.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_standard_cloudflared_box_banner() {
        let line = "|  https://bright-fox-1234.trycloudflare.com  |";
        assert_eq!(
            parse_trycloudflare_url(line).as_deref(),
            Some("https://bright-fox-1234.trycloudflare.com")
        );
    }

    #[test]
    fn parses_json_and_plain_log_lines() {
        let json_line = r#"{"level":"info","time":"2026-01-01T00:00:00Z","message":"Your quick Tunnel has been created! Visit it at https://alpha-beta-99.trycloudflare.com"}"#;
        assert_eq!(
            parse_trycloudflare_url(json_line).as_deref(),
            Some("https://alpha-beta-99.trycloudflare.com")
        );

        let plain_line = "2026-01-01T00:00:00Z INF +--------------------------------------------------------------------------------------------+ https://calm-owl-7.trycloudflare.com";
        assert_eq!(
            parse_trycloudflare_url(plain_line).as_deref(),
            Some("https://calm-owl-7.trycloudflare.com")
        );
    }

    #[test]
    fn strips_trailing_punctuation_and_box_chars() {
        for line in [
            "Visit https://quick-fox.trycloudflare.com.",
            "(https://quick-fox.trycloudflare.com),",
            "|https://quick-fox.trycloudflare.com|",
            "url=https://quick-fox.trycloudflare.com; done",
            "https://quick-fox.trycloudflare.com   \t\r",
        ] {
            assert_eq!(
                parse_trycloudflare_url(line).as_deref(),
                Some("https://quick-fox.trycloudflare.com"),
                "failed on line: {line}"
            );
        }
    }

    #[test]
    fn skips_earlier_non_trycloudflare_urls_on_same_line() {
        let line = "docs: https://developers.cloudflare.com tunnel: https://valid-node-1.trycloudflare.com";
        assert_eq!(
            parse_trycloudflare_url(line).as_deref(),
            Some("https://valid-node-1.trycloudflare.com")
        );
    }

    #[test]
    fn rejects_http_and_invalid_or_non_trycloudflare_urls() {
        for line in [
            "http://bright-fox-1234.trycloudflare.com",
            "https://trycloudflare.com",
            "https://.trycloudflare.com",
            "https://-leading.trycloudflare.com",
            "https://trailing-.trycloudflare.com",
            "https://nested.sub.trycloudflare.com",
            "https://bright-fox.trycloudflare.com.evil.com",
            "https://bright-fox.trycloudflare.com-evil.com",
            "https://bad_char.trycloudflare.com",
            "https://example.com",
            "nothttps://bright-fox.trycloudflare.com",
            "",
            "2026-01-01 INF Starting tunnel without any URL",
        ] {
            assert_eq!(
                parse_trycloudflare_url(line),
                None,
                "expected None for line: {line}"
            );
        }
    }
}
