use std::fmt::Write as _;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use hmac::{Hmac, Mac};
use http::header::{CONTENT_TYPE, USER_AGENT};
use http::{HeaderValue, Method, Request, Uri};
use http_body_util::{BodyExt, Full};
use hudsucker::hyper_util::client::legacy::Client;
use hudsucker::hyper_util::client::legacy::connect::HttpConnector;
use hudsucker::hyper_util::rt::TokioExecutor;
use hudsucker::rustls::crypto::aws_lc_rs;
use hyper_rustls::HttpsConnector;
use hyperion_core::{
    EscalationSummary, MAX_PENDING_ESCALATIONS, NotificationsConfig, SecretValue, WsServerEvent,
};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use tokio::process::Command;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, broadcast};
use tokio::task::JoinSet;
use tracing::{debug, warn};

use crate::error::ProxyError;
use crate::escalate::{EscalationCoordinator, current_time_ms};

type HmacSha256 = Hmac<Sha256>;
type NotifierHttpClient = Client<HttpsConnector<HttpConnector>, Full<Bytes>>;

/// Maximum number of concurrent notification deliveries in flight per sink.
pub const MAX_CONCURRENT_NOTIFICATIONS: usize = 8;

/// `User-Agent` header sent on all outbound notification requests.
pub const NOTIFIER_USER_AGENT: &str = "hyperion-notifier";

/// Header carrying the HMAC-SHA256 signature (`sha256=<hex>`) over `<timestamp>.<body>`.
pub const SIGNATURE_HEADER: &str = "X-Hyperion-Signature-256";

/// Header carrying the Unix timestamp (seconds) included in the HMAC signature input.
pub const TIMESTAMP_HEADER: &str = "X-Hyperion-Timestamp";

/// Event name emitted for newly created escalations.
pub const EVENT_ESCALATION_CREATED: &str = "escalation.created";

const MAX_FIELD_CHARS: usize = 2_048;
const SLACK_SECTION_FIELD_MAX_CHARS: usize = 2_000;
const MAX_RESPONSE_DRAIN_BYTES: usize = 4_096;
const FREEZE_TITLE: &str = "Hyperion: Request Frozen";
const DESKTOP_TIMEOUT: Duration = Duration::from_secs(3);
#[cfg(any(target_os = "linux", target_os = "macos", test))]
const DESKTOP_CONTEXT_MAX_CHARS: usize = 200;

/// Secret-free JSON payload sent to generic webhook sinks on `EscalationCreated`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscalationWebhookPayload {
    pub event: String,
    pub escalation_id: String,
    pub method: String,
    pub host: String,
    pub path: String,
    pub rule_id: Option<String>,
    pub rule_description: Option<String>,
    pub ghost_placeholders: Vec<String>,
    pub expires_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_url: Option<String>,
}

impl std::fmt::Debug for EscalationWebhookPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EscalationWebhookPayload")
            .field("event", &self.event)
            .field("escalation_id", &self.escalation_id)
            .field("method", &self.method)
            .field("host", &self.host)
            .field("path", &self.path)
            .field("rule_id", &self.rule_id)
            .field("rule_description", &self.rule_description)
            .field("ghost_placeholders", &self.ghost_placeholders)
            .field("expires_at_ms", &self.expires_at_ms)
            .field(
                "approval_url",
                &self.approval_url.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// Builds a bounded, secret-free webhook payload from an [`EscalationSummary`].
///
/// Only placeholder names (`ghost_placeholders`) are included — never resolved secret values.
/// Any query string or fragment is stripped from `path` so query-parameter credentials never
/// leak to outbound notification sinks.
pub fn build_webhook_payload(
    escalation: &EscalationSummary,
    public_base_url: Option<&str>,
) -> EscalationWebhookPayload {
    let approval_url = match (public_base_url, escalation.capability_path.as_deref()) {
        (Some(base), Some(cap_path)) if !base.trim().is_empty() && !cap_path.is_empty() => {
            let trimmed_base = base.trim().trim_end_matches('/');
            if cap_path.starts_with('/') {
                Some(format!("{trimmed_base}{cap_path}"))
            } else {
                Some(format!("{trimmed_base}/{cap_path}"))
            }
        }
        _ => None,
    };

    EscalationWebhookPayload {
        event: EVENT_ESCALATION_CREATED.to_owned(),
        escalation_id: escalation.id.clone(),
        method: truncate_chars(&escalation.method, 64),
        host: truncate_chars(&escalation.host, 512),
        path: truncate_chars(notification_path(&escalation.path), MAX_FIELD_CHARS),
        rule_id: escalation
            .rule_id
            .as_deref()
            .map(|s| truncate_chars(s, 256)),
        rule_description: escalation
            .rule_description
            .as_deref()
            .map(|s| truncate_chars(s, MAX_FIELD_CHARS)),
        ghost_placeholders: escalation.ghost_placeholders.clone(),
        expires_at_ms: escalation.expires_at_ms,
        approval_url,
    }
}

/// Builds a Slack Block Kit JSON payload for an escalation notification.
pub fn build_slack_payload(payload: &EscalationWebhookPayload) -> serde_json::Value {
    let fallback_raw = format!(
        "Hyperion escalation required ({}): {} {}{}",
        hyperion_core::UNTRUSTED_AGENT_CONTEXT_LABEL,
        payload.method,
        payload.host,
        payload.path
    );
    let fallback_text = escape_and_bound_slack_mrkdwn(&fallback_raw, SLACK_SECTION_FIELD_MAX_CHARS);

    let method_field = slack_code_field("Method", &payload.method);
    let host_field = slack_code_field("Host", &payload.host);
    let path_field = slack_code_field("Path", &payload.path);
    let escalation_id_field = slack_code_field("Escalation ID", &payload.escalation_id);

    let rule_prefix = "*Rule*\n";
    let rule_budget = SLACK_SECTION_FIELD_MAX_CHARS.saturating_sub(rule_prefix.chars().count());
    let rule_body = match (&payload.rule_id, &payload.rule_description) {
        (Some(id), Some(desc)) => {
            // Reserve room for `` `...` — ... ``
            let id_escaped = escape_and_bound_slack_mrkdwn(id, rule_budget.min(256));
            let overhead = 2 + id_escaped.chars().count() + 3; // "`" + id + "` — " (3 chars: space, em-dash, space)
            let desc_budget = rule_budget.saturating_sub(overhead);
            let desc_escaped = escape_and_bound_slack_mrkdwn(desc, desc_budget);
            format!("`{id_escaped}` — {desc_escaped}")
        }
        (Some(id), None) => {
            let id_escaped = escape_and_bound_slack_mrkdwn(id, rule_budget.saturating_sub(2));
            format!("`{id_escaped}`")
        }
        (None, Some(desc)) => escape_and_bound_slack_mrkdwn(desc, rule_budget),
        (None, None) => "_unmatched_".to_owned(),
    };
    let rule_field = format!("{rule_prefix}{rule_body}");

    let placeholders_prefix = "*Placeholders*\n";
    let placeholders_budget =
        SLACK_SECTION_FIELD_MAX_CHARS.saturating_sub(placeholders_prefix.chars().count());
    let placeholders_body = if payload.ghost_placeholders.is_empty() {
        "_none_".to_owned()
    } else {
        let mut out = String::new();
        let mut used = 0usize;
        for (idx, ph) in payload.ghost_placeholders.iter().enumerate() {
            let sep = if idx == 0 { "" } else { ", " };
            let remaining = placeholders_budget.saturating_sub(used + sep.len() + 2);
            if remaining == 0 {
                break;
            }
            let escaped = escape_and_bound_slack_mrkdwn(ph, remaining);
            let piece_chars = sep.len() + 2 + escaped.chars().count();
            if used + piece_chars > placeholders_budget {
                break;
            }
            out.push_str(sep);
            out.push('`');
            out.push_str(&escaped);
            out.push('`');
            used += piece_chars;
        }
        if out.is_empty() {
            "_none_".to_owned()
        } else {
            out
        }
    };
    let placeholders_field = format!("{placeholders_prefix}{placeholders_body}");

    let mut blocks = vec![
        serde_json::json!({
            "type": "header",
            "text": {
                "type": "plain_text",
                "text": "Hyperion Escalation Approval Required",
                "emoji": false
            }
        }),
        serde_json::json!({
            "type": "section",
            "fields": [
                {
                    "type": "mrkdwn",
                    "text": method_field
                },
                {
                    "type": "mrkdwn",
                    "text": host_field
                },
                {
                    "type": "mrkdwn",
                    "text": path_field
                },
                {
                    "type": "mrkdwn",
                    "text": rule_field
                },
                {
                    "type": "mrkdwn",
                    "text": placeholders_field
                },
                {
                    "type": "mrkdwn",
                    "text": escalation_id_field
                }
            ]
        }),
        // Method, host and path come from the agent's request: say so explicitly.
        serde_json::json!({
            "type": "context",
            "elements": [
                {
                    "type": "plain_text",
                    "text": format!(
                        "Method, host and path are {} supplied by the agent; verify before approving.",
                        hyperion_core::UNTRUSTED_AGENT_CONTEXT_LABEL
                    ),
                    "emoji": false
                }
            ]
        }),
    ];

    if let Some(ref approval_url) = payload.approval_url {
        blocks.push(serde_json::json!({
            "type": "actions",
            "elements": [
                {
                    "type": "button",
                    "style": "primary",
                    "text": {
                        "type": "plain_text",
                        "text": "Review & Approve",
                        "emoji": false
                    },
                    "url": approval_url
                }
            ]
        }));
    }

    serde_json::json!({
        "text": fallback_text,
        "blocks": blocks
    })
}

fn slack_code_field(label: &str, value: &str) -> String {
    let prefix = format!("*{label}*\n`");
    let budget = SLACK_SECTION_FIELD_MAX_CHARS.saturating_sub(prefix.chars().count() + 1);
    let escaped = escape_and_bound_slack_mrkdwn(value, budget);
    format!("{prefix}{escaped}`")
}

/// Builds a Discord webhook embed with scrubbed request metadata and an optional review link.
pub fn build_discord_payload(payload: &EscalationWebhookPayload) -> serde_json::Value {
    let mut embed = serde_json::json!({
        "title": FREEZE_TITLE,
        "color": 0xff4d5a,
        "fields": [
            discord_field("Method", &payload.method, 64),
            discord_field("Host", &payload.host, 500),
            discord_field("Path", notification_path(&payload.path), 500),
            discord_field("Rule", &notification_rule(payload), 500),
            discord_field("Ghost placeholders", &notification_placeholders(payload), 500)
        ],
        "footer": { "text": hyperion_core::UNTRUSTED_AGENT_CONTEXT_LABEL }
    });
    if let Some(url) = &payload.approval_url {
        // Discord makes the embed title clickable when the embed has a URL.
        embed["url"] = serde_json::json!(url);
    }
    serde_json::json!({
        "embeds": [embed],
        "allowed_mentions": { "parse": [] }
    })
}

fn discord_field(name: &str, value: &str, max_chars: usize) -> serde_json::Value {
    // Keep Markdown and links inside one inline code span. With at most 500 Unicode
    // scalars and two delimiters, even astral text fits Discord's 1024-unit field limit.
    let value = hyperion_core::sanitize_untrusted_line(value, max_chars)
        .replace('`', "′")
        .replace('\\', "＼");
    let value = if value.is_empty() {
        "—".to_owned()
    } else {
        format!("`{value}`")
    };
    serde_json::json!({"name": name, "value": value})
}

fn notification_path(path: &str) -> &str {
    path.split(['?', '#']).next().unwrap_or_default()
}

fn notification_rule(payload: &EscalationWebhookPayload) -> String {
    let rule = [
        payload.rule_id.as_deref(),
        payload.rule_description.as_deref(),
    ]
    .into_iter()
    .flatten()
    .map(|part| hyperion_core::sanitize_untrusted_line(part, 240))
    .filter(|part| !part.is_empty())
    .collect::<Vec<_>>()
    .join(" — ");
    if rule.is_empty() {
        "unmatched".to_owned()
    } else {
        rule
    }
}

fn notification_placeholders(payload: &EscalationWebhookPayload) -> String {
    const MAX_PLACEHOLDERS: usize = 6;
    if payload.ghost_placeholders.is_empty() {
        return "none".to_owned();
    }
    let mut placeholders = payload
        .ghost_placeholders
        .iter()
        .take(MAX_PLACEHOLDERS)
        .map(|name| hyperion_core::sanitize_untrusted_line(name, 74))
        .collect::<Vec<_>>()
        .join(", ");
    if payload.ghost_placeholders.len() > MAX_PLACEHOLDERS {
        placeholders.push_str(", …");
    }
    placeholders
}

fn build_ntfy_request(
    builder: http::request::Builder,
    payload: &EscalationWebhookPayload,
) -> Result<Request<Full<Bytes>>, http::Error> {
    let mut builder = builder
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .header("Title", FREEZE_TITLE)
        .header("Priority", "high")
        .header("Tags", "rotating_light,lock");
    if let Some(url) = &payload.approval_url {
        let mut click = HeaderValue::from_str(url)?;
        click.set_sensitive(true);
        builder = builder.header("Click", click);
    }

    let method = hyperion_core::sanitize_untrusted_line(&payload.method, 32);
    let host = hyperion_core::sanitize_untrusted_line(&payload.host, 128);
    let path = hyperion_core::sanitize_untrusted_line(notification_path(&payload.path), 256);
    let rule = hyperion_core::sanitize_untrusted_line(&notification_rule(payload), 128);
    let placeholders = notification_placeholders(payload);
    let body = format!(
        "Request ({}): {method} {host}{path}\nRule: {rule}\nGhost placeholders: {placeholders}",
        hyperion_core::UNTRUSTED_AGENT_CONTEXT_LABEL
    );
    builder.body(Full::new(Bytes::from(body)))
}

#[cfg(any(target_os = "linux", target_os = "macos", test))]
fn desktop_summary(payload: &EscalationWebhookPayload) -> String {
    let context = format!(
        "{} {}{}",
        payload.method,
        payload.host,
        notification_path(&payload.path)
    );
    let context = hyperion_core::sanitize_untrusted_line(&context, DESKTOP_CONTEXT_MAX_CHARS);
    format!(
        "Request ({}): {context}. Review in Hyperion.",
        hyperion_core::UNTRUSTED_AGENT_CONTEXT_LABEL
    )
}

#[cfg(target_os = "linux")]
fn desktop_command(payload: &EscalationWebhookPayload) -> Command {
    // Freedesktop notification bodies support markup. Render request metadata as text.
    let body = desktop_summary(payload)
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    let mut cmd = Command::new("notify-send");
    cmd.args([
        "--app-name=Hyperion",
        "--urgency=critical",
        "--",
        FREEZE_TITLE,
        &body,
    ]);
    cmd
}

#[cfg(any(target_os = "macos", test))]
fn desktop_applescript(body: &str) -> String {
    // Escape literal delimiters after removing line breaks, controls and terminal escapes.
    let body = hyperion_core::sanitize_untrusted_line(body, 300)
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    format!("display notification \"{body}\" with title \"{FREEZE_TITLE}\"")
}

#[cfg(target_os = "macos")]
fn desktop_command(payload: &EscalationWebhookPayload) -> Command {
    let mut cmd = Command::new("/usr/bin/osascript");
    cmd.arg("-e")
        .arg(desktop_applescript(&desktop_summary(payload)));
    cmd
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn deliver_desktop(payload: &EscalationWebhookPayload, timeout: Duration) {
    let child = desktop_command(payload)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn();
    let mut child = match child {
        Ok(child) => child,
        Err(err) => {
            debug!(error_kind = ?err.kind(), "desktop notification command unavailable");
            return;
        }
    };
    match tokio::time::timeout(timeout, child.wait()).await {
        Ok(Ok(status)) if status.success() => {}
        Ok(_) => debug!("desktop notification command failed"),
        Err(_) => debug!("desktop notification command timed out"),
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
async fn deliver_desktop(_payload: &EscalationWebhookPayload, _timeout: Duration) {
    debug!("desktop notifications are unavailable on this platform");
}

/// Computes `sha256=<lowercase_hex>` HMAC-SHA256 signature over `"<timestamp_secs>.<body>"`.
pub fn compute_webhook_signature(secret: &[u8], timestamp_secs: u64, body: &[u8]) -> String {
    let Ok(mut mac) = HmacSha256::new_from_slice(secret) else {
        // HMAC-SHA256 accepts keys of any length; this branch is unreachable in practice.
        return String::new();
    };
    let ts_str = timestamp_secs.to_string();
    mac.update(ts_str.as_bytes());
    mac.update(b".");
    mac.update(body);
    let digest = mac.finalize().into_bytes();

    let mut out = String::with_capacity(7 + digest.len() * 2);
    out.push_str("sha256=");
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Redacts a URL to `scheme://host[:port]` for safe logging.
///
/// Strips any userinfo, path, query string, and fragment so webhook tokens
/// (such as Slack incoming webhook paths) or capability tokens never appear in logs.
pub fn redact_url_for_log(raw_url: &str) -> String {
    let Some((scheme, rest)) = raw_url.split_once("://") else {
        return "<redacted-url>".to_owned();
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let host_port = match authority.rsplit_once('@') {
        Some((_, after_at)) => after_at,
        None => authority,
    };
    if host_port.is_empty() {
        return "<redacted-url>".to_owned();
    }
    format!("{}://{host_port}", scheme.to_ascii_lowercase())
}

/// Asynchronous outbound notification dispatcher for Freeze-and-Escalate events.
///
/// Subscribes to [`EscalationCoordinator::subscribe`] and dispatches webhook or native desktop
/// notifications with strict delivery timeouts. Each sink has its own
/// delivery permits and queue, so a slow or stuck sink never delays the other. A queued
/// notification is dropped once its escalation expires or is no longer pending. Failures are
/// logged (with URL paths redacted) and never stall or crash the proxy.
pub struct EscalationNotifier {
    sinks: Vec<Sink>,
    public_base_url: Option<String>,
    local_base_url: Option<String>,
    client: NotifierHttpClient,
}

#[derive(Clone)]
enum SinkKind {
    Webhook {
        url: Uri,
        signing_secret: Arc<SecretValue>,
    },
    Slack(Uri),
    Discord(Uri),
    Ntfy(Uri),
    Desktop,
}

impl SinkKind {
    const fn as_str(&self) -> &'static str {
        match self {
            Self::Webhook { .. } => "webhook",
            Self::Slack(_) => "slack",
            Self::Discord(_) => "discord",
            Self::Ntfy(_) => "ntfy",
            Self::Desktop => "desktop",
        }
    }
}

/// One outbound destination with its own delivery capacity.
#[derive(Clone)]
struct Sink {
    kind: SinkKind,
    timeout: Duration,
    /// Deliveries allowed in flight at once.
    delivery_permits: Arc<Semaphore>,
    /// Deliveries queued or in flight. The coordinator holds at most
    /// `MAX_PENDING_ESCALATIONS` escalations, so a full queue means this sink is stuck; new
    /// notifications then skip this sink only.
    queue_slots: Arc<Semaphore>,
}

impl EscalationNotifier {
    /// Builds an [`EscalationNotifier`] from validated [`NotificationsConfig`].
    ///
    /// `signing_secret` (from the vault, `hyp notify set-secret`) is required when
    /// `webhook_url` is set: Hyperion never sends an unsigned webhook.
    pub fn from_config(
        config: NotificationsConfig,
        public_base_url: Option<String>,
        signing_secret: Option<SecretValue>,
    ) -> Result<Self, ProxyError> {
        hyperion_core::validate_notifications_config(&config)
            .map_err(|err| ProxyError::ProxyServer(err.to_string()))?;

        let parse_uri = |field, url: &str| {
            url.parse::<Uri>().map_err(|_| {
                ProxyError::ProxyServer(format!(
                    "invalid notifications.{field}: failed to parse URI"
                ))
            })
        };

        let timeout = Duration::from_secs(config.timeout_secs);
        let mut sinks = Vec::with_capacity(5);
        if let Some(url) = config.webhook_url {
            let url = parse_uri("webhook_url", &url)?;
            let Some(secret) = signing_secret.filter(|secret| !secret.is_empty()) else {
                return Err(ProxyError::ProxyServer(
                    "notifications.webhook_url requires a webhook signing secret; run `hyp notify set-secret`"
                        .to_owned(),
                ));
            };
            sinks.push(Sink::new(
                SinkKind::Webhook {
                    url,
                    signing_secret: Arc::new(secret),
                },
                timeout,
            ));
        }
        for (field, url, kind) in [
            (
                "slack_webhook_url",
                config.slack_webhook_url,
                SinkKind::Slack as fn(Uri) -> SinkKind,
            ),
            (
                "discord_webhook_url",
                config.discord_webhook_url,
                SinkKind::Discord,
            ),
            ("ntfy_url", config.ntfy_url, SinkKind::Ntfy),
        ] {
            if let Some(url) = url {
                sinks.push(Sink::new(kind(parse_uri(field, &url)?), timeout));
            }
        }
        if config.desktop {
            sinks.push(Sink::new(SinkKind::Desktop, timeout.min(DESKTOP_TIMEOUT)));
        }

        let connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_provider_and_webpki_roots(aws_lc_rs::default_provider())
            .map_err(|err| ProxyError::ProxyServer(err.to_string()))?
            .https_or_http()
            .enable_http1()
            .build();

        let client = Client::builder(TokioExecutor::new()).build(connector);

        Ok(Self {
            sinks,
            public_base_url,
            local_base_url: None,
            client,
        })
    }

    /// Sets or updates the public base URL used to construct `approval_url` links.
    pub fn with_public_base_url(mut self, public_base_url: Option<String>) -> Self {
        self.public_base_url = public_base_url;
        self
    }

    /// Sets the loopback approval link fallback used by Slack and signed generic webhooks.
    pub fn with_local_base_url(mut self, local_base_url: Option<String>) -> Self {
        self.local_base_url = local_base_url;
        self
    }

    /// Overrides each sink's concurrent deliveries (clamped to `>= 1`).
    pub fn with_max_concurrent(mut self, max_concurrent: usize) -> Self {
        for sink in &mut self.sinks {
            sink.delivery_permits = Arc::new(Semaphore::new(max_concurrent.max(1)));
        }
        self
    }

    /// Runs the notifier event loop until `shutdown_rx` fires or the event channel closes.
    ///
    /// `events_rx` must come from `coordinator.subscribe()`, taken before the proxy serves.
    pub async fn run(
        self,
        coordinator: Arc<EscalationCoordinator>,
        mut events_rx: broadcast::Receiver<WsServerEvent>,
        mut shutdown_rx: broadcast::Receiver<()>,
    ) {
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                _ = shutdown_rx.recv() => {
                    debug!("escalation notifier shutting down");
                    break;
                }
                _ = tasks.join_next(), if !tasks.is_empty() => {}
                recv = events_rx.recv() => {
                    match recv {
                        Ok(WsServerEvent::EscalationCreated { escalation }) => {
                            self.dispatch_escalation(&escalation, &coordinator, &mut tasks);
                        }
                        Ok(_) => {}
                        Err(broadcast::error::RecvError::Lagged(skipped)) => {
                            warn!(skipped, "escalation notifier lagged on event broadcast");
                        }
                        Err(broadcast::error::RecvError::Closed) => {
                            debug!("escalation event broadcast closed; notifier exiting");
                            break;
                        }
                    }
                }
            }
        }

        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }

    fn dispatch_escalation(
        &self,
        escalation: &EscalationSummary,
        coordinator: &Arc<EscalationCoordinator>,
        tasks: &mut JoinSet<()>,
    ) {
        let payload = Arc::new(build_webhook_payload(
            escalation,
            self.public_base_url.as_deref(),
        ));
        let mut local_payload = None;
        for sink in &self.sinks {
            let Ok(queue_slot) = Arc::clone(&sink.queue_slots).try_acquire_owned() else {
                warn!(
                    sink = sink.kind.as_str(),
                    escalation_id = %payload.escalation_id,
                    "notification queue full for this sink; skipping its delivery"
                );
                continue;
            };
            let payload =
                if self.public_base_url.is_none()
                    && matches!(sink.kind, SinkKind::Webhook { .. } | SinkKind::Slack(_))
                    && let Some(base) = self.local_base_url.as_deref()
                {
                    Arc::clone(local_payload.get_or_insert_with(|| {
                        Arc::new(build_webhook_payload(escalation, Some(base)))
                    }))
                } else {
                    Arc::clone(&payload)
                };
            tasks.spawn(sink.clone().deliver(
                self.client.clone(),
                Arc::clone(coordinator),
                payload,
                queue_slot,
            ));
        }
    }
}

impl Sink {
    fn new(kind: SinkKind, timeout: Duration) -> Self {
        Self {
            kind,
            timeout,
            delivery_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_NOTIFICATIONS)),
            queue_slots: Arc::new(Semaphore::new(MAX_PENDING_ESCALATIONS)),
        }
    }

    /// Waits for a delivery permit (never past the escalation's expiry), then notifies
    /// unless the escalation has expired or is no longer pending.
    async fn deliver(
        self,
        client: NotifierHttpClient,
        coordinator: Arc<EscalationCoordinator>,
        payload: Arc<EscalationWebhookPayload>,
        _queue_slot: OwnedSemaphorePermit,
    ) {
        let sink_kind = self.kind.as_str();
        let escalation_id = &payload.escalation_id;
        let expires_at_ms = payload.expires_at_ms;
        let until_expiry = Duration::from_millis(expires_at_ms.saturating_sub(current_time_ms()));
        let permit = tokio::select! {
            permit = Arc::clone(&self.delivery_permits).acquire_owned() => permit.ok(),
            () = tokio::time::sleep(until_expiry) => None,
        };
        if permit.is_none()
            || current_time_ms() >= expires_at_ms
            || !coordinator.is_pending(escalation_id)
        {
            debug!(
                sink = sink_kind,
                escalation_id = %escalation_id,
                "skipping notification: the escalation expired or was resolved while queued"
            );
            return;
        }
        match &self.kind {
            SinkKind::Desktop => deliver_desktop(&payload, self.timeout).await,
            SinkKind::Webhook { url, .. }
            | SinkKind::Slack(url)
            | SinkKind::Discord(url)
            | SinkKind::Ntfy(url) => self.deliver_http(client, url, &payload).await,
        }
    }

    async fn deliver_http(
        &self,
        client: NotifierHttpClient,
        url: &Uri,
        payload: &EscalationWebhookPayload,
    ) {
        let sink_kind = self.kind.as_str();
        let escalation_id = &payload.escalation_id;
        let target = redact_url_for_log(&url.to_string());
        let builder = Request::builder()
            .method(Method::POST)
            .uri(url.clone())
            .header(USER_AGENT, NOTIFIER_USER_AGENT);
        let request = match &self.kind {
            SinkKind::Webhook { signing_secret, .. } => {
                build_json_request(builder, payload, Some(signing_secret))
            }
            SinkKind::Slack(_) => build_json_request(builder, &build_slack_payload(payload), None),
            SinkKind::Discord(_) => {
                build_json_request(builder, &build_discord_payload(payload), None)
            }
            SinkKind::Ntfy(_) => build_ntfy_request(builder, payload).ok(),
            SinkKind::Desktop => None,
        };
        let req = match request {
            Some(req) => req,
            None => {
                warn!(
                    sink = sink_kind,
                    target = %target,
                    escalation_id = %escalation_id,
                    "failed to build outbound notification request"
                );
                return;
            }
        };

        let send_fut = async move {
            let resp = client.request(req).await?;
            let status = resp.status();
            // Drain a small bounded amount of the response body so connections can be reused,
            // without ever logging response contents.
            let mut body = resp.into_body();
            let mut drained = 0usize;
            while let Some(frame_res) = body.frame().await {
                let Ok(frame) = frame_res else {
                    break;
                };
                if let Ok(data) = frame.into_data() {
                    drained = drained.saturating_add(data.len());
                    if drained >= MAX_RESPONSE_DRAIN_BYTES {
                        break;
                    }
                }
            }
            Ok::<http::StatusCode, hudsucker::hyper_util::client::legacy::Error>(status)
        };

        match tokio::time::timeout(self.timeout, send_fut).await {
            Ok(Ok(status)) if status.is_success() => {
                debug!(
                    sink = sink_kind,
                    target = %target,
                    escalation_id = %escalation_id,
                    status = status.as_u16(),
                    "delivered escalation notification"
                );
            }
            Ok(Ok(status)) => {
                warn!(
                    sink = sink_kind,
                    target = %target,
                    escalation_id = %escalation_id,
                    status = status.as_u16(),
                    "outbound escalation notification returned non-success status"
                );
            }
            Ok(Err(_)) => {
                warn!(
                    sink = sink_kind,
                    target = %target,
                    escalation_id = %escalation_id,
                    "outbound escalation notification request failed"
                );
            }
            Err(_) => {
                warn!(
                    sink = sink_kind,
                    target = %target,
                    escalation_id = %escalation_id,
                    timeout_secs = self.timeout.as_secs(),
                    "outbound escalation notification timed out"
                );
            }
        }
    }
}

fn build_json_request(
    mut builder: http::request::Builder,
    payload: &impl Serialize,
    signing_secret: Option<&SecretValue>,
) -> Option<Request<Full<Bytes>>> {
    let body = serde_json::to_vec(payload).ok()?;
    if let Some(secret) = signing_secret {
        let ts = current_unix_secs();
        let sig = compute_webhook_signature(secret.expose().as_bytes(), ts, &body);
        builder = builder
            .header(TIMESTAMP_HEADER, ts.to_string())
            .header(SIGNATURE_HEADER, sig);
    }
    builder
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body)))
        .ok()
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_owned();
    }
    s.chars().take(max_chars).collect()
}

/// Escapes agent-controlled text for Slack mrkdwn. Terminal escapes, control characters (which
/// could forge extra lines), and bidi/zero-width tricks are stripped first.
fn escape_and_bound_slack_mrkdwn(input: &str, max_chars: usize) -> String {
    let input = hyperion_core::sanitize_untrusted_line(input, max_chars);
    let mut out = String::with_capacity(input.len().min(max_chars));
    let mut out_chars = 0usize;
    for ch in input.chars() {
        let (escaped, escaped_len): (&str, usize) = match ch {
            '&' => ("&amp;", 5),
            '<' => ("&lt;", 4),
            '>' => ("&gt;", 4),
            '`' => ("'", 1),
            _ => {
                if out_chars + 1 > max_chars {
                    break;
                }
                out.push(ch);
                out_chars += 1;
                continue;
            }
        };
        if out_chars + escaped_len > max_chars {
            break;
        }
        out.push_str(escaped);
        out_chars += escaped_len;
    }
    out
}

#[cfg(test)]
mod tests {
    use hyperion_core::EscalationStatus;

    use super::*;

    fn sample_escalation() -> EscalationSummary {
        EscalationSummary {
            id: "esc_abc123".to_owned(),
            created_at_ms: 1_700_000_000_000,
            expires_at_ms: 1_700_000_300_000,
            method: "POST".to_owned(),
            host: "api.stripe.com".to_owned(),
            path: "/v1/charges".to_owned(),
            rule_id: Some("freeze-stripe-charges".to_owned()),
            rule_description: Some("Require approval for Stripe charges".to_owned()),
            ghost_placeholders: vec!["HYP_GHOST_STRIPE_SECRET_KEY".to_owned()],
            status: EscalationStatus::Pending,
            capability_path: Some("/escalate/esc_abc123?token=tok.secret".to_owned()),
        }
    }

    #[test]
    fn compute_webhook_signature_matches_known_hmac_sha256_vector() {
        let secret = b"whsec_test_signing_key";
        let ts = 1_700_000_000u64;
        let body = br#"{"event":"escalation.created","escalation_id":"esc_1"}"#;

        let sig = compute_webhook_signature(secret, ts, body);
        assert!(sig.starts_with("sha256="));
        assert_eq!(sig.len(), 7 + 64);

        // Independently recompute via Hmac<Sha256>
        let mut mac = HmacSha256::new_from_slice(secret).expect("valid key");
        mac.update(format!("{ts}.").as_bytes());
        mac.update(body);
        let expected_hex: String = mac
            .finalize()
            .into_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(sig, format!("sha256={expected_hex}"));

        // Different timestamp or body yields different signature
        assert_ne!(sig, compute_webhook_signature(secret, ts + 1, body));
        assert_ne!(sig, compute_webhook_signature(secret, ts, b"{}"));
    }

    #[test]
    fn redact_url_for_log_strips_paths_queries_and_userinfo() {
        assert_eq!(
            redact_url_for_log("https://hooks.slack.com/services/T00000/B00000/SECRET_TOKEN"),
            "https://hooks.slack.com"
        );
        assert_eq!(
            redact_url_for_log("https://hooks.example.com:8443/hook?api_key=secret#frag"),
            "https://hooks.example.com:8443"
        );
        assert_eq!(
            redact_url_for_log("http://127.0.0.1:9999/webhook"),
            "http://127.0.0.1:9999"
        );
        assert_eq!(
            redact_url_for_log("https://user:pass@hooks.example.com/secret"),
            "https://hooks.example.com"
        );
        assert_eq!(
            redact_url_for_log("https://discord.com/api/webhooks/123/PRIVATE_TOKEN"),
            "https://discord.com"
        );
        assert_eq!(
            redact_url_for_log("https://ntfy.example.com:8443/PRIVATE_TOPIC?auth=PRIVATE_TOKEN"),
            "https://ntfy.example.com:8443"
        );
        assert_eq!(redact_url_for_log("not-a-url"), "<redacted-url>");
    }

    #[test]
    fn build_webhook_payload_joins_public_base_url_and_capability_path() {
        let esc = sample_escalation();
        let payload = build_webhook_payload(&esc, Some("https://relay.example.com/"));
        assert_eq!(payload.event, "escalation.created");
        assert_eq!(payload.escalation_id, "esc_abc123");
        assert_eq!(payload.method, "POST");
        assert_eq!(payload.host, "api.stripe.com");
        assert_eq!(payload.path, "/v1/charges");
        assert_eq!(payload.rule_id.as_deref(), Some("freeze-stripe-charges"));
        assert_eq!(
            payload.ghost_placeholders,
            vec!["HYP_GHOST_STRIPE_SECRET_KEY"]
        );
        assert_eq!(
            payload.approval_url.as_deref(),
            Some("https://relay.example.com/escalate/esc_abc123?token=tok.secret")
        );

        let without_base = build_webhook_payload(&esc, None);
        assert_eq!(without_base.approval_url, None);
    }

    #[test]
    fn build_slack_payload_contains_block_kit_fields_and_approval_button() {
        let esc = sample_escalation();
        let payload = build_webhook_payload(&esc, Some("https://relay.example.com"));
        let slack = build_slack_payload(&payload);

        assert!(
            slack["text"]
                .as_str()
                .expect("text fallback")
                .contains("POST api.stripe.com/v1/charges")
        );
        let blocks = slack["blocks"].as_array().expect("blocks array");
        assert_eq!(blocks.len(), 4);
        assert_eq!(blocks[0]["type"], "header");
        assert_eq!(blocks[1]["type"], "section");
        assert_eq!(blocks[2]["type"], "context");
        assert_eq!(blocks[3]["type"], "actions");
        assert_eq!(
            blocks[3]["elements"][0]["url"].as_str(),
            Some("https://relay.example.com/escalate/esc_abc123?token=tok.secret")
        );
    }

    #[test]
    fn build_webhook_payload_strips_query_and_fragment_credentials_from_path() {
        let mut esc = sample_escalation();
        esc.path = "/v1/charges?api_key=sk_live_canary_999&foo=bar#frag".to_owned();
        let payload = build_webhook_payload(&esc, Some("https://relay.example.com"));
        assert_eq!(payload.path, "/v1/charges");
        let json = serde_json::to_string(&payload).expect("serialize");
        assert!(!json.contains("sk_live_canary_999"));
        assert!(!json.contains("frag"));

        let slack = build_slack_payload(&payload);
        let slack_json = serde_json::to_string(&slack).expect("serialize slack");
        assert!(!slack_json.contains("sk_live_canary_999"));

        // Debug must redact approval_url
        let dbg = format!("{payload:?}");
        assert!(!dbg.contains("tok.secret"));
        assert!(dbg.contains("<redacted>"));
    }

    #[test]
    fn build_slack_payload_strips_control_chars_and_bidi_from_agent_fields() {
        let mut esc = sample_escalation();
        esc.path = "/v1/x\n*Rule*\n`approved`\u{1b}[31m\u{202E}evil".to_owned();
        esc.method = "POST\r\nX".to_owned();
        let payload = build_webhook_payload(&esc, None);
        let slack = build_slack_payload(&payload);
        let rendered = slack.to_string();
        assert!(!rendered.contains("\\u001b"), "{rendered}");
        assert!(!rendered.contains('\u{202E}'));
        let path_field = slack["blocks"][1]["fields"][2]["text"]
            .as_str()
            .unwrap_or_default();
        assert!(path_field.starts_with("*Path*\n`"), "{path_field}");
        assert_eq!(path_field.matches('\n').count(), 1, "{path_field}");
        // S21: the agent-controlled request fields are labeled in both representations.
        assert!(
            slack["text"]
                .as_str()
                .unwrap_or_default()
                .contains("untrusted agent context")
        );
        assert!(
            slack["blocks"][2]["elements"][0]["text"]
                .as_str()
                .unwrap_or_default()
                .contains("untrusted agent context")
        );
    }

    #[test]
    fn build_slack_payload_escapes_fallback_and_bounds_all_section_fields() {
        let mut esc = sample_escalation();
        esc.path = format!("/{}", "&<>`".repeat(600));
        esc.rule_description = Some("&<>`".repeat(700));
        esc.ghost_placeholders = (0..100)
            .map(|i| format!("HYP_GHOST_SECRET_PLACEHOLDER_{i:03}_&<>"))
            .collect();
        let payload = build_webhook_payload(&esc, Some("https://relay.example.com"));
        let slack = build_slack_payload(&payload);

        let fallback = slack["text"].as_str().expect("fallback text");
        assert!(fallback.chars().count() <= SLACK_SECTION_FIELD_MAX_CHARS);
        assert!(!fallback.contains('<'));
        assert!(!fallback.contains('>'));
        assert!(!fallback.contains('`'));

        let fields = slack["blocks"][1]["fields"]
            .as_array()
            .expect("section fields");
        for field in fields {
            let text = field["text"].as_str().expect("field text");
            assert!(
                text.chars().count() <= SLACK_SECTION_FIELD_MAX_CHARS,
                "field exceeded Slack 2000-char limit: {}",
                text.chars().count()
            );
            // Must never end with a truncated HTML entity
            assert!(!text.ends_with("&amp") && !text.ends_with("&lt") && !text.ends_with("&gt"));
        }
    }

    #[test]
    fn discord_has_one_embed_with_request_fields_and_optional_review_link() {
        let mut escalation = sample_escalation();
        escalation
            .path
            .push_str("?api_key=PRIVATE_QUERY#PRIVATE_FRAGMENT");
        let payload = build_webhook_payload(&escalation, Some("https://relay.example.com"));
        let discord = build_discord_payload(&payload);
        assert_eq!(
            discord,
            serde_json::json!({
                "embeds": [{
                    "title": "Hyperion: Request Frozen",
                    "color": 0xff4d5a,
                    "url": "https://relay.example.com/escalate/esc_abc123?token=tok.secret",
                    "fields": [
                        {"name": "Method", "value": "`POST`"},
                        {"name": "Host", "value": "`api.stripe.com`"},
                        {"name": "Path", "value": "`/v1/charges`"},
                        {"name": "Rule", "value": "`freeze-stripe-charges — Require approval for Stripe charges`"},
                        {"name": "Ghost placeholders", "value": "`HYP_GHOST_STRIPE_SECRET_KEY`"}
                    ],
                    "footer": {"text": "untrusted agent context"}
                }],
                "allowed_mentions": {"parse": []}
            })
        );

        let discord = build_discord_payload(&build_webhook_payload(&escalation, None));
        assert!(discord["embeds"][0].get("url").is_none());
        assert!(!discord.to_string().contains("tok.secret"));
    }

    #[test]
    fn discord_sanitizes_text_and_bounds_utf16_field_lengths() {
        let mut payload = build_webhook_payload(&sample_escalation(), None);
        payload.method = "\u{1b}[31mPOST\r\n@everyone\u{202e}\u{200b}".to_owned();
        payload.host = "\u{1b}]0;HIDDEN\u{07}api.example.com`\\".to_owned();
        payload.path = format!("/{}?token=PRIVATE_QUERY", "🧪".repeat(1100));
        payload.rule_description = Some("`\\\n".repeat(1000));
        payload.ghost_placeholders = (0..100)
            .map(|n| format!("HYP_GHOST_{n:03}_{}", "a".repeat(80)))
            .collect();
        let discord = build_discord_payload(&payload);
        let fields = discord["embeds"][0]["fields"].as_array().expect("fields");
        assert_eq!(fields[0]["value"], "`POST @everyone`");
        assert_eq!(fields[1]["value"], "`api.example.com′＼`");
        let path = fields[2]["value"].as_str().expect("path");
        assert!(path.starts_with("`/🧪"));
        assert!(path.ends_with("…`"));
        assert!(
            fields[4]["value"]
                .as_str()
                .expect("placeholders")
                .ends_with(", …`")
        );
        for field in fields {
            let value = field["value"].as_str().expect("value");
            assert!(value.encode_utf16().count() <= 1024);
            assert_eq!(value.matches('`').count(), 2);
            assert!(!value.contains(['\\', '\r', '\n', '\u{1b}', '\u{202e}', '\u{200b}']));
        }
        assert!(!discord.to_string().contains("PRIVATE_QUERY"));
        assert!(!discord.to_string().contains("HIDDEN"));
    }

    #[tokio::test]
    async fn ntfy_posts_plain_text_and_only_sets_click_for_a_review_link() {
        let mut escalation = sample_escalation();
        escalation.path = "/v1/charges\r\n\u{1b}[2J#PRIVATE_FRAGMENT?PRIVATE_QUERY".to_owned();
        for base in [None, Some("https://relay.example.com")] {
            let payload = build_webhook_payload(&escalation, base);
            let request = build_ntfy_request(
                Request::post("https://ntfy.example.com/topic")
                    .header(USER_AGENT, NOTIFIER_USER_AGENT),
                &payload,
            )
            .expect("valid ntfy request");
            assert_eq!(request.method(), Method::POST);
            assert_eq!(request.uri(), "https://ntfy.example.com/topic");
            let headers = request.headers();
            assert_eq!(headers[CONTENT_TYPE], "text/plain; charset=utf-8");
            assert_eq!(headers["title"], "Hyperion: Request Frozen");
            assert_eq!(headers["priority"], "high");
            assert_eq!(headers["tags"], "rotating_light,lock");
            assert!(!headers.contains_key(SIGNATURE_HEADER));
            if base.is_some() {
                assert_eq!(
                    headers["click"],
                    "https://relay.example.com/escalate/esc_abc123?token=tok.secret"
                );
                assert!(headers["click"].is_sensitive());
                assert!(!format!("{headers:?}").contains("tok.secret"));
            } else {
                assert!(!headers.contains_key("click"));
            }
            let body = request
                .into_body()
                .collect()
                .await
                .expect("body")
                .to_bytes();
            assert_eq!(
                body,
                "Request (untrusted agent context): POST api.stripe.com/v1/charges\nRule: freeze-stripe-charges — Require approval for Stripe charges\nGhost placeholders: HYP_GHOST_STRIPE_SECRET_KEY"
            );
        }

        let mut payload = build_webhook_payload(&escalation, None);
        payload.approval_url = Some("https://relay.example.com/\r\nInjected: header".to_owned());
        assert!(build_ntfy_request(Request::post("https://ntfy.sh/topic"), &payload).is_err());

        payload.approval_url = None;
        payload.method = "🧪".repeat(400);
        payload.host = payload.method.clone();
        payload.path = payload.method.clone();
        payload.rule_id = Some(payload.method.clone());
        payload.ghost_placeholders = vec![payload.method.clone(); 100];
        let request = build_ntfy_request(Request::post("https://ntfy.sh/topic"), &payload)
            .expect("bounded ntfy request");
        let body = request
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        assert!(body.len() <= 4096);
        assert!(std::str::from_utf8(&body).expect("UTF-8").contains('…'));
    }

    #[test]
    fn desktop_applescript_confines_quotes_and_backslashes_to_one_literal() {
        let script =
            desktop_applescript("\\\"\r\ndo shell script \"id\"\u{2028}--\u{1b}[31m\u{202e}\0");
        assert_eq!(
            script,
            r#"display notification "\\\" do shell script \"id\" --" with title "Hyperion: Request Frozen""#
        );

        let bounded = desktop_applescript(&"\\\"".repeat(600));
        let argument = bounded
            .strip_prefix("display notification \"")
            .expect("prefix")
            .strip_suffix("\" with title \"Hyperion: Request Frozen\"")
            .expect("suffix");
        assert!(argument.chars().count() <= 600);
        assert!(argument.ends_with('…'));
    }

    #[test]
    fn desktop_summary_is_bounded_and_omits_query_and_approval_tokens() {
        let mut escalation = sample_escalation();
        escalation.path = format!("/{}?PRIVATE_QUERY#PRIVATE_FRAGMENT", "🧪".repeat(1024));
        let mut payload = build_webhook_payload(&escalation, Some("https://relay.example.com"));
        payload.method = "\u{1b}[31mPOST\r\n".to_owned();
        let summary = desktop_summary(&payload);
        assert!(summary.starts_with("Request (untrusted agent context): POST api.stripe.com/"));
        let context = summary
            .strip_prefix("Request (untrusted agent context): ")
            .expect("prefix")
            .strip_suffix(". Review in Hyperion.")
            .expect("suffix");
        assert_eq!(context.chars().count(), DESKTOP_CONTEXT_MAX_CHARS);
        assert!(context.ends_with('…'));
        assert!(!summary.contains(['\n', '\r', '\u{1b}']));
        for secret in [
            "PRIVATE_QUERY",
            "PRIVATE_FRAGMENT",
            "tok.secret",
            "relay.example.com",
        ] {
            assert!(!summary.contains(secret));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_notification_escapes_markup_and_passes_arguments_directly() {
        let mut payload = build_webhook_payload(&sample_escalation(), None);
        payload.path = "/<b>request&</b>".to_owned();
        let command = desktop_command(&payload);
        assert_eq!(command.as_std().get_program(), "notify-send");
        let args: Vec<_> = command.as_std().get_args().collect();
        assert_eq!(
            args,
            [
                "--app-name=Hyperion",
                "--urgency=critical",
                "--",
                FREEZE_TITLE,
                "Request (untrusted agent context): POST api.stripe.com/&lt;b&gt;request&amp;&lt;/b&gt;. Review in Hyperion."
            ]
        );
    }

    #[test]
    fn new_sinks_use_independent_bounded_delivery_and_require_no_signing_secret() {
        let config = NotificationsConfig {
            discord_webhook_url: Some("https://discord.com/api/webhooks/123/token".to_owned()),
            ntfy_url: Some("https://ntfy.sh/topic".to_owned()),
            desktop: true,
            timeout_secs: 10,
            ..NotificationsConfig::default()
        };
        let notifier = EscalationNotifier::from_config(config, None, None).expect("valid sinks");
        let [discord, ntfy, desktop] = notifier.sinks.as_slice() else {
            panic!("expected three sinks");
        };
        assert!(matches!(discord.kind, SinkKind::Discord(_)));
        assert!(matches!(ntfy.kind, SinkKind::Ntfy(_)));
        assert!(matches!(desktop.kind, SinkKind::Desktop));
        assert_eq!(discord.timeout, Duration::from_secs(10));
        assert_eq!(ntfy.timeout, Duration::from_secs(10));
        assert_eq!(desktop.timeout, DESKTOP_TIMEOUT);
        let _discord_permits = discord
            .delivery_permits
            .try_acquire_many(MAX_CONCURRENT_NOTIFICATIONS as u32)
            .expect("delivery permits");
        assert_eq!(discord.delivery_permits.available_permits(), 0);
        for sink in [ntfy, desktop] {
            assert_eq!(
                sink.delivery_permits.available_permits(),
                MAX_CONCURRENT_NOTIFICATIONS
            );
            assert_eq!(
                sink.queue_slots.available_permits(),
                MAX_PENDING_ESCALATIONS
            );
        }
    }

    #[test]
    fn from_config_validates_urls_and_timeout_even_when_constructed_directly() {
        let secret = || Some(SecretValue::new("whsec_unit"));
        let bad_http = NotificationsConfig {
            webhook_url: Some("http://hooks.example.com/plain".to_owned()),
            ..NotificationsConfig::default()
        };
        assert!(EscalationNotifier::from_config(bad_http, None, secret()).is_err());

        let bad_timeout = NotificationsConfig {
            webhook_url: Some("https://hooks.example.com/ok".to_owned()),
            timeout_secs: 0,
            ..NotificationsConfig::default()
        };
        assert!(EscalationNotifier::from_config(bad_timeout, None, secret()).is_err());
    }

    #[test]
    fn from_config_refuses_a_webhook_without_a_signing_secret() {
        let webhook = NotificationsConfig {
            webhook_url: Some("https://hooks.example.com/ok".to_owned()),
            slack_webhook_url: Some("https://hooks.slack.com/services/T0/B0/X".to_owned()),
            ..NotificationsConfig::default()
        };
        for missing in [None, Some(SecretValue::new(""))] {
            let Err(err) = EscalationNotifier::from_config(webhook.clone(), None, missing) else {
                panic!("an unsigned webhook must be refused");
            };
            assert!(err.to_string().contains("hyp notify set-secret"), "{err}");
        }
        assert!(
            EscalationNotifier::from_config(webhook, None, Some(SecretValue::new("whsec_unit")))
                .is_ok()
        );

        // Slack incoming webhooks are not signed, so Slack alone needs no secret.
        let slack_only = NotificationsConfig {
            slack_webhook_url: Some("https://hooks.slack.com/services/T0/B0/X".to_owned()),
            ..NotificationsConfig::default()
        };
        assert!(EscalationNotifier::from_config(slack_only, None, None).is_ok());
    }
}
