use std::fmt::Write as _;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use hmac::{Hmac, Mac};
use http::header::{CONTENT_TYPE, USER_AGENT};
use http::{Method, Request};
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
use tokio::sync::{OwnedSemaphorePermit, Semaphore, broadcast};
use tokio::task::JoinSet;
use tracing::{debug, warn};

use crate::error::ProxyError;
use crate::escalate::{EscalationCoordinator, current_time_ms};

type HmacSha256 = Hmac<Sha256>;
type NotifierHttpClient = Client<HttpsConnector<HttpConnector>, Full<Bytes>>;

/// Maximum number of concurrent outbound notification HTTP requests in flight per sink.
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

    let sanitized_path = escalation
        .path
        .split(['?', '#'])
        .next()
        .unwrap_or(&escalation.path);

    EscalationWebhookPayload {
        event: EVENT_ESCALATION_CREATED.to_owned(),
        escalation_id: escalation.id.clone(),
        method: truncate_chars(&escalation.method, 64),
        host: truncate_chars(&escalation.host, 512),
        path: truncate_chars(sanitized_path, MAX_FIELD_CHARS),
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
/// Subscribes to [`EscalationCoordinator::subscribe`] and dispatches signed generic webhooks
/// and/or Slack Block Kit messages with strict per-request timeouts. Each sink has its own
/// delivery permits and queue, so a slow or stuck sink never delays the other. A queued
/// notification is dropped once its escalation expires or is no longer pending. Failures are
/// logged (with URL paths redacted) and never stall or crash the proxy.
pub struct EscalationNotifier {
    sinks: Vec<Sink>,
    public_base_url: Option<String>,
    client: NotifierHttpClient,
}

#[derive(Clone, Copy)]
enum SinkKind {
    Webhook,
    Slack,
}

impl SinkKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Webhook => "webhook",
            Self::Slack => "slack",
        }
    }
}

/// One outbound destination with its own delivery capacity.
#[derive(Clone)]
struct Sink {
    kind: SinkKind,
    url: String,
    /// HMAC key for the generic webhook; Slack incoming webhooks are not signed.
    signing_secret: Option<Arc<SecretValue>>,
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

        if let Some(ref url) = config.webhook_url
            && url.parse::<http::Uri>().is_err()
        {
            return Err(ProxyError::ProxyServer(
                "invalid notifications.webhook_url: failed to parse URI".to_owned(),
            ));
        }
        if let Some(ref url) = config.slack_webhook_url
            && url.parse::<http::Uri>().is_err()
        {
            return Err(ProxyError::ProxyServer(
                "invalid notifications.slack_webhook_url: failed to parse URI".to_owned(),
            ));
        }

        let timeout = Duration::from_secs(config.timeout_secs);
        let mut sinks = Vec::with_capacity(2);
        if let Some(url) = config.webhook_url {
            let Some(secret) = signing_secret.filter(|secret| !secret.is_empty()) else {
                return Err(ProxyError::ProxyServer(
                    "notifications.webhook_url requires a webhook signing secret; run `hyp notify set-secret`"
                        .to_owned(),
                ));
            };
            sinks.push(Sink::new(
                SinkKind::Webhook,
                url,
                Some(Arc::new(secret)),
                timeout,
            ));
        }
        if let Some(url) = config.slack_webhook_url {
            sinks.push(Sink::new(SinkKind::Slack, url, None, timeout));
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
            client,
        })
    }

    /// Sets or updates the public base URL used to construct `approval_url` links.
    pub fn with_public_base_url(mut self, public_base_url: Option<String>) -> Self {
        self.public_base_url = public_base_url;
        self
    }

    /// Overrides each sink's concurrent outbound notification requests (clamped to `>= 1`).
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
        let payload = build_webhook_payload(escalation, self.public_base_url.as_deref());
        for sink in &self.sinks {
            let body = match sink.kind {
                SinkKind::Webhook => serde_json::to_vec(&payload),
                SinkKind::Slack => serde_json::to_vec(&build_slack_payload(&payload)),
            };
            let body = match body {
                Ok(body) => Bytes::from(body),
                Err(err) => {
                    warn!(
                        sink = sink.kind.as_str(),
                        escalation_id = %payload.escalation_id,
                        error = %err,
                        "failed to serialize escalation notification payload"
                    );
                    continue;
                }
            };
            let Ok(queue_slot) = Arc::clone(&sink.queue_slots).try_acquire_owned() else {
                warn!(
                    sink = sink.kind.as_str(),
                    escalation_id = %payload.escalation_id,
                    "notification queue full for this sink; skipping its delivery"
                );
                continue;
            };
            tasks.spawn(sink.clone().deliver(
                self.client.clone(),
                Arc::clone(coordinator),
                payload.escalation_id.clone(),
                payload.expires_at_ms,
                body,
                queue_slot,
            ));
        }
    }
}

impl Sink {
    fn new(
        kind: SinkKind,
        url: String,
        signing_secret: Option<Arc<SecretValue>>,
        timeout: Duration,
    ) -> Self {
        Self {
            kind,
            url,
            signing_secret,
            timeout,
            delivery_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_NOTIFICATIONS)),
            queue_slots: Arc::new(Semaphore::new(MAX_PENDING_ESCALATIONS)),
        }
    }

    /// Waits for a delivery permit (never past the escalation's expiry), then posts `body`
    /// unless the escalation has expired or is no longer pending.
    async fn deliver(
        self,
        client: NotifierHttpClient,
        coordinator: Arc<EscalationCoordinator>,
        escalation_id: String,
        expires_at_ms: u64,
        body: Bytes,
        _queue_slot: OwnedSemaphorePermit,
    ) {
        let sink_kind = self.kind.as_str();
        let until_expiry = Duration::from_millis(expires_at_ms.saturating_sub(current_time_ms()));
        let permit = tokio::select! {
            permit = Arc::clone(&self.delivery_permits).acquire_owned() => permit.ok(),
            () = tokio::time::sleep(until_expiry) => None,
        };
        if permit.is_none()
            || current_time_ms() >= expires_at_ms
            || !coordinator.is_pending(&escalation_id)
        {
            debug!(
                sink = sink_kind,
                escalation_id = %escalation_id,
                "skipping notification: the escalation expired or was resolved while queued"
            );
            return;
        }
        let target = redact_url_for_log(&self.url);

        let mut req_builder = Request::builder()
            .method(Method::POST)
            .uri(&self.url)
            .header(CONTENT_TYPE, "application/json")
            .header(USER_AGENT, NOTIFIER_USER_AGENT);

        if let Some(ref secret) = self.signing_secret {
            let ts = current_unix_secs();
            let sig = compute_webhook_signature(secret.expose().as_bytes(), ts, &body);
            req_builder = req_builder
                .header(TIMESTAMP_HEADER, ts.to_string())
                .header(SIGNATURE_HEADER, sig);
        }

        let req = match req_builder.body(Full::new(body)) {
            Ok(req) => req,
            Err(err) => {
                warn!(
                    sink = sink_kind,
                    target = %target,
                    escalation_id = %escalation_id,
                    error = %err,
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
            Ok(Err(err)) => {
                warn!(
                    sink = sink_kind,
                    target = %target,
                    escalation_id = %escalation_id,
                    error = %err,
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
    fn from_config_validates_urls_and_timeout_even_when_constructed_directly() {
        let secret = || Some(SecretValue::new("whsec_unit"));
        let bad_http = NotificationsConfig {
            webhook_url: Some("http://hooks.example.com/plain".to_owned()),
            slack_webhook_url: None,
            timeout_secs: 5,
        };
        assert!(EscalationNotifier::from_config(bad_http, None, secret()).is_err());

        let bad_timeout = NotificationsConfig {
            webhook_url: Some("https://hooks.example.com/ok".to_owned()),
            slack_webhook_url: None,
            timeout_secs: 0,
        };
        assert!(EscalationNotifier::from_config(bad_timeout, None, secret()).is_err());
    }

    #[test]
    fn from_config_refuses_a_webhook_without_a_signing_secret() {
        let webhook = NotificationsConfig {
            webhook_url: Some("https://hooks.example.com/ok".to_owned()),
            slack_webhook_url: Some("https://hooks.slack.com/services/T0/B0/X".to_owned()),
            timeout_secs: 5,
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
            webhook_url: None,
            slack_webhook_url: Some("https://hooks.slack.com/services/T0/B0/X".to_owned()),
            timeout_secs: 5,
        };
        assert!(EscalationNotifier::from_config(slack_only, None, None).is_ok());
    }
}
