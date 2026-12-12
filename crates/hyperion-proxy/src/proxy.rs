use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll};
use std::time::Instant;

use axum::Router;
use bytes::Bytes;
use http::header::{self, HeaderName, HeaderValue};
use http::{HeaderMap, Request, Response, StatusCode};
use http_body::{Body as HttpBody, Frame, SizeHint};
use http_body_util::BodyExt;
use http_body_util::combinators::BoxBody;
use hudsucker::rustls::crypto::aws_lc_rs;
use hudsucker::tokio_tungstenite::tungstenite::{Message, protocol::frame::coding::CloseCode};
use hudsucker::{
    Body, HttpContext, HttpHandler, Proxy, RequestOrResponse, WebSocketContext, WebSocketHandler,
    is_websocket_upgrade_request, websocket_hop_headers,
};
use hyperion_core::ghost::{GhostPushScope, is_placeholder_host_pinned};
use hyperion_core::ledger::{sanitize_audit_path, sanitize_card_path};
use hyperion_core::protocol::PUSH_UNPINNED_SECRET_RULE_ID;
use hyperion_core::{
    ApprovalMetadata, AuditEvent, AuditLedger, EscalationStatus, GhostEngine, InjectedSecret,
    LlmUsageInspector, MAX_REQUEST_BODY_BYTES, NOTIFY_SIGNING_SECRET_KEY, PolicyAction,
    PolicyEngine, PriceTable, RequestMeta, SecretVault, SniDecision, StreamScrubber, VaultError,
    default_allowed_hosts_for_placeholder, host_matches_pattern, is_destructive_rule,
    is_hop_by_hop_header, is_llm_api_host, is_metered_llm_host, is_unscoped_custom_placeholder,
    normalize_host, validate_response_encoding,
};
use tokio::net::TcpListener;
use tracing::{error, warn};

use crate::ca::{DEFAULT_CA_CACHE_SIZE, LocalCa};
use crate::cidr::CidrNet;
use crate::control::{ControlState, local_router, relay_router};
use crate::error::ProxyError;
use crate::escalate::{
    ABANDONED_REASON, AbandonHook, EscalationCoordinator, FreezeRequest, FreezeResolution,
    current_time_ms, generate_id,
};
use crate::gateway::{
    GATEWAY_AUDIT_RULE_ID, ProxyCredentials, forbidden_target_response,
    is_forbidden_gateway_target, not_a_proxy_request_response, proxy_auth_required_response,
};
use crate::lease::{LEASE_AUDIT_RULE_ID, LEASE_HEADER, LeaseGate, LeaseRejection, PresentedLease};
use crate::notify::EscalationNotifier;
use crate::self_target::{self, OwnListeners};
use crate::spend::{LeaseAccount, ResponseMeter, enable_openai_stream_usage};

/// Synthetic audit rule ID recorded when a previously frozen request is auto-allowed
/// via an operator's session-scoped approval.
pub const SESSION_ALLOW_RULE_ID: &str = "session-allow";

/// Synthetic rule ID used when Trust-On-First-Use (TOFU) freezes a request carrying an
/// unscoped custom ghost credential to an unpinned host.
pub const TOFU_SECRET_HOST_PIN_RULE_ID: &str = "tofu-secret-host-pin";

const MAX_SESSION_ALLOWS: usize = 256;
const MAX_TOFU_PINS: usize = 256;
const MAX_CONCURRENT_APPROVAL_SCRUBBERS: usize = 4;
const REDACTED: &str = "[REDACTED]";

/// Shared immutable/thread-safe dependencies used by every proxy request handler.
pub struct ProxyShared {
    pub policy: Arc<PolicyEngine>,
    pub vault: Arc<dyn SecretVault>,
    pub ghost: GhostEngine,
    pub coordinator: Arc<EscalationCoordinator>,
    pub ledger: Arc<AuditLedger>,
    lease_gate: LeaseGate,
    gateway: bool,
    allow_cidrs: Vec<CidrNet>,
    allow_push: bool,
    session_allows: RwLock<BTreeSet<(String, String, String)>>,
    tofu_pins: RwLock<BTreeSet<(String, String)>>,
    aws_broker: Option<Arc<crate::aws_broker::AwsBroker>>,
    scrubber_slots: Arc<tokio::sync::Semaphore>,
}

impl ProxyShared {
    pub fn new(
        policy: Arc<PolicyEngine>,
        vault: Arc<dyn SecretVault>,
        coordinator: Arc<EscalationCoordinator>,
        ledger: Arc<AuditLedger>,
    ) -> Self {
        let lease_gate = LeaseGate::new(Arc::clone(&ledger))
            .with_custom_scopes(policy.lease_scopes().clone())
            .with_prices(PriceTable::new(policy.lease_prices().clone()));
        // Charge holds left by a proxy that died mid-request. Admission repeats this, so
        // a failure here cannot let one slip through.
        if let Err(err) = ledger.recover_lease_holds(current_time_ms()) {
            error!(error = %err, "failed to recover abandoned lease holds");
        }
        Self {
            policy,
            vault,
            ghost: GhostEngine::new(),
            coordinator,
            lease_gate,
            gateway: false,
            allow_cidrs: Vec::new(),
            allow_push: false,
            ledger,
            session_allows: RwLock::new(BTreeSet::new()),
            tofu_pins: RwLock::new(BTreeSet::new()),
            aws_broker: None,
            scrubber_slots: Arc::new(tokio::sync::Semaphore::new(
                MAX_CONCURRENT_APPROVAL_SCRUBBERS,
            )),
        }
    }

    /// Requires one-request approval for sending a Ghost Credential to an unpinned host.
    pub fn with_allow_push(mut self, allow_push: bool) -> Self {
        self.allow_push = allow_push;
        self
    }

    /// v0.4: enables the AWS credential broker (ghost SigV4 verification + real re-signing).
    pub fn with_aws_broker(mut self, broker: Arc<crate::aws_broker::AwsBroker>) -> Self {
        self.aws_broker = Some(broker);
        self
    }

    /// The AWS credential broker, when enabled.
    pub fn aws_broker(&self) -> Option<&Arc<crate::aws_broker::AwsBroker>> {
        self.aws_broker.as_ref()
    }

    /// Binds a Capability Lease to this proxy session: every outbound request, with or without
    /// an `X-Hyperion-Lease` header, is checked live against it before policy evaluation and
    /// Ghost substitution, so `hyp lease revoke <id>` takes effect on the next request.
    pub fn with_session_lease(mut self, lease_id: impl Into<String>) -> Self {
        self.lease_gate = self.lease_gate.with_session_lease(lease_id);
        self
    }

    /// Turns this proxy into a split-plane gateway data plane: every `CONNECT` and every
    /// absolute-form request must authenticate with a Capability Lease in its proxy
    /// credentials (`http://lease:<token>@host:port`), and the lease is bound to that
    /// connection so each request it carries is checked live against it. Requests that are
    /// not proxy requests get `404`, and the gateway never proxies to host-local addresses.
    pub fn with_gateway_mode(mut self) -> Self {
        self.gateway = true;
        self
    }

    /// Limits TCP peers before HTTP parsing. An empty list places no source-IP restriction.
    pub fn with_allow_cidrs(mut self, allow_cidrs: Vec<CidrNet>) -> Self {
        self.allow_cidrs = allow_cidrs;
        self
    }

    /// Returns `true` when running as a lease-authenticated gateway data plane.
    pub fn is_gateway(&self) -> bool {
        self.gateway
    }

    /// Returns the session-bound Capability Lease ID, if configured.
    pub fn session_lease_id(&self) -> Option<&str> {
        self.lease_gate.session_lease_id()
    }

    /// The Capability Lease gate every request passes through.
    pub fn lease_gate(&self) -> &LeaseGate {
        &self.lease_gate
    }

    async fn load_approval_scrubber(&self) -> Option<StreamScrubber> {
        let vault = Arc::clone(&self.vault);
        // Keep the slot in the blocking task: cancellation of the caller must not
        // release the slot while the vault read is still running.
        let permit = Arc::clone(&self.scrubber_slots).try_acquire_owned().ok()?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            approval_scrubber(vault.as_ref())
        })
        .await
        .ok()
        .flatten()
    }

    /// Scrubs a replacement payload before the local approval drawer displays it.
    pub async fn scrub_edited_body(&self, body: &str) -> String {
        let scrubber = self.load_approval_scrubber().await;
        scrub_preview_text(scrubber.as_ref(), body)
    }

    pub fn is_session_allowed(&self, method: &str, host: &str, path: &str) -> bool {
        let key = session_allow_key(method, host, path);
        self.session_allows
            .read()
            .map(|guard| guard.contains(&key))
            .unwrap_or(false)
    }

    pub fn record_session_allow(&self, method: &str, host: &str, path: &str) {
        let key = session_allow_key(method, host, path);
        if let Ok(mut guard) = self.session_allows.write()
            && guard.len() < MAX_SESSION_ALLOWS
        {
            guard.insert(key);
        }
    }

    pub fn is_tofu_pinned(&self, placeholder: &str, host: &str) -> bool {
        let key = tofu_pin_key(placeholder, host);
        self.tofu_pins
            .read()
            .map(|guard| guard.contains(&key))
            .unwrap_or(false)
    }

    pub fn record_tofu_pin(&self, placeholder: &str, host: &str) {
        let key = tofu_pin_key(placeholder, host);
        if let Ok(mut guard) = self.tofu_pins.write()
            && guard.len() < MAX_TOFU_PINS
        {
            guard.insert(key);
        }
    }
}

fn session_allow_key(method: &str, host: &str, path: &str) -> (String, String, String) {
    let method_upper = method.trim().to_ascii_uppercase();
    let normalized_host = normalize_host(host);
    let path_prefix = strip_query_and_fragment(path).to_owned();
    (method_upper, normalized_host, path_prefix)
}

fn tofu_pin_key(placeholder: &str, host: &str) -> (String, String) {
    (placeholder.to_owned(), normalize_host(host))
}

fn strip_query_and_fragment(path: &str) -> &str {
    let without_fragment = path.split('#').next().unwrap_or(path);
    let without_query = without_fragment
        .split('?')
        .next()
        .unwrap_or(without_fragment);
    if without_query.is_empty() {
        "/"
    } else {
        without_query
    }
}

struct InFlightRequest {
    request_id: String,
    started_at: Instant,
    ts_ms: u64,
    method: String,
    host: String,
    path: String,
    action: PolicyAction,
    rule_id: Option<String>,
    ghost_placeholders: Vec<String>,
    escalation_id: Option<String>,
    escalation_status: Option<EscalationStatus>,
    lease_id: Option<String>,
    injected: Vec<InjectedSecret>,
    metered_host: Option<String>,
    account: Option<LeaseAccount>,
    /// v0.4: re-signed by the AWS broker (error bodies are sanitized).
    aws_brokered: bool,
}

impl InFlightRequest {
    fn into_audit(self, status: StatusCode, error: Option<String>) -> AuditEvent {
        AuditEvent {
            id: self.request_id,
            ts_ms: self.ts_ms,
            method: self.method,
            host: self.host,
            path: self.path,
            action: self.action,
            rule_id: self.rule_id,
            ghost_placeholders: self.ghost_placeholders,
            status_code: Some(status.as_u16()),
            escalation_id: self.escalation_id,
            escalation_status: self.escalation_status,
            latency_ms: Some(elapsed_ms(self.started_at)),
            error,
            lease_id: self.lease_id,
        }
    }
}

/// Hudsucker MITM HTTP handler implementing policy evaluation, Freeze-and-Escalate,
/// Ghost credential substitution, compression guards, and streaming response redaction.
///
/// Hudsucker gives each request its own clone of the handler. For a `CONNECT`, the clone that
/// handled the `CONNECT` is moved into the tunnel task and cloned again for every request
/// decrypted from that tunnel, so state set while handling the `CONNECT` (`tunnel_lease_id`)
/// travels with exactly that tunnel and no other connection.
#[derive(Clone)]
pub struct HyperionProxyHandler {
    shared: Arc<ProxyShared>,
    in_flight: Option<Arc<Mutex<Option<InFlightRequest>>>>,
    /// Gateway mode: the lease that authenticated the `CONNECT` this handler's tunnel was
    /// opened with. Every inner request is authorized live against it.
    tunnel_lease_id: Option<Arc<str>>,
    /// Host extracted from the `CONNECT` request authority so `should_intercept_tls`
    /// can verify that the TLS ClientHello SNI agrees with the CONNECT target before splicing.
    connect_authority_host: Option<String>,
    connect_port: Option<u16>,
    own_listeners: OwnListeners,
}

/// Why gateway ingress refused a request before it reached lease scopes or policy.
enum IngressDenial {
    /// `407`: no usable `lease:<token>` proxy credentials.
    AuthRequired(&'static str),
    /// `403`: credentials named a lease that is malformed, unknown, revoked, or expired.
    Lease(LeaseRejection),
    /// `404`: not a proxy request (origin-form request to the data plane itself).
    NotProxy,
    /// `403`: authenticated, but the target is the gateway host itself.
    ForbiddenTarget { lease_id: String },
}

impl HyperionProxyHandler {
    pub fn new(shared: Arc<ProxyShared>) -> Self {
        Self {
            shared,
            in_flight: None,
            tunnel_lease_id: None,
            connect_authority_host: None,
            connect_port: None,
            own_listeners: OwnListeners::default(),
        }
    }

    /// Register the daemon's other bound listeners before accepting any traffic.
    /// The proxy listener itself is registered by the startup functions.
    pub fn with_own_listeners(mut self, addrs: impl IntoIterator<Item = SocketAddr>) -> Self {
        self.own_listeners.extend(addrs);
        self
    }

    async fn self_target_denial(
        &self,
        uri: &http::Uri,
        method: &http::Method,
        lease_id: Option<&str>,
    ) -> Option<Response<Body>> {
        if self
            .own_listeners
            .checked_addrs(uri, self.shared.is_gateway())
            .await
            .is_ok()
        {
            return None;
        }
        // No path, query, headers or body from a control-plane request belong in the ledger.
        let scrubber = self.shared.load_approval_scrubber().await;
        self.record_and_publish(AuditEvent {
            id: generate_id("req"),
            ts_ms: current_time_ms(),
            method: method.to_string(),
            host: scrub_audit_host(
                scrubber.as_ref(),
                uri.authority().map_or("", |a| a.as_str()),
            ),
            path: String::new(),
            action: PolicyAction::Deny,
            rule_id: Some("self-target".to_owned()),
            ghost_placeholders: Vec::new(),
            status_code: Some(StatusCode::FORBIDDEN.as_u16()),
            escalation_id: None,
            escalation_status: None,
            latency_ms: None,
            error: Some(self_target::MESSAGE.to_owned()),
            lease_id: lease_id.map(ToOwned::to_owned),
        });
        Some(plain_error_response(
            StatusCode::FORBIDDEN,
            self_target::MESSAGE,
        ))
    }

    /// Gateway ingress for a `CONNECT` or an absolute-form request outside any tunnel:
    /// the request must be a proxy request, carry usable lease credentials naming a live
    /// lease, and not target the gateway host. Returns the authenticated lease ID.
    fn admit_gateway_request(
        &self,
        has_authority: bool,
        host: &str,
        credentials: ProxyCredentials,
    ) -> Result<String, IngressDenial> {
        if !has_authority {
            return Err(IngressDenial::NotProxy);
        }
        let token = match credentials {
            ProxyCredentials::Absent => {
                return Err(IngressDenial::AuthRequired(
                    "no lease credentials; set HTTPS_PROXY=http://lease:<lease token>@<gateway>",
                ));
            }
            ProxyCredentials::Unusable => {
                return Err(IngressDenial::AuthRequired(
                    "Proxy-Authorization must be a single Basic credential for user 'lease'",
                ));
            }
            ProxyCredentials::Lease(PresentedLease::Token(token)) => token,
            ProxyCredentials::Lease(PresentedLease::Absent | PresentedLease::Malformed) => {
                return Err(IngressDenial::Lease(LeaseRejection {
                    lease_id: None,
                    reason: crate::lease::LeaseRejectReason::Malformed,
                    detail: None,
                }));
            }
        };
        let lease_id = self
            .shared
            .lease_gate()
            .authenticate(&token, current_time_ms())
            .map_err(IngressDenial::Lease)?;
        if is_forbidden_gateway_target(host) {
            return Err(IngressDenial::ForbiddenTarget { lease_id });
        }
        Ok(lease_id)
    }

    /// Records the audit row for an ingress denial and builds the client response.
    fn deny_at_ingress(&self, denial: IngressDenial, row: AuditEvent) -> Response<Body> {
        let (event, response) = match denial {
            IngressDenial::AuthRequired(detail) => (
                AuditEvent {
                    rule_id: Some(GATEWAY_AUDIT_RULE_ID.to_owned()),
                    status_code: Some(StatusCode::PROXY_AUTHENTICATION_REQUIRED.as_u16()),
                    error: Some(format!("proxy authentication required: {detail}")),
                    ..row
                },
                proxy_auth_required_response(detail),
            ),
            IngressDenial::Lease(rejection) => (
                AuditEvent {
                    rule_id: Some(LEASE_AUDIT_RULE_ID.to_owned()),
                    status_code: Some(rejection.status().as_u16()),
                    error: Some(rejection.audit_message()),
                    lease_id: rejection.lease_id.clone(),
                    ..row
                },
                lease_denied_response(&rejection),
            ),
            IngressDenial::NotProxy => (
                AuditEvent {
                    rule_id: Some(GATEWAY_AUDIT_RULE_ID.to_owned()),
                    status_code: Some(StatusCode::NOT_FOUND.as_u16()),
                    error: Some(
                        "not a proxy request; the gateway data plane serves proxy traffic only"
                            .to_owned(),
                    ),
                    ..row
                },
                not_a_proxy_request_response(),
            ),
            IngressDenial::ForbiddenTarget { lease_id } => (
                AuditEvent {
                    rule_id: Some(GATEWAY_AUDIT_RULE_ID.to_owned()),
                    status_code: Some(StatusCode::FORBIDDEN.as_u16()),
                    error: Some("gateway refuses host-local targets".to_owned()),
                    lease_id: Some(lease_id),
                    ..row
                },
                forbidden_target_response(),
            ),
        };
        self.record_and_publish(event);
        response
    }

    /// Gateway `CONNECT`: authenticate, then bind the lease to this handler, which hudsucker
    /// clones into every request decrypted from the tunnel.
    async fn open_gateway_tunnel(
        &mut self,
        req: Request<Body>,
        credentials: ProxyCredentials,
    ) -> RequestOrResponse {
        let host = extract_request_host(req.uri(), req.headers());
        match self.admit_gateway_request(req.uri().authority().is_some(), &host, credentials) {
            Ok(lease_id) => {
                if let Some(res) = self
                    .self_target_denial(req.uri(), req.method(), Some(&lease_id))
                    .await
                {
                    return res.into();
                }
                let scrubber = self.shared.load_approval_scrubber().await;
                self.record_and_publish(connect_audit_event(
                    &req,
                    scrubber.as_ref(),
                    PolicyAction::Allow,
                    None,
                    None,
                    Some(lease_id.clone()),
                ));
                self.tunnel_lease_id = Some(Arc::from(lease_id));
                req.into()
            }
            Err(denial) => {
                let row = connect_audit_event(&req, None, PolicyAction::Deny, None, None, None);
                self.deny_at_ingress(denial, row).into()
            }
        }
    }

    fn set_in_flight(&mut self, req: InFlightRequest) {
        self.in_flight = Some(Arc::new(Mutex::new(Some(req))));
    }

    fn take_in_flight(&mut self) -> Option<InFlightRequest> {
        let slot = self.in_flight.take()?;
        slot.lock().ok().and_then(|mut guard| guard.take())
    }

    fn record_and_publish(&self, event: AuditEvent) {
        if let Err(err) = self.shared.ledger.record_audit_event(&event) {
            error!(error = %err, "failed to record audit event in ledger");
        }
        self.shared.coordinator.publish_audit_event(event);
    }

    fn record_connect_authority(&mut self, req: &Request<Body>) {
        self.connect_port = req.uri().port_u16();
        self.connect_authority_host = req
            .uri()
            .authority()
            .map(|a| a.host().to_owned())
            .filter(|host| !host.is_empty());
    }

    /// True when a policy rule, a secret scope or a built-in Ghost secret host is bound to
    /// `host`. A vault listing error counts as bound (fail closed).
    fn host_is_policy_bound(&self, host: &str) -> bool {
        if self.shared.policy.matches_any_rule_host(host) {
            return true;
        }
        if self
            .shared
            .policy
            .secret_scopes()
            .values()
            .any(|scope| scope.hosts.iter().any(|p| host_matches_pattern(host, p)))
        {
            return true;
        }
        let Ok(placeholders) = self.shared.vault.list() else {
            return true;
        };
        placeholders.iter().any(|placeholder| {
            default_allowed_hosts_for_placeholder(placeholder)
                .is_some_and(|hosts| hosts.iter().any(|p| host_matches_pattern(host, p)))
        })
    }

    /// Decides whether a TLS `CONNECT` stream with the given SNI is rejected, MITM-inspected,
    /// or spliced raw (bypassing TLS termination for cert-pinned hosts that match no Ghost
    /// secret and no policy rule).
    ///
    /// The SNI must equal the CONNECT authority before either MITM or splice: the proxy dials
    /// the authority, so a disagreeing SNI would let a client reach one host while every
    /// host-based check looked at another. A missing SNI is rejected when the authority is
    /// policy-bound, and otherwise MITM-inspected.
    fn decide_tls_sni(&self, sni: Option<&str>, has_active_lease: bool) -> SniDecision {
        let Some(authority_host) = self
            .connect_authority_host
            .as_deref()
            .map(normalize_host)
            .filter(|host| !host.is_empty())
        else {
            return SniDecision::Reject;
        };
        let normalized_sni = sni.map(normalize_host).unwrap_or_default();
        if normalized_sni.is_empty() {
            if self.host_is_policy_bound(&authority_host) {
                return SniDecision::Reject;
            }
            return SniDecision::Mitm;
        }
        if normalized_sni != authority_host {
            return SniDecision::Reject;
        }
        // v0.4: every AWS / `[aws] extra_hosts` endpoint is MITM-inspected while the AWS broker
        // runs, so ghost-signed traffic can never be spliced past it.
        if self
            .shared
            .aws_broker()
            .is_some_and(|broker| broker.must_intercept(&normalized_sni))
        {
            return SniDecision::Mitm;
        }
        if has_active_lease || !self.shared.policy.defaults().splice_unmatched_tls {
            return SniDecision::Mitm;
        }
        // Any host may serve git pushes; a spliced tunnel would bypass the force-push guard.
        // Only an explicit `[git_guard] enabled = true` overrides splicing; the default-on
        // guard leaves `splice_unmatched_tls` behaviour unchanged.
        if self.shared.policy.git_guard().is_explicitly_enabled() {
            return SniDecision::Mitm;
        }
        if self.shared.policy.defaults().unmatched_action != PolicyAction::Allow {
            return SniDecision::Mitm;
        }
        if self.host_is_policy_bound(&normalized_sni) {
            return SniDecision::Mitm;
        }
        let Ok(placeholders) = self.shared.vault.list() else {
            return SniDecision::Mitm;
        };
        let secret_scopes = self.shared.policy.secret_scopes();
        if self.shared.policy.defaults().tofu_pin_unscoped_secrets
            && placeholders.iter().any(|placeholder| {
                placeholder != NOTIFY_SIGNING_SECRET_KEY
                    && is_unscoped_custom_placeholder(placeholder, secret_scopes)
            })
        {
            return SniDecision::Mitm;
        }
        SniDecision::Splice
    }

    fn has_active_lease(&self) -> bool {
        self.shared.is_gateway()
            || self.shared.session_lease_id().is_some()
            || self.tunnel_lease_id.is_some()
    }
}

impl HttpHandler for HyperionProxyHandler {
    fn allow_connection(&self, peer_addr: SocketAddr) -> bool {
        let peer_ip = peer_addr.ip().to_canonical();
        let allow_cidrs = &self.shared.allow_cidrs;
        if allow_cidrs.is_empty() || allow_cidrs.iter().any(|net| net.contains(peer_ip)) {
            return true;
        }
        warn!(%peer_addr, "Rejected proxy connection outside the source CIDR allowlist");
        false
    }

    async fn handle_request(
        &mut self,
        _ctx: &HttpContext,
        req: Request<Body>,
    ) -> RequestOrResponse {
        self.process_request(req).await
    }

    async fn handle_response(&mut self, _ctx: &HttpContext, res: Response<Body>) -> Response<Body> {
        self.process_response(res).await
    }

    async fn handle_websocket_rejection(
        &mut self,
        _ctx: &HttpContext,
        response: Response<Body>,
    ) -> Response<Body> {
        self.process_response_inner(response, true).await
    }

    async fn handle_websocket_status(&mut self, _ctx: &HttpContext, status: StatusCode) {
        if let Some(in_flight) = self.take_in_flight() {
            let error = (status != StatusCode::SWITCHING_PROTOCOLS)
                .then(|| "WebSocket handshake failed".to_owned());
            self.record_and_publish(in_flight.into_audit(status, error));
        }
    }

    async fn should_intercept_connect(&mut self, _ctx: &HttpContext, req: &Request<Body>) -> bool {
        self.record_connect_authority(req);
        true
    }

    /// Closes a TLS tunnel whose SNI disagrees with the CONNECT authority (or is missing for a
    /// policy-bound host), and records it as a denied CONNECT.
    async fn should_reject_tls(
        &mut self,
        _ctx: &HttpContext,
        client_hello: &hudsucker::rustls::server::ClientHello<'_>,
    ) -> bool {
        let sni = client_hello.server_name();
        if self.decide_tls_sni(sni, self.has_active_lease()) != SniDecision::Reject {
            return false;
        }
        let scrubber = self.shared.load_approval_scrubber().await;
        let authority = scrub_audit_host(
            scrubber.as_ref(),
            self.connect_authority_host.as_deref().unwrap_or_default(),
        );
        let sni = sni.map(|host| scrub_audit_host(scrubber.as_ref(), host));
        let msg = format!(
            "TLS SNI {} does not match CONNECT host; closed",
            sni.as_deref().unwrap_or("<none>")
        );
        warn!(host = %authority, "{msg}");
        self.record_and_publish(AuditEvent {
            id: generate_id("req"),
            ts_ms: current_time_ms(),
            method: http::Method::CONNECT.as_str().to_owned(),
            host: authority,
            path: String::new(),
            action: PolicyAction::Deny,
            rule_id: Some(SNI_MISMATCH_RULE_ID.to_owned()),
            ghost_placeholders: Vec::new(),
            status_code: None,
            escalation_id: None,
            escalation_status: None,
            latency_ms: None,
            error: Some(msg),
            lease_id: self.tunnel_lease_id.as_deref().map(ToOwned::to_owned),
        });
        true
    }

    async fn should_intercept_tls(
        &mut self,
        _ctx: &HttpContext,
        client_hello: hudsucker::rustls::server::ClientHello<'_>,
    ) -> bool {
        let sni = client_hello.server_name();
        let decision = self.decide_tls_sni(sni, self.has_active_lease());
        tracing::debug!(
            decision = ?decision,
            "SNI-selective TLS routing"
        );
        // A raw splice re-resolves the authority outside the guarded connector.
        // Keep listener ports on the inspected path even when splicing is enabled.
        decision != SniDecision::Splice
            || self
                .connect_port
                .is_none_or(|port| self.own_listeners.owns_port(port))
    }

    /// Fail closed: a CONNECT tunnel that is neither TLS nor HTTP/1 cannot be inspected
    /// by policy, so it is closed and recorded as denied instead of being tunneled.
    async fn should_tunnel_unknown(
        &mut self,
        _ctx: &HttpContext,
        req: &Request<Body>,
        _prefix: &[u8],
    ) -> bool {
        let msg = "CONNECT tunnel payload is neither TLS nor HTTP/1; closed";
        let scrubber = self.shared.load_approval_scrubber().await;
        let row = connect_audit_event(
            req,
            scrubber.as_ref(),
            PolicyAction::Deny,
            None,
            Some(msg.to_owned()),
            self.tunnel_lease_id.as_deref().map(ToOwned::to_owned),
        );
        warn!(host = %row.host, "{msg}");
        self.record_and_publish(row);
        false
    }

    async fn handle_error(
        &mut self,
        _ctx: &HttpContext,
        err: hudsucker::hyper_util::client::legacy::Error,
    ) -> Response<Body> {
        if std::error::Error::source(&err).is_some_and(|e| e.is::<self_target::SelfTarget>()) {
            return self
                .finish_upstream_error(true, self_target::MESSAGE, StatusCode::FORBIDDEN)
                .await;
        }
        let msg = format!("upstream request failed: {err}");
        error!(error = %err, "failed to forward upstream request");
        self.process_upstream_error(err.is_connect(), &msg).await
    }
}

#[derive(Clone)]
struct GhostWebSocketHandler {
    scrubber: Option<Arc<StreamScrubber>>,
    max_request_body_bytes: usize,
    max_response_body_bytes: usize,
}

impl WebSocketHandler for GhostWebSocketHandler {
    fn with_upgrade_extensions(mut self, extensions: &http::Extensions) -> Self {
        self.scrubber = extensions.get::<Arc<StreamScrubber>>().cloned();
        self
    }

    fn max_websocket_message_size(&self, ctx: &WebSocketContext) -> Option<usize> {
        Some(match ctx {
            WebSocketContext::ClientToServer { .. } => self.max_request_body_bytes,
            WebSocketContext::ServerToClient { .. } => self.max_response_body_bytes,
        })
    }

    async fn handle_message(
        &mut self,
        ctx: &WebSocketContext,
        message: Message,
    ) -> Result<Option<Message>, CloseCode> {
        let Some(scrubber) = self.scrubber.as_ref() else {
            return Ok(Some(message));
        };
        if !matches!(ctx, WebSocketContext::ServerToClient { .. }) {
            return Ok(Some(message));
        }

        // Tungstenite reassembles continuation frames before the handler sees a message.
        const MAX_CONTROL_BYTES: usize = 125;
        let max_bytes = self.max_response_body_bytes;
        let max_control_bytes = max_bytes.min(MAX_CONTROL_BYTES);
        let scrub = |bytes, max| scrubber.scrub_message(bytes, max).ok_or(CloseCode::Size);
        Ok(Some(match message {
            Message::Text(text) => Message::Text(
                scrub(text.as_bytes(), max_bytes)?
                    .try_into()
                    .map_err(|_| CloseCode::Invalid)?,
            ),
            Message::Binary(data) => Message::Binary(scrub(&data, max_bytes)?.into()),
            Message::Ping(data) => Message::Ping(scrub(&data, max_control_bytes)?.into()),
            Message::Pong(data) => Message::Pong(scrub(&data, max_control_bytes)?.into()),
            Message::Close(Some(mut frame)) => {
                frame.reason = scrub(frame.reason.as_bytes(), max_control_bytes.saturating_sub(2))?
                    .try_into()
                    .map_err(|_| CloseCode::Invalid)?;
                Message::Close(Some(frame))
            }
            Message::Close(None) => Message::Close(None),
            Message::Frame(_) => return Ok(None),
        }))
    }
}

impl HyperionProxyHandler {
    /// Processes an outbound HTTP request (capability lease enforcement, policy check,
    /// freeze/escalate, Ghost substitution, `Accept-Encoding: identity` enforcement,
    /// and `Content-Length` recomputation).
    pub async fn process_request(&mut self, mut req: Request<Body>) -> RequestOrResponse {
        let is_websocket = is_websocket_upgrade_request(&req);
        // CRITICAL: proxy credentials are for this hop only. Strip them before anything else
        // reads the request, in every mode, so a lease token in `Proxy-Authorization` can
        // never reach upstream, a persisted escalation, or an audit row.
        let credentials = ProxyCredentials::take_from(req.headers_mut());

        // Pass HTTP CONNECT tunnels to Hudsucker's upgrade path. Capability lease enforcement,
        // policy evaluation, Freeze-and-Escalate, and Ghost substitution run on each inner HTTP
        // request (decrypted TLS or plaintext HTTP/1). Tunnels carrying anything else are closed
        // by `should_tunnel_unknown`, so nothing is ever blindly forwarded.
        if req.method() == http::Method::CONNECT {
            if self.tunnel_lease_id.is_some() {
                let msg = "nested CONNECT is not permitted inside an active gateway tunnel";
                self.record_and_publish(connect_audit_event(
                    &req,
                    None,
                    PolicyAction::Deny,
                    None,
                    Some(msg.to_owned()),
                    self.tunnel_lease_id.as_deref().map(ToOwned::to_owned),
                ));
                return plain_error_response(StatusCode::METHOD_NOT_ALLOWED, msg).into();
            }
            let connect_leased = self.shared.is_gateway()
                || self.shared.session_lease_id().is_some()
                || req.headers().contains_key(crate::lease::LEASE_HEADER);
            drop(PresentedLease::take_from(req.headers_mut()));
            if connect_leased && is_protocol_upgrade_headermap(req.headers()) {
                let msg = "protocol upgrades (such as WebSocket) are not permitted under capability leases";
                self.record_and_publish(connect_audit_event(
                    &req,
                    None,
                    PolicyAction::Deny,
                    None,
                    Some(msg.to_owned()),
                    self.shared.session_lease_id().map(ToOwned::to_owned),
                ));
                return plain_error_response(StatusCode::FORBIDDEN, msg).into();
            }
            if self.shared.is_gateway() {
                return self.open_gateway_tunnel(req, credentials).await;
            }
            if let Some(res) = self
                .self_target_denial(req.uri(), req.method(), self.shared.session_lease_id())
                .await
            {
                return res.into();
            }
            let scrubber = self.shared.load_approval_scrubber().await;
            self.record_and_publish(connect_audit_event(
                &req,
                scrubber.as_ref(),
                PolicyAction::Allow,
                None,
                None,
                None,
            ));
            return req.into();
        }

        let request_id = generate_id("req");
        let started_at = Instant::now();
        let ts_ms = current_time_ms();

        let (mut parts, body) = req.into_parts();
        // CRITICAL: strip `X-Hyperion-Lease` before anything reads the headers, so the raw
        // lease token can never reach upstream, a persisted escalation, or an audit row.
        let presented_lease = PresentedLease::take_from(&mut parts.headers);
        parts.headers.remove(crate::control::OPERATOR_TOKEN_HEADER);
        let lease_gate = self.shared.lease_gate();

        let method = parts.method.as_str().to_owned();
        let host = extract_request_host(&parts.uri, &parts.headers);
        let path = parts
            .uri
            .path_and_query()
            .map(|pq| pq.as_str().to_owned())
            .unwrap_or_else(|| "/".to_owned());

        // Gateway ingress runs before the body is read, so an unauthenticated client cannot
        // make the gateway buffer anything. Inside a tunnel, the lease that authenticated the
        // CONNECT is bound to every request; any credentials sent inside are ignored.
        let bound_lease_id: Option<String> = if self.shared.is_gateway() {
            let admitted = match self.tunnel_lease_id.as_deref() {
                Some(tunnel_lease) if is_forbidden_gateway_target(&host) => {
                    Err(IngressDenial::ForbiddenTarget {
                        lease_id: tunnel_lease.to_owned(),
                    })
                }
                Some(tunnel_lease) => {
                    // Check bound-lease liveness BEFORE body buffering so a revoked or expired
                    // tunnel cannot force the gateway to buffer a request body.
                    match lease_gate.check_lease_liveness(tunnel_lease, current_time_ms()) {
                        Ok(()) => Ok(tunnel_lease.to_owned()),
                        Err(rejection) => Err(IngressDenial::Lease(rejection)),
                    }
                }
                None => {
                    self.admit_gateway_request(parts.uri.authority().is_some(), &host, credentials)
                }
            };
            match admitted {
                Ok(lease_id) => Some(lease_id),
                Err(denial) => {
                    // Unadmitted requests must never trigger a vault lookup for audit fields.
                    let row = AuditEvent {
                        id: request_id,
                        ts_ms,
                        method,
                        host: REDACTED.to_owned(),
                        path: REDACTED.to_owned(),
                        action: PolicyAction::Deny,
                        rule_id: None,
                        ghost_placeholders: Vec::new(),
                        status_code: None,
                        escalation_id: None,
                        escalation_status: None,
                        latency_ms: Some(elapsed_ms(started_at)),
                        error: None,
                        lease_id: None,
                    };
                    return self.deny_at_ingress(denial, row).into();
                }
            }
        } else {
            drop(credentials);
            None
        };
        if let Some(res) = self
            .self_target_denial(
                &parts.uri,
                &parts.method,
                bound_lease_id.as_deref().or(self.shared.session_lease_id()),
            )
            .await
        {
            return res.into();
        }
        // Audit rows keep query keys only; the approval card keeps ordinary query values
        // (a human decides from what is on the wire) and hides credential-looking ones.
        let (audit_path, card_path, audit_host) = {
            let scrubber = self.shared.load_approval_scrubber().await;
            let scrubbed = scrub_preview_text(scrubber.as_ref(), &path);
            (
                sanitize_audit_path(&scrubbed),
                sanitize_card_path(&scrubbed),
                scrub_audit_host(scrubber.as_ref(), &host),
            )
        };
        let ingress_lease_id = bound_lease_id
            .clone()
            .or_else(|| self.shared.session_lease_id().map(ToOwned::to_owned));

        // Reject protocol upgrades under capability leases (including gateway tunnels) BEFORE
        // body buffering so an upgrade request can never exit early with 400/413 or bypass checks.
        let lease_required =
            lease_gate.applies_to_bound(bound_lease_id.as_deref(), &presented_lease);
        if lease_required && is_protocol_upgrade_headermap(&parts.headers) {
            let msg =
                "protocol upgrades (such as WebSocket) are not permitted under capability leases";
            self.record_and_publish(AuditEvent {
                id: request_id,
                ts_ms,
                method,
                host: audit_host,
                path: audit_path,
                action: PolicyAction::Deny,
                rule_id: Some(LEASE_AUDIT_RULE_ID.to_owned()),
                ghost_placeholders: Vec::new(),
                status_code: Some(StatusCode::FORBIDDEN.as_u16()),
                escalation_id: None,
                escalation_status: None,
                latency_ms: Some(elapsed_ms(started_at)),
                error: Some(msg.to_owned()),
                lease_id: ingress_lease_id,
            });
            return plain_error_response(StatusCode::FORBIDDEN, msg).into();
        }

        let max_request_body_bytes = self.shared.policy.defaults().max_request_body_bytes;
        let mut body_bytes = match read_body_bounded(body, max_request_body_bytes).await {
            Ok(bytes) => bytes,
            Err(BodyReadError::TooLarge { max }) => {
                let msg = format!("request body exceeds maximum allowed {max} bytes");
                self.record_and_publish(AuditEvent {
                    id: request_id,
                    ts_ms,
                    method,
                    host: audit_host,
                    path: audit_path,
                    action: PolicyAction::Deny,
                    rule_id: None,
                    ghost_placeholders: Vec::new(),
                    status_code: Some(StatusCode::PAYLOAD_TOO_LARGE.as_u16()),
                    escalation_id: None,
                    escalation_status: None,
                    latency_ms: Some(elapsed_ms(started_at)),
                    error: Some(msg.clone()),
                    lease_id: ingress_lease_id,
                });
                return plain_error_response(StatusCode::PAYLOAD_TOO_LARGE, &msg).into();
            }
            Err(BodyReadError::Stream(err)) => {
                let msg = format!("failed to read request body: {err}");
                self.record_and_publish(AuditEvent {
                    id: request_id,
                    ts_ms,
                    method,
                    host: audit_host,
                    path: audit_path,
                    action: PolicyAction::Deny,
                    rule_id: None,
                    ghost_placeholders: Vec::new(),
                    status_code: Some(StatusCode::BAD_REQUEST.as_u16()),
                    escalation_id: None,
                    escalation_status: None,
                    latency_ms: Some(elapsed_ms(started_at)),
                    error: Some(msg.clone()),
                    lease_id: ingress_lease_id,
                });
                return plain_error_response(StatusCode::BAD_REQUEST, &msg).into();
            }
        };

        let websocket_hop_headers: Vec<_> = if is_websocket {
            websocket_hop_headers(&parts.headers).collect()
        } else {
            Vec::new()
        };
        for name in &websocket_hop_headers {
            parts.headers.remove(name);
        }
        let mut headers_vec = headers_to_vec(&parts.headers);
        let header_map = headers_to_btreemap(&headers_vec);
        let body_text = std::str::from_utf8(&body_bytes).ok().map(ToOwned::to_owned);

        let (scheme, port) = extract_request_scheme_and_port(&parts.uri, &host);
        // Hudsucker forwards WSS upgrade requests using HTTPS.
        let is_https = scheme.as_deref() == Some("https")
            || (is_websocket && parts.uri.scheme_str() == Some("wss"));
        let meta = RequestMeta {
            method: method.clone(),
            host: host.clone(),
            path: path.clone(),
            headers: header_map.clone(),
            body_text,
            scheme,
            port,
        };

        let request_pq = parts.uri.path_and_query().map(|pq| pq.as_str().to_owned());
        let mut placeholders =
            collect_placeholders(request_pq.as_deref(), &headers_vec, &body_bytes);

        // CRITICAL SECURITY INVARIANT: Capability Leases are checked BEFORE policy evaluation,
        // Freeze-and-Escalate, Ghost Credential substitution, and upstream forwarding. A lease
        // can only veto; an allowed request still goes through the policy below.
        let bound = bound_lease_id.as_deref();
        let authorized_leases = match lease_gate.authorize_with_budget(
            bound,
            &presented_lease,
            &meta,
            current_time_ms(),
        ) {
            Ok(grants) => grants,
            Err(rejection) => {
                self.record_and_publish(AuditEvent {
                    id: request_id,
                    ts_ms,
                    method,
                    host: audit_host,
                    path: audit_path,
                    action: PolicyAction::Deny,
                    rule_id: Some(LEASE_AUDIT_RULE_ID.to_owned()),
                    ghost_placeholders: placeholders,
                    status_code: Some(rejection.status().as_u16()),
                    escalation_id: None,
                    escalation_status: None,
                    latency_ms: Some(elapsed_ms(started_at)),
                    error: Some(rejection.audit_message()),
                    lease_id: rejection.lease_id.clone(),
                });
                return lease_denied_response(&rejection).into();
            }
        };

        let active_lease_id = authorized_leases
            .as_ref()
            .map(|grants| grants.primary.lease_id.clone());
        let metered_host = (authorized_leases.is_some() && is_metered_llm_host(&host))
            .then(|| normalize_host(&host));

        let policy_match = self.shared.policy.evaluate(&meta);

        let mut effective_action = policy_match.action;
        let mut effective_rule_id = policy_match.rule_id;
        let mut effective_rule_description = policy_match.rule_description;
        let mut rule_label = policy_match.rule_label;
        let mut destructive = method.eq_ignore_ascii_case("DELETE")
            || policy_match.destructive
            || effective_rule_id
                .as_deref()
                .is_some_and(is_destructive_rule);

        // v0.4 AWS credential broker: verify ghost SigV4, apply `[aws]` policy. Runs BEFORE the
        // session-allow check, which never applies to brokered AWS requests.
        let mut aws_brokered: Option<Box<crate::aws_broker::BrokeredAwsRequest>> = None;
        if let Some(broker) = self.shared.aws_broker() {
            use crate::aws_broker::AwsInspection;
            match broker.inspect(
                &method,
                &host,
                &parts.uri,
                &parts.headers,
                &body_bytes,
                &placeholders,
            ) {
                AwsInspection::NotBrokered => {}
                AwsInspection::Reject { rule_id, message } => {
                    self.record_and_publish(AuditEvent {
                        id: request_id,
                        ts_ms,
                        method,
                        host: audit_host,
                        path: audit_path,
                        action: PolicyAction::Deny,
                        rule_id: Some(rule_id),
                        ghost_placeholders: vec![broker.placeholder().to_owned()],
                        status_code: Some(StatusCode::FORBIDDEN.as_u16()),
                        escalation_id: None,
                        escalation_status: None,
                        latency_ms: Some(elapsed_ms(started_at)),
                        error: Some(message.clone()),
                        lease_id: active_lease_id,
                    });
                    return plain_error_response(StatusCode::FORBIDDEN, &message).into();
                }
                AwsInspection::Brokered(brokered) => {
                    destructive |= [
                        Some(brokered.operation.service.as_str()),
                        brokered.operation.host_service.as_deref(),
                    ]
                    .into_iter()
                    .flatten()
                    .any(|service| matches!(service, "iam" | "sts" | "organizations"));
                    if let hyperion_core::AwsVerdict::Freeze {
                        rule_id,
                        description,
                    } = &brokered.verdict
                        && effective_action != PolicyAction::Deny
                    {
                        effective_action = PolicyAction::Freeze;
                        effective_rule_id = Some(rule_id.clone());
                        effective_rule_description = Some(description.clone());
                        rule_label = None;
                    }
                    aws_brokered = Some(brokered);
                }
            }
        }

        if effective_action == PolicyAction::Freeze
            && aws_brokered.is_none()
            && !destructive
            && self.shared.is_session_allowed(&method, &host, &path)
        {
            effective_action = PolicyAction::Allow;
            effective_rule_id = Some(SESSION_ALLOW_RULE_ID.to_owned());
            effective_rule_description = None;
        }

        if effective_action == PolicyAction::Allow
            && !self.shared.allow_push
            && self.shared.policy.defaults().tofu_pin_unscoped_secrets
            && !is_llm_api_host(&host)
        {
            let secret_scopes = self.shared.policy.secret_scopes();
            let has_unpinned_custom = placeholders.iter().any(|ph| {
                is_unscoped_custom_placeholder(ph, secret_scopes)
                    && !self.shared.is_tofu_pinned(ph, &host)
            });
            if has_unpinned_custom {
                effective_action = PolicyAction::Freeze;
                effective_rule_id = Some(TOFU_SECRET_HOST_PIN_RULE_ID.to_owned());
                rule_label = Some("First use of unscoped credential".to_owned());
                effective_rule_description = Some(format!(
                    "First time sending unscoped secret to {audit_host}"
                ));
            }
        }

        // A remembered approval never waives review of a force-push. If another
        // rule already held the request, keep its identity and require deliberate approval.
        if effective_action != PolicyAction::Deny
            && let Some(hit) = crate::git_guard::assess_push(
                self.shared.policy.git_guard(),
                &method,
                &path,
                &headers_vec,
                &body_bytes,
            )
            .await
        {
            if effective_action == PolicyAction::Allow {
                effective_action = PolicyAction::Freeze;
                effective_rule_id = Some(hit.rule_id);
                effective_rule_description = Some(hit.description);
                rule_label = Some("Git force-push".to_owned());
            }
            destructive = true;
        }

        let secret_scopes = self.shared.policy.secret_scopes();
        let push_placeholders: Vec<_> =
            if self.shared.allow_push && effective_action != PolicyAction::Deny {
                placeholders
                    .iter()
                    .filter(|ph| !is_placeholder_host_pinned(ph, &host, secret_scopes))
                    .cloned()
                    .collect()
            } else {
                Vec::new()
            };
        let push_frozen = !push_placeholders.is_empty();
        if push_frozen {
            effective_action = PolicyAction::Freeze;
            effective_rule_id = Some(PUSH_UNPINNED_SECRET_RULE_ID.to_owned());
            rule_label = Some("Send secrets to an unpinned host".to_owned());
            effective_rule_description = Some(format!(
                "Send {} to {audit_host} for this request only",
                push_placeholders.join(", ")
            ));
            destructive = true;
        }

        let mut escalation_id: Option<String> = None;
        let mut escalation_status: Option<EscalationStatus> = None;
        let mut pending_session_allow = false;
        let mut pending_tofu_pin = false;

        match effective_action {
            PolicyAction::Deny => {
                let msg = "request denied by Hyperion policy".to_owned();
                self.record_and_publish(AuditEvent {
                    id: request_id,
                    ts_ms,
                    method,
                    host: audit_host,
                    path: audit_path,
                    action: PolicyAction::Deny,
                    rule_id: effective_rule_id,
                    ghost_placeholders: placeholders,
                    status_code: Some(StatusCode::FORBIDDEN.as_u16()),
                    escalation_id: None,
                    escalation_status: None,
                    latency_ms: Some(elapsed_ms(started_at)),
                    error: Some(msg.clone()),
                    lease_id: active_lease_id,
                });
                return plain_error_response(StatusCode::FORBIDDEN, &msg).into();
            }
            PolicyAction::Freeze => {
                let preview = {
                    let scrubber = self.shared.load_approval_scrubber().await;
                    ApprovalPreview::new(scrubber.as_ref(), &headers_vec, &body_bytes)
                };
                let mut freeze_req = FreezeRequest {
                    approval: ApprovalMetadata {
                        scheme: meta.scheme.clone(),
                        rule_label,
                        destructive,
                        body_redacted: preview.body != body_bytes,
                    },
                    method: method.clone(),
                    host: audit_host.clone(),
                    path: card_path.clone(),
                    rule_id: effective_rule_id.clone(),
                    rule_description: effective_rule_description.clone(),
                    ghost_placeholders: placeholders.clone(),
                    headers: preview.headers.clone(),
                    body: preview.body,
                    timeout_secs: policy_match.timeout_secs,
                };
                if aws_brokered.is_some() {
                    // A verified, classified AWS request must be forwarded exactly as
                    // inspected: Edit is refused like other non-HTTP-editable escalations.
                    freeze_req.headers.insert(
                        crate::escalate::PROTOCOL_HEADER.to_owned(),
                        "aws-sigv4".to_owned(),
                    );
                }
                if push_frozen {
                    // Approval covers the exact request that prompted it. Reuse the
                    // coordinator's edit lock for requests that must be forwarded intact.
                    freeze_req.headers.insert(
                        crate::escalate::PROTOCOL_HEADER.to_owned(),
                        "secret-push".to_owned(),
                    );
                }

                // If the agent disconnects while parked, this future is dropped mid-await and
                // nothing below runs; the hook still writes the audit row for the escalation.
                let abandon_shared = Arc::clone(&self.shared);
                let abandon_event = AuditEvent {
                    id: request_id.clone(),
                    ts_ms,
                    method: method.clone(),
                    host: audit_host.clone(),
                    path: audit_path.clone(),
                    action: PolicyAction::Freeze,
                    rule_id: effective_rule_id.clone(),
                    ghost_placeholders: placeholders.clone(),
                    status_code: None,
                    escalation_id: None,
                    escalation_status: Some(EscalationStatus::Cancelled),
                    latency_ms: None,
                    error: Some(ABANDONED_REASON.to_owned()),
                    lease_id: active_lease_id.clone(),
                };
                let on_abandon: AbandonHook = Box::new(move |escalation_id: &str| {
                    let event = AuditEvent {
                        escalation_id: Some(escalation_id.to_owned()),
                        latency_ms: Some(elapsed_ms(started_at)),
                        ..abandon_event
                    };
                    if let Err(err) = abandon_shared.ledger.record_audit_event(&event) {
                        error!(error = %err, "failed to record abandoned escalation audit event");
                    }
                    abandon_shared.coordinator.publish_audit_event(event);
                });

                let outcome = match self
                    .shared
                    .coordinator
                    .freeze_with_abandon_hook(freeze_req, Some(on_abandon))
                    .await
                {
                    Ok(outcome) => outcome,
                    Err(err) => {
                        let msg = format!("escalation failed closed: {err}");
                        self.record_and_publish(AuditEvent {
                            id: request_id,
                            ts_ms,
                            method,
                            host: audit_host,
                            path: audit_path,
                            action: PolicyAction::Freeze,
                            rule_id: effective_rule_id,
                            ghost_placeholders: placeholders,
                            status_code: Some(StatusCode::FORBIDDEN.as_u16()),
                            escalation_id: None,
                            escalation_status: None,
                            latency_ms: Some(elapsed_ms(started_at)),
                            error: Some(msg.clone()),
                            lease_id: active_lease_id,
                        });
                        return plain_error_response(StatusCode::FORBIDDEN, &msg).into();
                    }
                };

                escalation_id = Some(outcome.escalation_id.clone());
                escalation_status = Some(outcome.status);

                match outcome.resolution {
                    FreezeResolution::Approve => {
                        pending_session_allow = outcome.remember_session;
                        pending_tofu_pin = true;
                    }
                    FreezeResolution::Edit { .. } if aws_brokered.is_some() => {
                        let msg =
                            "AWS broker failed closed: brokered AWS requests cannot be edited";
                        self.record_and_publish(AuditEvent {
                            id: request_id,
                            ts_ms,
                            method,
                            host: audit_host,
                            path: audit_path,
                            action: PolicyAction::Deny,
                            rule_id: Some(crate::aws_broker::AWS_BROKER_RULE_ID.to_owned()),
                            ghost_placeholders: placeholders,
                            status_code: Some(StatusCode::FORBIDDEN.as_u16()),
                            escalation_id,
                            escalation_status,
                            latency_ms: Some(elapsed_ms(started_at)),
                            error: Some(msg.to_owned()),
                            lease_id: active_lease_id,
                        });
                        return plain_error_response(StatusCode::FORBIDDEN, msg).into();
                    }
                    FreezeResolution::Edit {
                        headers: edited_headers,
                        body: edited_body,
                    } => {
                        if let Some(new_headers) = edited_headers {
                            headers_vec =
                                merge_edited_headers(&headers_vec, &preview.headers, &new_headers);
                            headers_vec.retain(|(name, _)| {
                                !websocket_hop_headers
                                    .iter()
                                    .any(|hop| hop.as_str().eq_ignore_ascii_case(name))
                            });
                        }
                        if let Some(new_body) = edited_body {
                            body_bytes = new_body.into_bytes();
                        }
                        placeholders =
                            collect_placeholders(request_pq.as_deref(), &headers_vec, &body_bytes);
                        pending_session_allow = outcome.remember_session;
                        pending_tofu_pin = true;
                    }
                    FreezeResolution::Deny { reason } => {
                        let msg = reason
                            .unwrap_or_else(|| "request denied by operator escalation".to_owned());
                        self.record_and_publish(AuditEvent {
                            id: request_id,
                            ts_ms,
                            method,
                            host: audit_host,
                            path: audit_path,
                            action: PolicyAction::Freeze,
                            rule_id: effective_rule_id,
                            ghost_placeholders: placeholders,
                            status_code: Some(StatusCode::FORBIDDEN.as_u16()),
                            escalation_id,
                            escalation_status,
                            latency_ms: Some(elapsed_ms(started_at)),
                            error: Some(msg.clone()),
                            lease_id: active_lease_id,
                        });
                        return plain_error_response(StatusCode::FORBIDDEN, &msg).into();
                    }
                    FreezeResolution::TimedOut | FreezeResolution::Cancelled => {
                        let msg = outcome
                            .reason
                            .unwrap_or_else(|| "escalation did not complete".to_owned());
                        self.record_and_publish(AuditEvent {
                            id: request_id,
                            ts_ms,
                            method,
                            host: audit_host,
                            path: audit_path,
                            action: PolicyAction::Freeze,
                            rule_id: effective_rule_id,
                            ghost_placeholders: placeholders,
                            status_code: Some(StatusCode::FORBIDDEN.as_u16()),
                            escalation_id,
                            escalation_status,
                            latency_ms: Some(elapsed_ms(started_at)),
                            error: Some(msg.clone()),
                            lease_id: active_lease_id,
                        });
                        return plain_error_response(StatusCode::FORBIDDEN, &msg).into();
                    }
                }
            }
            PolicyAction::Allow => {}
        }

        // A frozen request may be approved minutes later; the lease must still hold at that
        // moment, so a revocation or expiry during the freeze wins over the approval.
        if lease_required && escalation_id.is_some() {
            let recheck = self.shared.lease_gate().authorize_bound(
                bound,
                &presented_lease,
                &meta,
                current_time_ms(),
            );
            if let Err(rejection) = recheck {
                self.record_and_publish(AuditEvent {
                    id: request_id,
                    ts_ms,
                    method,
                    host: audit_host,
                    path: audit_path,
                    action: PolicyAction::Deny,
                    rule_id: Some(LEASE_AUDIT_RULE_ID.to_owned()),
                    ghost_placeholders: placeholders,
                    status_code: Some(rejection.status().as_u16()),
                    escalation_id,
                    escalation_status,
                    latency_ms: Some(elapsed_ms(started_at)),
                    error: Some(rejection.audit_message()),
                    lease_id: rejection.lease_id.clone(),
                });
                return lease_denied_response(&rejection).into();
            }
            if is_protocol_upgrade_headers(&headers_vec) {
                let msg = "protocol upgrades (such as WebSocket) are not permitted under capability leases";
                self.record_and_publish(AuditEvent {
                    id: request_id,
                    ts_ms,
                    method,
                    host: audit_host,
                    path: audit_path,
                    action: PolicyAction::Deny,
                    rule_id: Some(LEASE_AUDIT_RULE_ID.to_owned()),
                    ghost_placeholders: placeholders,
                    status_code: Some(StatusCode::FORBIDDEN.as_u16()),
                    escalation_id,
                    escalation_status,
                    latency_ms: Some(elapsed_ms(started_at)),
                    error: Some(msg.to_owned()),
                    lease_id: active_lease_id,
                });
                return plain_error_response(StatusCode::FORBIDDEN, msg).into();
            }
        }
        drop(presented_lease);
        if aws_brokered.is_some() {
            // Session approvals are keyed by method/host/path, which for AWS query APIs is
            // `POST /` for every action: never remember them for brokered requests.
            pending_session_allow = false;
        }

        // Apply remembered session approvals and TOFU pins ONLY after final lease authorization
        // succeeds, so a lease-vetoed escalation cannot mutate session state.
        if pending_session_allow {
            self.shared.record_session_allow(&method, &host, &path);
        }
        if pending_tofu_pin && !self.shared.allow_push && !is_llm_api_host(&host) {
            for ph in &placeholders {
                if is_unscoped_custom_placeholder(ph, secret_scopes) {
                    self.shared.record_tofu_pin(ph, &host);
                }
            }
        }

        // The AWS broker's vault entry is reserved: generic substitution never expands it, on
        // any request (placeholders are recomputed after an approver's edit).
        if let Some(broker) = self.shared.aws_broker()
            && placeholders.iter().any(|p| p == broker.placeholder())
        {
            let msg = "AWS broker failed closed: the AWS credential placeholder may not be sent";
            self.record_and_publish(AuditEvent {
                id: request_id,
                ts_ms,
                method,
                host: audit_host,
                path: audit_path,
                action: PolicyAction::Deny,
                rule_id: Some(crate::aws_broker::AWS_BROKER_RULE_ID.to_owned()),
                ghost_placeholders: placeholders,
                status_code: Some(StatusCode::FORBIDDEN.as_u16()),
                escalation_id,
                escalation_status,
                latency_ms: Some(elapsed_ms(started_at)),
                error: Some(msg.to_owned()),
                lease_id: active_lease_id,
            });
            return plain_error_response(StatusCode::FORBIDDEN, msg).into();
        }

        let ghost = &self.shared.ghost;
        let vault = self.shared.vault.as_ref();
        let push_scope = self.shared.allow_push.then(|| GhostPushScope {
            host: &host,
            is_https,
            secret_scopes,
            approved: if escalation_status == Some(EscalationStatus::Approved) {
                &push_placeholders
            } else {
                &[]
            },
        });
        let substitution = match &push_scope {
            Some(scope) => ghost.substitute_push_request(
                &headers_vec,
                &body_bytes,
                max_request_body_bytes,
                vault,
                scope,
            ),
            None => ghost.substitute_request_for_host(
                &host,
                is_https,
                &headers_vec,
                &body_bytes,
                max_request_body_bytes,
                vault,
                secret_scopes,
            ),
        };
        let mut substituted = match substitution {
            Ok(sub) => sub,
            Err(err) => {
                let msg = format!("ghost substitution failed closed: {err}");
                self.record_and_publish(AuditEvent {
                    id: request_id,
                    ts_ms,
                    method,
                    host: audit_host,
                    path: audit_path,
                    action: effective_action,
                    rule_id: effective_rule_id,
                    ghost_placeholders: placeholders,
                    status_code: Some(StatusCode::FORBIDDEN.as_u16()),
                    escalation_id,
                    escalation_status,
                    latency_ms: Some(elapsed_ms(started_at)),
                    error: Some(msg.clone()),
                    lease_id: active_lease_id,
                });
                return plain_error_response(StatusCode::FORBIDDEN, &msg).into();
            }
        };

        let mut new_headers = HeaderMap::new();
        for (name, value) in &substituted.headers {
            if let (Ok(hdr_name), Ok(hdr_val)) = (
                HeaderName::from_bytes(name.as_bytes()),
                HeaderValue::from_str(value),
            ) {
                new_headers.append(hdr_name, hdr_val);
            } else {
                let msg = "invalid header generated during request processing".to_owned();
                self.record_and_publish(AuditEvent {
                    id: request_id,
                    ts_ms,
                    method,
                    host: audit_host,
                    path: audit_path,
                    action: effective_action,
                    rule_id: effective_rule_id,
                    ghost_placeholders: placeholders,
                    status_code: Some(StatusCode::FORBIDDEN.as_u16()),
                    escalation_id,
                    escalation_status,
                    latency_ms: Some(elapsed_ms(started_at)),
                    error: Some(msg.clone()),
                    lease_id: active_lease_id,
                });
                return plain_error_response(StatusCode::FORBIDDEN, &msg).into();
            }
        }

        // Defense in depth: an operator edit during Freeze-and-Escalate could re-add the lease
        // header or proxy credentials; neither may be forwarded upstream regardless of where
        // it came from.
        new_headers.remove(LEASE_HEADER);
        new_headers.remove(header::PROXY_AUTHORIZATION);

        if let Some(metered_host) = metered_host.as_deref() {
            new_headers.insert(
                header::ACCEPT_ENCODING,
                HeaderValue::from_static("identity"),
            );
            if metered_host == "api.openai.com"
                && method == "POST"
                && parts.uri.path().trim_end_matches('/') == "/v1/chat/completions"
                && authorized_leases
                    .as_ref()
                    .is_some_and(|grants| grants.limited)
                && let Some(body) = enable_openai_stream_usage(&substituted.body)
            {
                substituted.body = body;
            }
        }

        // Recompute Content-Length cleanly since we buffered/possibly modified the body.
        // Note: `GhostEngine::substitute_request` already enforces `Accept-Encoding: identity`
        // whenever secrets are injected.
        new_headers.remove(header::TRANSFER_ENCODING);
        let had_content_length = new_headers.remove(header::CONTENT_LENGTH).is_some();
        if (!substituted.body.is_empty() || had_content_length)
            && let Ok(len_val) = HeaderValue::from_str(&substituted.body.len().to_string())
        {
            new_headers.insert(header::CONTENT_LENGTH, len_val);
        }

        // Also substitute allowed HYP_GHOST_* placeholders inside PathAndQuery (e.g.
        // `?key=HYP_GHOST_GEMINI_API_KEY`), with strict `http::uri::PathAndQuery` re-validation.
        let mut all_injected = substituted.injected;
        if let Some(orig_pq) = parts.uri.path_and_query().map(|pq| pq.as_str().to_owned()) {
            let substitution = match &push_scope {
                Some(scope) => ghost.substitute_push_path_and_query(&orig_pq, vault, scope),
                None => {
                    ghost.substitute_path_and_query(&orig_pq, &host, is_https, vault, secret_scopes)
                }
            };
            match substitution {
                Ok((new_pq, uri_injected)) if !uri_injected.is_empty() => {
                    let parsed_pq = match new_pq.parse::<http::uri::PathAndQuery>() {
                        Ok(pq) => pq,
                        Err(_) => {
                            let msg = "ghost URI substitution produced an invalid PathAndQuery"
                                .to_owned();
                            self.record_and_publish(AuditEvent {
                                id: request_id,
                                ts_ms,
                                method,
                                host: audit_host,
                                path: audit_path,
                                action: effective_action,
                                rule_id: effective_rule_id,
                                ghost_placeholders: placeholders,
                                status_code: Some(StatusCode::BAD_REQUEST.as_u16()),
                                escalation_id,
                                escalation_status,
                                latency_ms: Some(elapsed_ms(started_at)),
                                error: Some(msg.clone()),
                                lease_id: active_lease_id,
                            });
                            return plain_error_response(StatusCode::BAD_REQUEST, &msg).into();
                        }
                    };
                    let mut uri_parts = parts.uri.into_parts();
                    uri_parts.path_and_query = Some(parsed_pq);
                    match http::Uri::from_parts(uri_parts) {
                        Ok(rebuilt) => parts.uri = rebuilt,
                        Err(_) => {
                            let msg =
                                "failed to rebuild request URI after ghost substitution".to_owned();
                            self.record_and_publish(AuditEvent {
                                id: request_id,
                                ts_ms,
                                method,
                                host: audit_host,
                                path: audit_path,
                                action: effective_action,
                                rule_id: effective_rule_id,
                                ghost_placeholders: placeholders,
                                status_code: Some(StatusCode::BAD_REQUEST.as_u16()),
                                escalation_id,
                                escalation_status,
                                latency_ms: Some(elapsed_ms(started_at)),
                                error: Some(msg.clone()),
                                lease_id: active_lease_id,
                            });
                            return plain_error_response(StatusCode::BAD_REQUEST, &msg).into();
                        }
                    }
                    // Force `Accept-Encoding: identity` whenever URI secrets are injected too.
                    new_headers.remove(header::ACCEPT_ENCODING);
                    new_headers.insert(
                        header::ACCEPT_ENCODING,
                        HeaderValue::from_static("identity"),
                    );
                    all_injected.extend(uri_injected);
                }
                Ok(_) => {}
                Err(err) => {
                    let msg = format!("ghost URI substitution failed closed: {err}");
                    self.record_and_publish(AuditEvent {
                        id: request_id,
                        ts_ms,
                        method,
                        host: audit_host,
                        path: audit_path,
                        action: effective_action,
                        rule_id: effective_rule_id,
                        ghost_placeholders: placeholders,
                        status_code: Some(StatusCode::FORBIDDEN.as_u16()),
                        escalation_id,
                        escalation_status,
                        latency_ms: Some(elapsed_ms(started_at)),
                        error: Some(msg.clone()),
                        lease_id: active_lease_id,
                    });
                    return plain_error_response(StatusCode::FORBIDDEN, &msg).into();
                }
            }
        }

        if let (Some(brokered), Some(broker)) = (aws_brokered.as_deref(), self.shared.aws_broker())
        {
            // Ghost substitution must not have rewritten a ghost-signed AWS request; the
            // broker owns its credentials end to end.
            let placeholder = broker.placeholder();
            let final_mentions_placeholder = placeholders.iter().any(|p| p == placeholder)
                || substituted
                    .headers
                    .iter()
                    .any(|(k, v)| k.contains(placeholder) || v.contains(placeholder))
                || parts
                    .uri
                    .path_and_query()
                    .is_some_and(|pq| pq.as_str().contains(placeholder))
                || substituted
                    .body
                    .windows(placeholder.len().max(1))
                    .any(|w| w == placeholder.as_bytes());
            let resigned = if final_mentions_placeholder {
                Err(
                    "AWS broker failed closed: the AWS credential placeholder may not be sent"
                        .to_owned(),
                )
            } else if all_injected.is_empty() {
                broker
                    .resign(
                        brokered,
                        self.shared.vault.as_ref(),
                        &method,
                        &mut parts.uri,
                        &mut new_headers,
                        &substituted.body,
                    )
                    .map_err(|err| format!("AWS broker failed closed: {err}"))
            } else {
                Err(
                    "AWS broker failed closed: Ghost placeholders inside a SigV4 request"
                        .to_owned(),
                )
            };
            match resigned {
                Ok(real) => all_injected.extend(real),
                Err(msg) => {
                    self.record_and_publish(AuditEvent {
                        id: request_id,
                        ts_ms,
                        method,
                        host: audit_host,
                        path: audit_path,
                        action: PolicyAction::Deny,
                        rule_id: Some(crate::aws_broker::AWS_BROKER_RULE_ID.to_owned()),
                        ghost_placeholders: placeholders,
                        status_code: Some(StatusCode::FORBIDDEN.as_u16()),
                        escalation_id,
                        escalation_status,
                        latency_ms: Some(elapsed_ms(started_at)),
                        error: Some(msg.clone()),
                        lease_id: active_lease_id,
                    });
                    return plain_error_response(StatusCode::FORBIDDEN, &msg).into();
                }
            }
        }

        let mut injected_placeholders: Vec<String> =
            all_injected.iter().map(|i| i.placeholder.clone()).collect();
        injected_placeholders.sort();
        injected_placeholders.dedup();
        let aws_was_brokered = aws_brokered.is_some();

        if is_websocket && !all_injected.is_empty() {
            parts
                .extensions
                .insert(Arc::new(StreamScrubber::new(&all_injected)));
        }

        // CRITICAL BUDGET INVARIANT: a capped lease admits a metered request only after a
        // hold for its worst-case cost is in the ledger. This is the last local veto, so a
        // hold exists only for requests that are actually forwarded.
        let mut account = None;
        if let (Some(metered_host), Some(grants)) = (metered_host.as_deref(), &authorized_leases) {
            let gate = self.shared.lease_gate();
            let reserved = if grants.limited {
                gate.reserve(
                    &grants.ids,
                    (metered_host, &method, parts.uri.path()),
                    &substituted.body,
                    current_time_ms(),
                )
            } else {
                Ok(None)
            };
            let reserved = match reserved {
                Ok(reserved) => reserved,
                Err(mut rejection) => {
                    if let Some(detail) = rejection.detail.take() {
                        let scrubber = self.shared.load_approval_scrubber().await;
                        rejection.detail = Some(scrub_preview_text(scrubber.as_ref(), &detail));
                    }
                    self.record_and_publish(AuditEvent {
                        id: request_id,
                        ts_ms,
                        method,
                        host: audit_host,
                        path: audit_path,
                        action: PolicyAction::Deny,
                        rule_id: Some(LEASE_AUDIT_RULE_ID.to_owned()),
                        ghost_placeholders: placeholders,
                        status_code: Some(rejection.status().as_u16()),
                        escalation_id,
                        escalation_status,
                        latency_ms: Some(elapsed_ms(started_at)),
                        error: Some(rejection.audit_message()),
                        lease_id: rejection.lease_id.clone(),
                    });
                    return lease_denied_response(&rejection).into();
                }
            };
            let reserved = reserved.map(|(reserved, rewritten)| {
                if let Some(body) = rewritten {
                    new_headers.insert(header::CONTENT_LENGTH, HeaderValue::from(body.len()));
                    substituted.body = body;
                }
                reserved
            });
            account = Some(LeaseAccount::new(
                gate.clone(),
                Arc::clone(&self.shared.coordinator),
                grants.ids.clone(),
                reserved,
                &request_id,
                ts_ms,
                (&method, &audit_host, &audit_path),
            ));
        }

        self.set_in_flight(InFlightRequest {
            request_id,
            started_at,
            ts_ms,
            method,
            host: audit_host,
            path: audit_path,
            action: effective_action,
            rule_id: effective_rule_id,
            ghost_placeholders: if push_frozen {
                placeholders
            } else {
                injected_placeholders
            },
            escalation_id,
            escalation_status,
            lease_id: active_lease_id,
            injected: all_injected,
            metered_host,
            account,
            aws_brokered: aws_was_brokered,
        });

        parts.headers = new_headers;
        let outbound_req = Request::from_parts(parts, Body::from(substituted.body));
        outbound_req.into()
    }

    /// Processes an inbound HTTP response (compression guard, header scrubbing,
    /// streaming or fixed-length secret redaction, and audit logging).
    pub async fn process_response(&mut self, res: Response<Body>) -> Response<Body> {
        self.process_response_inner(res, false).await
    }

    /// Answers a request whose upstream exchange failed. A connect error means the
    /// provider never saw it, so its hold is released; any other failure is charged.
    pub async fn process_upstream_error(&mut self, connect: bool, msg: &str) -> Response<Body> {
        self.finish_upstream_error(connect, msg, StatusCode::BAD_GATEWAY)
            .await
    }

    async fn finish_upstream_error(
        &mut self,
        connect: bool,
        msg: &str,
        status: StatusCode,
    ) -> Response<Body> {
        if let Some(mut in_flight) = self.take_in_flight() {
            if let Some(account) = in_flight.account.take()
                && let Some(write) = account.close(None, false, connect)
            {
                // A failed write is logged by the gate and the hold stays in place.
                let _ = write.await;
            }
            if status == StatusCode::FORBIDDEN {
                in_flight.action = PolicyAction::Deny;
                in_flight.rule_id = Some("self-target".to_owned());
                in_flight.path.clear();
            }
            self.record_and_publish(in_flight.into_audit(status, Some(msg.to_owned())));
        }

        plain_error_response(status, msg)
    }

    async fn process_response_inner(
        &mut self,
        res: Response<Body>,
        websocket_rejection: bool,
    ) -> Response<Body> {
        let Some(in_flight) = self.take_in_flight() else {
            return res;
        };
        let clamped = in_flight
            .account
            .as_ref()
            .and_then(LeaseAccount::output_limit);
        let mut response = self
            .finish_response(in_flight, res, websocket_rejection)
            .await;
        if let Some(limit) = clamped {
            response
                .headers_mut()
                .insert(OUTPUT_CLAMPED_HEADER, HeaderValue::from(limit));
        }
        response
    }

    async fn finish_response(
        &self,
        mut in_flight: InFlightRequest,
        res: Response<Body>,
        websocket_rejection: bool,
    ) -> Response<Body> {
        let res = if in_flight.aws_brokered && !res.status().is_success() {
            let max = self.shared.policy.defaults().max_response_body_bytes;
            let secrets: Vec<&str> = in_flight
                .injected
                .iter()
                .map(|i| i.secret.expose())
                .collect();
            crate::aws_broker::sanitize_aws_error_response(res, max, &secrets).await
        } else {
            res
        };

        let status_code = res.status().as_u16();
        let max_response_body_bytes = self.shared.policy.defaults().max_response_body_bytes;
        let inspector = in_flight
            .metered_host
            .as_deref()
            .zip(
                res.headers()
                    .get(header::CONTENT_TYPE)
                    .and_then(|value| value.to_str().ok()),
            )
            .and_then(|(host, content_type)| {
                LlmUsageInspector::new(host, content_type, max_response_body_bytes)
            });
        // Every account gets a meter, even for an unreadable content type: it decides
        // between charging and releasing the hold, and charges if dropped early.
        let mut meter = in_flight
            .account
            .take()
            .map(|account| ResponseMeter::new(inspector, account, res.status()));
        let has_injected = !in_flight.injected.is_empty();
        if !has_injected && meter.is_none() {
            self.record_and_publish(in_flight.into_audit(res.status(), None));
            return res;
        }

        let is_streaming = !websocket_rejection && is_streaming_response(res.headers());
        let (mut parts, body) = res.into_parts();
        let resp_headers_vec = headers_to_vec(&parts.headers);

        // CRITICAL COMPRESSION GUARD: If upstream ignored `Accept-Encoding: identity`:
        // - For single `gzip` or `deflate` encoding, attempt a bounded decompression + scrub
        //   fallback (16 MiB cap, 20x max expansion ratio) and strip Content-Encoding/Length.
        // - For any other encoding (`br`, `zstd`, stacked encodings) or decompression/cap
        //   error, fail closed with `502 Bad Gateway`.
        let fallback_compression = detect_supported_compression(&resp_headers_vec);
        if let Err(err) = validate_response_encoding(&resp_headers_vec, true) {
            if let Some(kind) = fallback_compression {
                let max_compressed = self.shared.policy.defaults().max_response_body_bytes;
                let compressed = match read_body_bounded(body, max_compressed).await {
                    Ok(bytes) => bytes,
                    Err(read_err) => {
                        let msg =
                            format!("failed to read compressed upstream response: {read_err:?}");
                        warn!(host = %in_flight.host, path = %in_flight.path, "{msg}");
                        self.record_and_publish(AuditEvent {
                            id: in_flight.request_id,
                            ts_ms: in_flight.ts_ms,
                            method: in_flight.method,
                            host: in_flight.host,
                            path: in_flight.path,
                            action: in_flight.action,
                            rule_id: in_flight.rule_id,
                            ghost_placeholders: in_flight.ghost_placeholders,
                            status_code: Some(StatusCode::BAD_GATEWAY.as_u16()),
                            escalation_id: in_flight.escalation_id,
                            escalation_status: in_flight.escalation_status,
                            latency_ms: Some(elapsed_ms(in_flight.started_at)),
                            error: Some(msg.clone()),
                            lease_id: in_flight.lease_id,
                        });
                        return plain_error_response(StatusCode::BAD_GATEWAY, &msg);
                    }
                };
                let decompressed = match decompress_bounded(&compressed, kind) {
                    Ok(bytes) => bytes,
                    Err(msg) => {
                        warn!(host = %in_flight.host, path = %in_flight.path, "{msg}");
                        self.record_and_publish(AuditEvent {
                            id: in_flight.request_id,
                            ts_ms: in_flight.ts_ms,
                            method: in_flight.method,
                            host: in_flight.host,
                            path: in_flight.path,
                            action: in_flight.action,
                            rule_id: in_flight.rule_id,
                            ghost_placeholders: in_flight.ghost_placeholders,
                            status_code: Some(StatusCode::BAD_GATEWAY.as_u16()),
                            escalation_id: in_flight.escalation_id,
                            escalation_status: in_flight.escalation_status,
                            latency_ms: Some(elapsed_ms(in_flight.started_at)),
                            error: Some(msg.clone()),
                            lease_id: in_flight.lease_id,
                        });
                        return plain_error_response(StatusCode::BAD_GATEWAY, &msg);
                    }
                };

                if let Some(meter) = meter.take()
                    && meter.record(&decompressed).await.is_err()
                {
                    return self.accounting_error(in_flight);
                }

                // The body is now plain bytes, so drop the encoding headers before redaction
                // (which otherwise rejects any compressed Content-Encoding).
                let decoded_headers: Vec<(String, String)> = resp_headers_vec
                    .iter()
                    .filter(|(name, _)| {
                        !name.eq_ignore_ascii_case("content-encoding")
                            && !name.eq_ignore_ascii_case("content-length")
                    })
                    .cloned()
                    .collect();
                let decoded_limit = if websocket_rejection {
                    max_compressed
                } else {
                    MAX_FALLBACK_DECOMPRESSED_BYTES
                };
                let redacted = match self.shared.ghost.redact_response(
                    &decoded_headers,
                    &decompressed,
                    &in_flight.injected,
                    decoded_limit,
                ) {
                    Ok(redacted) => redacted,
                    Err(red_err) => {
                        let msg = format!("compressed response redaction failed closed: {red_err}");
                        self.record_and_publish(AuditEvent {
                            id: in_flight.request_id,
                            ts_ms: in_flight.ts_ms,
                            method: in_flight.method,
                            host: in_flight.host,
                            path: in_flight.path,
                            action: in_flight.action,
                            rule_id: in_flight.rule_id,
                            ghost_placeholders: in_flight.ghost_placeholders,
                            status_code: Some(StatusCode::BAD_GATEWAY.as_u16()),
                            escalation_id: in_flight.escalation_id,
                            escalation_status: in_flight.escalation_status,
                            latency_ms: Some(elapsed_ms(in_flight.started_at)),
                            error: Some(msg.clone()),
                            lease_id: in_flight.lease_id,
                        });
                        return plain_error_response(StatusCode::BAD_GATEWAY, &msg);
                    }
                };

                let mut new_headers = rebuild_headers(&redacted.headers);
                new_headers.remove(header::CONTENT_ENCODING);
                new_headers.remove(header::CONTENT_LENGTH);
                new_headers.remove(header::TRANSFER_ENCODING);
                if let Ok(len_val) = HeaderValue::from_str(&redacted.body.len().to_string()) {
                    new_headers.insert(header::CONTENT_LENGTH, len_val);
                }
                parts.headers = new_headers;

                self.record_and_publish(AuditEvent {
                    id: in_flight.request_id,
                    ts_ms: in_flight.ts_ms,
                    method: in_flight.method,
                    host: in_flight.host,
                    path: in_flight.path,
                    action: in_flight.action,
                    rule_id: in_flight.rule_id,
                    ghost_placeholders: in_flight.ghost_placeholders,
                    status_code: Some(status_code),
                    escalation_id: in_flight.escalation_id,
                    escalation_status: in_flight.escalation_status,
                    latency_ms: Some(elapsed_ms(in_flight.started_at)),
                    error: None,
                    lease_id: in_flight.lease_id,
                });
                return Response::from_parts(parts, Body::from(Bytes::from(redacted.body)));
            }

            // Fixed message: never echo the upstream Content-Encoding value anywhere.
            drop(err);
            let msg = "upstream response used an unsupported Content-Encoding; blocked".to_owned();
            warn!(host = %in_flight.host, path = %in_flight.path, "{msg}");
            self.record_and_publish(AuditEvent {
                id: in_flight.request_id,
                ts_ms: in_flight.ts_ms,
                method: in_flight.method,
                host: in_flight.host,
                path: in_flight.path,
                action: in_flight.action,
                rule_id: in_flight.rule_id,
                ghost_placeholders: in_flight.ghost_placeholders,
                status_code: Some(StatusCode::BAD_GATEWAY.as_u16()),
                escalation_id: in_flight.escalation_id,
                escalation_status: in_flight.escalation_status,
                latency_ms: Some(elapsed_ms(in_flight.started_at)),
                error: Some(msg.clone()),
                lease_id: in_flight.lease_id,
            });
            return plain_error_response(StatusCode::BAD_GATEWAY, &msg);
        }

        if !has_injected {
            let body = match meter {
                Some(meter) => meter.wrap(body),
                None => body,
            };
            self.record_and_publish(in_flight.into_audit(parts.status, None));
            return Response::from_parts(parts, body);
        }

        if is_streaming {
            // Scrub response headers using the same rules, then wrap the body in a
            // rolling sliding-window streaming redactor without buffering the full stream.
            let scrubbed_headers = match self.shared.ghost.redact_response(
                &resp_headers_vec,
                &[],
                &in_flight.injected,
                self.shared.policy.defaults().max_response_body_bytes,
            ) {
                Ok(redacted) => redacted.headers,
                Err(err) => {
                    let msg = format!("response header redaction failed closed: {err}");
                    self.record_and_publish(AuditEvent {
                        id: in_flight.request_id,
                        ts_ms: in_flight.ts_ms,
                        method: in_flight.method,
                        host: in_flight.host,
                        path: in_flight.path,
                        action: in_flight.action,
                        rule_id: in_flight.rule_id,
                        ghost_placeholders: in_flight.ghost_placeholders,
                        status_code: Some(StatusCode::BAD_GATEWAY.as_u16()),
                        escalation_id: in_flight.escalation_id,
                        escalation_status: in_flight.escalation_status,
                        latency_ms: Some(elapsed_ms(in_flight.started_at)),
                        error: Some(msg.clone()),
                        lease_id: in_flight.lease_id,
                    });
                    return plain_error_response(StatusCode::BAD_GATEWAY, &msg);
                }
            };

            let mut new_headers = rebuild_headers(&scrubbed_headers);
            // Redaction can alter byte length, so never send a stale Content-Length on streams.
            new_headers.remove(header::CONTENT_LENGTH);
            parts.headers = new_headers;

            let body = match meter {
                Some(meter) => meter.wrap(body),
                None => body,
            };
            let streaming_body = StreamingRedactorBody::new(body, in_flight.injected);

            self.record_and_publish(AuditEvent {
                id: in_flight.request_id,
                ts_ms: in_flight.ts_ms,
                method: in_flight.method,
                host: in_flight.host,
                path: in_flight.path,
                action: in_flight.action,
                rule_id: in_flight.rule_id,
                ghost_placeholders: in_flight.ghost_placeholders,
                status_code: Some(status_code),
                escalation_id: in_flight.escalation_id,
                escalation_status: in_flight.escalation_status,
                latency_ms: Some(elapsed_ms(in_flight.started_at)),
                error: None,
                lease_id: in_flight.lease_id,
            });

            return Response::from_parts(parts, Body::from(BoxBody::new(streaming_body)));
        }

        // Fixed-length non-streaming response: buffer up to `max_response_body_bytes` and redact.
        let body_bytes = match read_body_bounded(body, max_response_body_bytes).await {
            Ok(bytes) => bytes,
            Err(BodyReadError::TooLarge { max }) => {
                let msg = format!(
                    "response body exceeds maximum allowed {max} bytes for secret scrubbing"
                );
                self.record_and_publish(AuditEvent {
                    id: in_flight.request_id,
                    ts_ms: in_flight.ts_ms,
                    method: in_flight.method,
                    host: in_flight.host,
                    path: in_flight.path,
                    action: in_flight.action,
                    rule_id: in_flight.rule_id,
                    ghost_placeholders: in_flight.ghost_placeholders,
                    status_code: Some(StatusCode::BAD_GATEWAY.as_u16()),
                    escalation_id: in_flight.escalation_id,
                    escalation_status: in_flight.escalation_status,
                    latency_ms: Some(elapsed_ms(in_flight.started_at)),
                    error: Some(msg.clone()),
                    lease_id: in_flight.lease_id,
                });
                return plain_error_response(StatusCode::BAD_GATEWAY, &msg);
            }
            Err(BodyReadError::Stream(err)) => {
                let msg = format!("failed to read upstream response body: {err}");
                self.record_and_publish(AuditEvent {
                    id: in_flight.request_id,
                    ts_ms: in_flight.ts_ms,
                    method: in_flight.method,
                    host: in_flight.host,
                    path: in_flight.path,
                    action: in_flight.action,
                    rule_id: in_flight.rule_id,
                    ghost_placeholders: in_flight.ghost_placeholders,
                    status_code: Some(StatusCode::BAD_GATEWAY.as_u16()),
                    escalation_id: in_flight.escalation_id,
                    escalation_status: in_flight.escalation_status,
                    latency_ms: Some(elapsed_ms(in_flight.started_at)),
                    error: Some(msg.clone()),
                    lease_id: in_flight.lease_id,
                });
                return plain_error_response(StatusCode::BAD_GATEWAY, &msg);
            }
        };

        if let Some(meter) = meter
            && meter.record(&body_bytes).await.is_err()
        {
            return self.accounting_error(in_flight);
        }

        let redacted = match self.shared.ghost.redact_response(
            &resp_headers_vec,
            &body_bytes,
            &in_flight.injected,
            max_response_body_bytes,
        ) {
            Ok(redacted) => redacted,
            Err(err) => {
                let msg = format!("response redaction failed closed: {err}");
                self.record_and_publish(AuditEvent {
                    id: in_flight.request_id,
                    ts_ms: in_flight.ts_ms,
                    method: in_flight.method,
                    host: in_flight.host,
                    path: in_flight.path,
                    action: in_flight.action,
                    rule_id: in_flight.rule_id,
                    ghost_placeholders: in_flight.ghost_placeholders,
                    status_code: Some(StatusCode::BAD_GATEWAY.as_u16()),
                    escalation_id: in_flight.escalation_id,
                    escalation_status: in_flight.escalation_status,
                    latency_ms: Some(elapsed_ms(in_flight.started_at)),
                    error: Some(msg.clone()),
                    lease_id: in_flight.lease_id,
                });
                return plain_error_response(StatusCode::BAD_GATEWAY, &msg);
            }
        };

        let mut new_headers = rebuild_headers(&redacted.headers);
        new_headers.remove(header::TRANSFER_ENCODING);
        if let Ok(len_val) = HeaderValue::from_str(&redacted.body.len().to_string()) {
            new_headers.insert(header::CONTENT_LENGTH, len_val);
        }
        parts.headers = new_headers;

        self.record_and_publish(AuditEvent {
            id: in_flight.request_id,
            ts_ms: in_flight.ts_ms,
            method: in_flight.method,
            host: in_flight.host,
            path: in_flight.path,
            action: in_flight.action,
            rule_id: in_flight.rule_id,
            ghost_placeholders: in_flight.ghost_placeholders,
            status_code: Some(status_code),
            escalation_id: in_flight.escalation_id,
            escalation_status: in_flight.escalation_status,
            latency_ms: Some(elapsed_ms(in_flight.started_at)),
            error: None,
            lease_id: in_flight.lease_id,
        });

        Response::from_parts(parts, Body::from(redacted.body))
    }

    fn accounting_error(&self, in_flight: InFlightRequest) -> Response<Body> {
        let status = StatusCode::BAD_GATEWAY;
        let message = "lease usage could not be recorded";
        self.record_and_publish(in_flight.into_audit(status, Some(message.to_owned())));
        plain_error_response(status, message)
    }
}

struct StreamingRedactorState<B> {
    inner: Pin<Box<B>>,
    scrubber: Option<StreamScrubber>,
    pending_trailers: Option<Frame<Bytes>>,
    finished: bool,
}

/// Rolling sliding-window streaming response body redactor.
///
/// Delegates chunk-boundary secret scrubbing to `hyperion_core::StreamScrubber`,
/// holding back only `max_pattern_len - 1` trailing bytes across chunk boundaries
/// while flushing data incrementally and zeroizing secret state on drop.
pub struct StreamingRedactorBody<B = Body> {
    state: Mutex<StreamingRedactorState<B>>,
}

impl<B> StreamingRedactorBody<B> {
    pub fn new(inner: B, injected: Vec<InjectedSecret>) -> Self {
        Self {
            state: Mutex::new(StreamingRedactorState {
                inner: Box::pin(inner),
                scrubber: Some(StreamScrubber::new(&injected)),
                pending_trailers: None,
                finished: false,
            }),
        }
    }
}

impl<B> HttpBody for StreamingRedactorBody<B>
where
    B: HttpBody<Data = Bytes> + Send + 'static,
{
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let Ok(state) = self.state.get_mut() else {
            return Poll::Ready(None);
        };

        if let Some(trailers) = state.pending_trailers.take() {
            return Poll::Ready(Some(Ok(trailers)));
        }

        if state.finished {
            return Poll::Ready(None);
        }

        loop {
            match state.inner.as_mut().poll_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Err(err))) => {
                    state.finished = true;
                    state.scrubber = None;
                    return Poll::Ready(Some(Err(err)));
                }
                Poll::Ready(Some(Ok(frame))) => {
                    if frame.is_data() {
                        let Ok(data) = frame.into_data() else {
                            continue;
                        };
                        if data.is_empty() {
                            continue;
                        }
                        if let Some(scrubber) = state.scrubber.as_mut() {
                            let out = scrubber.push_chunk(&data);
                            if !out.is_empty() {
                                return Poll::Ready(Some(Ok(Frame::data(Bytes::from(out)))));
                            }
                        } else {
                            return Poll::Ready(Some(Ok(Frame::data(data))));
                        }
                    } else if let Some(scrubber) = state.scrubber.take() {
                        // Trailers are not scrubbed and can echo credentials, so drop them
                        // whenever secrets were injected into this request.
                        drop(frame);
                        let tail = scrubber.finish();
                        if !tail.is_empty() {
                            return Poll::Ready(Some(Ok(Frame::data(Bytes::from(tail)))));
                        }
                        continue;
                    } else {
                        return Poll::Ready(Some(Ok(frame)));
                    }
                }
                Poll::Ready(None) => {
                    state.finished = true;
                    if let Some(scrubber) = state.scrubber.take() {
                        let tail = scrubber.finish();
                        if !tail.is_empty() {
                            return Poll::Ready(Some(Ok(Frame::data(Bytes::from(tail)))));
                        }
                    }
                    return Poll::Ready(None);
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.state
            .lock()
            .map(|s| s.finished && s.scrubber.is_none() && s.pending_trailers.is_none())
            .unwrap_or(true)
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::default()
    }
}

/// Configuration for running the full Hyperion daemon (proxy + control plane + optional relay).
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub proxy_addr: SocketAddr,
    pub control_addr: SocketAddr,
    pub relay_addr: Option<SocketAddr>,
    pub ca_cache_size: u64,
}

/// Starts the Hudsucker MITM proxy on an already-bound `TcpListener` using the default
/// webpki root certificate store for upstream HTTPS connections.
pub async fn start_proxy<F>(
    listener: TcpListener,
    ca: &LocalCa,
    cache_size: u64,
    handler: HyperionProxyHandler,
    shutdown: F,
) -> Result<(), ProxyError>
where
    F: Future<Output = ()> + Send + 'static,
{
    start_proxy_with_tls_config(listener, ca, cache_size, handler, None, shutdown).await
}

/// Starts the Hudsucker MITM proxy on an already-bound `TcpListener` with an optional
/// custom upstream `rustls::ClientConfig`. When `upstream_tls_config` is `None`, the
/// default webpki root store is used.
pub async fn start_proxy_with_tls_config<F>(
    listener: TcpListener,
    ca: &LocalCa,
    cache_size: u64,
    handler: HyperionProxyHandler,
    upstream_tls_config: Option<Arc<hudsucker::rustls::ClientConfig>>,
    shutdown: F,
) -> Result<(), ProxyError>
where
    F: Future<Output = ()> + Send + 'static,
{
    use hyper_rustls::ConfigBuilderExt;
    let tls_config = match upstream_tls_config {
        Some(config) => (*config).clone(),
        None => hudsucker::rustls::ClientConfig::builder_with_provider(
            aws_lc_rs::default_provider().into(),
        )
        .with_safe_default_protocol_versions()
        .map_err(|err| ProxyError::ProxyServer(err.to_string()))?
        .with_webpki_roots()
        .with_no_client_auth(),
    };
    let connector = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(tls_config.clone())
        .https_or_http()
        .enable_http1();

    let handler = handler.with_own_listeners([listener.local_addr()?]);
    let listeners = handler.own_listeners.clone();
    let gateway = handler.shared.is_gateway();
    let http = tower::service_fn(move |uri| {
        let listeners = listeners.clone();
        async move { listeners.connect(uri, gateway).await }
    });
    let websocket_connector = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(tls_config)
        .https_or_http()
        .enable_http1()
        .wrap_connector(http.clone());
    start_proxy_with_connectors(
        listener,
        ca,
        cache_size,
        handler,
        connector.enable_http2().wrap_connector(http),
        Some(websocket_connector),
        shutdown,
    )
    .await
}

/// Starts the Hudsucker MITM proxy on an already-bound `TcpListener` with a caller-supplied
/// upstream connector (for example, one with a custom DNS resolver or TLS roots).
/// Since its resolution cannot be checked at dial time, daemon ports are reserved
/// for all destinations in this mode. The built-in connectors check address and port.
pub async fn start_proxy_with_connector<C, F>(
    listener: TcpListener,
    ca: &LocalCa,
    cache_size: u64,
    handler: HyperionProxyHandler,
    connector: C,
    shutdown: F,
) -> Result<(), ProxyError>
where
    C: hudsucker::hyper_util::client::legacy::connect::Connect + Clone + Send + Sync + 'static,
    F: Future<Output = ()> + Send + 'static,
{
    let mut handler = handler.with_own_listeners([listener.local_addr()?]);
    handler.own_listeners.opaque_connector = true;
    start_proxy_with_connectors(listener, ca, cache_size, handler, connector, None, shutdown).await
}

async fn start_proxy_with_connectors<C, F>(
    listener: TcpListener,
    ca: &LocalCa,
    cache_size: u64,
    handler: HyperionProxyHandler,
    connector: C,
    websocket_connector: Option<C>,
    shutdown: F,
) -> Result<(), ProxyError>
where
    C: hudsucker::hyper_util::client::legacy::connect::Connect + Clone + Send + Sync + 'static,
    F: Future<Output = ()> + Send + 'static,
{
    let authority = ca.build_authority(cache_size)?;
    let websocket_handler = GhostWebSocketHandler {
        scrubber: None,
        max_request_body_bytes: handler.shared.policy.defaults().max_request_body_bytes,
        max_response_body_bytes: handler.shared.policy.defaults().max_response_body_bytes,
    };
    let builder = Proxy::builder()
        .with_listener(listener)
        .with_ca(authority)
        .with_http_connector(connector)
        .with_http_handler(handler)
        .with_websocket_handler(websocket_handler);
    let builder = match websocket_connector {
        Some(connector) => builder.with_websocket_connector(connector),
        None => builder,
    };
    let proxy = builder
        .with_graceful_shutdown(shutdown)
        .build()
        .map_err(|err| ProxyError::ProxyServer(err.to_string()))?;

    proxy
        .start()
        .await
        .map_err(|err| ProxyError::ProxyServer(err.to_string()))
}

/// High-level daemon orchestrating the MITM proxy, localhost control plane,
/// and optional public relay control plane.
pub struct HyperionDaemon {
    ca: LocalCa,
    shared: Arc<ProxyShared>,
    config: DaemonConfig,
    static_fallback: Option<Router>,
    upstream_tls_config: Option<Arc<hudsucker::rustls::ClientConfig>>,
    public_base_url: Option<String>,
}

impl HyperionDaemon {
    pub fn new(
        ca: LocalCa,
        shared: Arc<ProxyShared>,
        config: DaemonConfig,
        static_fallback: Option<Router>,
    ) -> Self {
        Self {
            ca,
            shared,
            config,
            static_fallback,
            upstream_tls_config: None,
            public_base_url: None,
        }
    }

    /// Configures a custom upstream `rustls::ClientConfig` (for example, trusting a
    /// local test root CA). When unset, the default webpki root store is used.
    pub fn with_upstream_tls_config(
        mut self,
        tls_config: Arc<hudsucker::rustls::ClientConfig>,
    ) -> Self {
        self.upstream_tls_config = Some(tls_config);
        self
    }

    /// Configures the public base URL used to construct approval links in outbound
    /// escalation notifications. Slack and signed webhooks fall back to the control address.
    pub fn with_public_base_url(mut self, public_base_url: impl Into<String>) -> Self {
        self.public_base_url = Some(public_base_url.into());
        self
    }

    pub fn ca(&self) -> &LocalCa {
        &self.ca
    }

    pub fn shared(&self) -> &Arc<ProxyShared> {
        &self.shared
    }

    /// Runs the proxy, local control server, and optional relay server until `shutdown` resolves.
    pub async fn run<F>(self, shutdown: F) -> Result<(), ProxyError>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let proxy_listener = TcpListener::bind(self.config.proxy_addr).await?;
        let control_listener = TcpListener::bind(self.config.control_addr).await?;
        let relay_listener = match self.config.relay_addr {
            Some(addr) => Some(TcpListener::bind(addr).await?),
            None => None,
        };

        self.run_with_listeners(proxy_listener, control_listener, relay_listener, shutdown)
            .await
    }

    /// Runs the daemon on pre-bound TCP listeners until `shutdown` resolves.
    pub async fn run_with_listeners<F>(
        self,
        proxy_listener: TcpListener,
        control_listener: TcpListener,
        relay_listener: Option<TcpListener>,
        shutdown: F,
    ) -> Result<(), ProxyError>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        // Fail closed: a configured webhook without its vault-held signing secret refuses to
        // start rather than send unsigned notifications.
        let notifier = match self.shared.policy.notifications() {
            Some(cfg) if cfg.has_any_sink() => {
                let local_base_url = control_listener
                    .local_addr()
                    .ok()
                    .map(|addr| format!("http://{addr}"));
                let signing_secret = cfg
                    .webhook_url
                    .as_ref()
                    .and_then(|_| self.shared.vault.get(NOTIFY_SIGNING_SECRET_KEY).ok());
                Some(
                    EscalationNotifier::from_config(
                        cfg.clone(),
                        self.public_base_url,
                        signing_secret,
                    )?
                    .with_local_base_url(local_base_url),
                )
            }
            _ => None,
        };

        let (shutdown_tx, _) = tokio::sync::broadcast::channel::<()>(1);
        let mut control_rx = shutdown_tx.subscribe();
        let mut proxy_rx = shutdown_tx.subscribe();
        let relay_rx = relay_listener.as_ref().map(|_| shutdown_tx.subscribe());

        let notifier_fut = {
            let started = notifier.map(|notifier| {
                (
                    notifier,
                    Arc::clone(&self.shared.coordinator),
                    self.shared.coordinator.subscribe(),
                    shutdown_tx.subscribe(),
                )
            });
            async move {
                if let Some((notifier, coordinator, events_rx, shutdown_rx)) = started {
                    notifier.run(coordinator, events_rx, shutdown_rx).await;
                }
            }
        };

        let coordinator_for_shutdown = Arc::clone(&self.shared.coordinator);
        let shutdown_tx_trigger = shutdown_tx.clone();
        tokio::spawn(async move {
            shutdown.await;
            coordinator_for_shutdown.cancel_all_pending();
            let _ = shutdown_tx_trigger.send(());
        });

        let control_addr = control_listener.local_addr()?;
        let relay_addr = relay_listener
            .as_ref()
            .map(TcpListener::local_addr)
            .transpose()?;
        let control_state = ControlState::new(Arc::clone(&self.shared.coordinator))
            .with_allowed_port(control_addr.port());
        let local_app = local_router(control_state.clone(), self.static_fallback.clone());

        let control_fut = async move {
            axum::serve(control_listener, local_app)
                .with_graceful_shutdown(async move {
                    let _ = control_rx.recv().await;
                })
                .await
                .map_err(ProxyError::ControlServer)
        };

        let handler = HyperionProxyHandler::new(Arc::clone(&self.shared))
            .with_own_listeners(std::iter::once(control_addr).chain(relay_addr));
        let cache_size = if self.config.ca_cache_size == 0 {
            DEFAULT_CA_CACHE_SIZE
        } else {
            self.config.ca_cache_size
        };
        let proxy_fut = start_proxy_with_tls_config(
            proxy_listener,
            &self.ca,
            cache_size,
            handler,
            self.upstream_tls_config,
            async move {
                let _ = proxy_rx.recv().await;
            },
        );

        if let (Some(relay_listener), Some(mut relay_rx)) = (relay_listener, relay_rx) {
            let relay_app = relay_router(control_state, self.static_fallback);
            let relay_fut = async move {
                axum::serve(relay_listener, relay_app)
                    .with_graceful_shutdown(async move {
                        let _ = relay_rx.recv().await;
                    })
                    .await
                    .map_err(ProxyError::ControlServer)
            };

            let (proxy_res, control_res, relay_res, ()) =
                tokio::join!(proxy_fut, control_fut, relay_fut, notifier_fut);
            proxy_res?;
            control_res?;
            relay_res?;
        } else {
            let (proxy_res, control_res, ()) = tokio::join!(proxy_fut, control_fut, notifier_fut);
            proxy_res?;
            control_res?;
        }

        Ok(())
    }
}

#[derive(Debug)]
enum BodyReadError {
    TooLarge { max: usize },
    Stream(String),
}

async fn read_body_bounded(mut body: Body, max_bytes: usize) -> Result<Vec<u8>, BodyReadError> {
    let mut buf = Vec::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|err| BodyReadError::Stream(err.to_string()))?;
        if let Ok(data) = frame.into_data() {
            if buf.len().saturating_add(data.len()) > max_bytes {
                return Err(BodyReadError::TooLarge { max: max_bytes });
            }
            buf.extend_from_slice(&data);
        }
    }
    Ok(buf)
}

/// Set on a response whose request had its output limit lowered to fit a lease budget.
pub const OUTPUT_CLAMPED_HEADER: &str = "x-hyperion-output-clamped";

/// JSON body describing a lease veto (never the token itself).
fn lease_denied_response(rejection: &LeaseRejection) -> Response<Body> {
    let bytes = rejection.response_json();
    let len = bytes.len();
    let mut res = Response::new(Body::from(bytes));
    *res.status_mut() = rejection.status();
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    if let Ok(val) = HeaderValue::from_str(&len.to_string()) {
        res.headers_mut().insert(header::CONTENT_LENGTH, val);
    }
    res
}

fn plain_error_response(status: StatusCode, message: &str) -> Response<Body> {
    let bytes = message.as_bytes().to_vec();
    let len = bytes.len();
    let mut res = Response::new(Body::from(bytes));
    *res.status_mut() = status;
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    if let Ok(val) = HeaderValue::from_str(&len.to_string()) {
        res.headers_mut().insert(header::CONTENT_LENGTH, val);
    }
    res
}

fn sanitize_host_for_audit(raw_host: &str) -> String {
    match raw_host.rsplit_once('@') {
        Some((_, host_part)) => format!("<redacted>@{host_part}"),
        None => raw_host.to_owned(),
    }
}

/// Builds the audit row for a CONNECT tunnel (opened or refused). Only the target
/// authority (with any userinfo redacted) is recorded; tunnel payload bytes are never logged.
/// Audit rule id for TLS tunnels closed because the SNI disagreed with the CONNECT host.
pub const SNI_MISMATCH_RULE_ID: &str = "tls-sni-mismatch";

fn connect_audit_event(
    req: &Request<Body>,
    scrubber: Option<&StreamScrubber>,
    action: PolicyAction,
    status_code: Option<u16>,
    error: Option<String>,
    lease_id: Option<String>,
) -> AuditEvent {
    AuditEvent {
        id: generate_id("req"),
        ts_ms: current_time_ms(),
        method: http::Method::CONNECT.as_str().to_owned(),
        host: scrub_audit_host(scrubber, &extract_request_host(req.uri(), req.headers())),
        path: String::new(),
        action,
        rule_id: None,
        ghost_placeholders: Vec::new(),
        status_code,
        escalation_id: None,
        escalation_status: None,
        latency_ms: None,
        error,
        lease_id,
    }
}

fn extract_request_host(uri: &http::Uri, headers: &HeaderMap) -> String {
    if let Some(authority) = uri.authority() {
        return authority.as_str().to_owned();
    }
    headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .unwrap_or_default()
        .to_owned()
}

fn extract_request_scheme_and_port(uri: &http::Uri, host: &str) -> (Option<String>, Option<u16>) {
    let scheme = uri.scheme_str().map(|s| s.to_ascii_lowercase());
    let uri_port = uri.port_u16();
    let host_port = match extract_port_from_host(host) {
        Ok(p) => p,
        Err(()) => {
            // Malformed or out-of-range explicit port in Host/authority: emit port 0 so
            // lease evaluation fails closed instead of falling back to the scheme default.
            return (scheme, Some(0));
        }
    };
    if let (Some(up), Some(hp)) = (uri_port, host_port)
        && up != hp
    {
        return (scheme, Some(0));
    }
    let explicit_port = uri_port.or(host_port);
    let port = explicit_port.or(match scheme.as_deref() {
        Some("https") => Some(443),
        Some("http") => Some(80),
        _ => None,
    });
    (scheme, port)
}

fn extract_port_from_host(raw: &str) -> Result<Option<u16>, ()> {
    let trimmed = raw.trim();
    if trimmed.starts_with('[') {
        let end = trimmed.find(']').ok_or(())?;
        let rest = &trimmed[end + 1..];
        if rest.is_empty() {
            return Ok(None);
        }
        let port_str = rest.strip_prefix(':').ok_or(())?;
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(());
        }
        return match port_str.parse::<u16>() {
            Ok(p) if p > 0 => Ok(Some(p)),
            _ => Err(()),
        };
    }
    let Some((_, port_str)) = trimmed.split_once(':') else {
        return Ok(None);
    };
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(());
    }
    match port_str.parse::<u16>() {
        Ok(p) if p > 0 => Ok(Some(p)),
        _ => Err(()),
    }
}

fn headers_to_vec(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(name, value)| {
            let val = value
                .to_str()
                .map(ToOwned::to_owned)
                .unwrap_or_else(|_| String::from_utf8_lossy(value.as_bytes()).into_owned());
            (name.as_str().to_owned(), val)
        })
        .collect()
}

/// Produces a display-only snapshot. The original request is kept intact while held.
struct ApprovalPreview {
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

impl ApprovalPreview {
    fn new(scrubber: Option<&StreamScrubber>, headers: &[(String, String)], body: &[u8]) -> Self {
        let mut preview_headers = BTreeMap::new();
        for (name, value) in headers {
            if is_hop_by_hop_header(name)
                || name == crate::control::OPERATOR_TOKEN_HEADER
                || name == crate::escalate::PROTOCOL_HEADER
            {
                continue;
            }
            let ghosts = GhostEngine::find_header_placeholders(name, value);
            let value = if !ghosts.is_empty() {
                // Keep only the scheme and placeholder names, never neighboring credentials.
                let scheme = if name == "authorization" {
                    value.split_whitespace().next().and_then(|word| {
                        ["Bearer", "Basic", "token"]
                            .into_iter()
                            .find(|known| word.eq_ignore_ascii_case(known))
                    })
                } else {
                    None
                };
                match scheme {
                    Some(scheme) => format!("{scheme} {}", ghosts.join(" ")),
                    None => ghosts.join(" "),
                }
            } else if matches!(name.as_str(), "authorization" | "cookie")
                || ["key", "token", "secret", "password"]
                    .iter()
                    .any(|part| name.contains(part))
            {
                "[REDACTED]".to_owned()
            } else {
                scrub_preview_text(scrubber, value)
            };
            preview_headers
                .entry(name.clone())
                .and_modify(|existing: &mut String| {
                    existing.push(' ');
                    existing.push_str(&value);
                })
                .or_insert(value);
        }
        let body = scrubber
            .and_then(|scrubber| scrubber.scrub_message(body, MAX_REQUEST_BODY_BYTES))
            .unwrap_or_default();
        Self {
            headers: preview_headers,
            body,
        }
    }
}

fn approval_scrubber(vault: &dyn SecretVault) -> Option<StreamScrubber> {
    const MAX_PREVIEW_SECRETS: usize = 256;
    const MAX_SECRET_BYTES: usize = 8192;

    let names = vault.list().ok()?;
    if names.len() > MAX_PREVIEW_SECRETS {
        return None;
    }
    let mut secrets = Vec::with_capacity(names.len());
    for placeholder in names {
        let secret = match vault.get(&placeholder) {
            Ok(secret) => secret,
            Err(VaultError::Expired { .. } | VaultError::NotFound(_)) => continue,
            Err(_) => return None,
        };
        if secret.expose().len() > MAX_SECRET_BYTES {
            return None;
        }
        secrets.push(InjectedSecret {
            placeholder,
            secret,
        });
    }
    Some(StreamScrubber::new(&secrets))
}

fn scrub_audit_host(scrubber: Option<&StreamScrubber>, host: &str) -> String {
    scrub_preview_text(scrubber, &sanitize_host_for_audit(host))
}

fn scrub_preview_text(scrubber: Option<&StreamScrubber>, input: &str) -> String {
    scrubber
        .and_then(|scrubber| scrubber.scrub_message(input.as_bytes(), MAX_REQUEST_BODY_BYTES))
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .unwrap_or_else(|| REDACTED.to_owned())
}

fn headers_to_btreemap(headers: &[(String, String)]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (name, value) in headers {
        map.insert(name.to_ascii_lowercase(), value.clone());
    }
    map
}

fn merge_edited_headers(
    original: &[(String, String)],
    preview: &BTreeMap<String, String>,
    edited: &BTreeMap<String, String>,
) -> Vec<(String, String)> {
    let mut out = Vec::with_capacity(original.len() + edited.len());
    for (name, value) in original {
        if is_hop_by_hop_header(name) {
            out.push((name.clone(), value.clone()));
        }
    }
    for (name, value) in edited {
        if is_hop_by_hop_header(name)
            || name.eq_ignore_ascii_case(crate::control::OPERATOR_TOKEN_HEADER)
        {
            continue;
        }
        if preview.get(&name.to_ascii_lowercase()) == Some(value) {
            // A body-only dashboard edit can send the preview headers back verbatim.
            // Resolve unchanged display values to the original headers, including duplicates.
            out.extend(
                original
                    .iter()
                    .filter(|(original_name, _)| original_name.eq_ignore_ascii_case(name))
                    .cloned(),
            );
        } else {
            out.push((name.clone(), value.clone()));
        }
    }
    out
}

fn rebuild_headers(headers: &[(String, String)]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for (name, value) in headers {
        if let (Ok(hdr_name), Ok(hdr_val)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            map.append(hdr_name, hdr_val);
        }
    }
    map
}

fn collect_placeholders(
    path_and_query: Option<&str>,
    headers: &[(String, String)],
    body: &[u8],
) -> Vec<String> {
    let mut seen = BTreeSet::new();
    // URI placeholders are substituted too, so they must go through the same policy and
    // first-use host pinning (TOFU) checks as header and body placeholders.
    if let Some(pq) = path_and_query {
        for ph in GhostEngine::find_placeholders(pq) {
            seen.insert(ph);
        }
    }
    for (name, value) in headers {
        if is_hop_by_hop_header(name) {
            continue;
        }
        for ph in GhostEngine::find_header_placeholders(name, value) {
            seen.insert(ph);
        }
    }
    if let Ok(text) = std::str::from_utf8(body) {
        for ph in GhostEngine::find_placeholders(text) {
            seen.insert(ph);
        }
    }
    seen.into_iter().collect()
}

pub(crate) fn is_streaming_response(headers: &HeaderMap) -> bool {
    if let Some(ct) = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        && ct
            .trim()
            .to_ascii_lowercase()
            .starts_with("text/event-stream")
    {
        return true;
    }

    for te in headers.get_all(header::TRANSFER_ENCODING) {
        if let Ok(raw) = te.to_str()
            && raw
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case("chunked"))
        {
            return true;
        }
    }

    !headers.contains_key(header::CONTENT_LENGTH)
}

fn is_protocol_upgrade_headermap(headers: &HeaderMap) -> bool {
    if headers.contains_key(header::UPGRADE) {
        return true;
    }
    headers.get_all(header::CONNECTION).iter().any(|v| {
        v.as_bytes().split(|&b| b == b',').any(|token| {
            let trimmed = token.trim_ascii();
            trimmed.eq_ignore_ascii_case(b"upgrade")
        })
    })
}

fn is_protocol_upgrade_headers(headers: &[(String, String)]) -> bool {
    headers.iter().any(|(name, value)| {
        if name.eq_ignore_ascii_case("upgrade") {
            return true;
        }
        if name.eq_ignore_ascii_case("connection") {
            return value
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("upgrade"));
        }
        false
    })
}

fn elapsed_ms(started_at: Instant) -> u64 {
    u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX)
}

const MAX_FALLBACK_DECOMPRESSED_BYTES: usize = 16 * 1024 * 1024; // 16 MiB
const MAX_FALLBACK_DECOMPRESSION_RATIO: usize = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FallbackCompression {
    Gzip,
    Deflate,
}

fn detect_supported_compression(headers: &[(String, String)]) -> Option<FallbackCompression> {
    let mut encodings: Vec<String> = Vec::new();
    for (name, value) in headers {
        if name.trim().eq_ignore_ascii_case("content-encoding") {
            for token in value.split(',') {
                let t = token.trim().to_ascii_lowercase();
                if !t.is_empty() && t != "identity" {
                    encodings.push(t);
                }
            }
        }
    }
    if encodings.len() != 1 {
        return None;
    }
    match encodings[0].as_str() {
        "gzip" | "x-gzip" => Some(FallbackCompression::Gzip),
        "deflate" => Some(FallbackCompression::Deflate),
        _ => None,
    }
}

fn decompress_bounded(compressed: &[u8], kind: FallbackCompression) -> Result<Vec<u8>, String> {
    use std::io::Read as _;

    let ratio_cap = compressed
        .len()
        .max(1024)
        .saturating_mul(MAX_FALLBACK_DECOMPRESSION_RATIO);
    let max_out = MAX_FALLBACK_DECOMPRESSED_BYTES.min(ratio_cap);
    let limit = u64::try_from(max_out).unwrap_or(u64::MAX);

    let mut out = Vec::new();
    let read_res = match kind {
        FallbackCompression::Gzip => {
            flate2::read::MultiGzDecoder::new(std::io::Cursor::new(compressed))
                .take(limit.saturating_add(1))
                .read_to_end(&mut out)
        }
        FallbackCompression::Deflate => {
            flate2::read::ZlibDecoder::new(std::io::Cursor::new(compressed))
                .take(limit.saturating_add(1))
                .read_to_end(&mut out)
        }
    };
    read_res.map_err(|err| format!("failed to decompress upstream response: {err}"))?;
    if out.len() > max_out {
        return Err(format!(
            "decompressed upstream response exceeds safety cap ({max_out} bytes / {MAX_FALLBACK_DECOMPRESSION_RATIO}x ratio)"
        ));
    }
    Ok(out)
}

/// Builds a `rustls::ClientConfig` trusting `ca` (used by `hyp doctor --deep` for local-only
/// loopback HTTPS upstream probes without touching the public internet).
pub fn build_client_tls_config_for_ca(
    ca: &LocalCa,
) -> Result<Arc<rustls::ClientConfig>, ProxyError> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};

    let cert_der = CertificateDer::from_pem_slice(ca.cert_pem().as_bytes()).map_err(|_| {
        ProxyError::CaIo(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "failed to parse local CA PEM for doctor probe",
        ))
    })?;
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(cert_der)
        .map_err(|err| ProxyError::ProxyServer(err.to_string()))?;
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|err| ProxyError::ProxyServer(err.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// Starts a local-only loopback HTTPS echo + SSE server signed by `ca` for `hyp doctor --deep`.
///
/// - `GET /echo`: inspects `X-Doctor-Token`, returns JSON `{"swapped": bool, "echo": "<header>"}`
/// - `GET /sse`: immediately flushes `data: chunk1\n\n`, sleeps 150ms, then flushes `data: chunk2\n\n`
pub async fn start_doctor_echo_server(
    ca: &LocalCa,
    expected_secret: String,
    mut shutdown: tokio::sync::oneshot::Receiver<()>,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>), ProxyError> {
    use hudsucker::certificate_authority::CertificateAuthority as _;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio_rustls::TlsAcceptor;

    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
    let addr = listener.local_addr()?;
    let authority = ca.build_authority(4)?;
    let server_cfg = authority
        .gen_server_config(&http::uri::Authority::from_static("localhost"))
        .await;
    let acceptor = TlsAcceptor::from(server_cfg);

    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else {
                        break;
                    };
                    let acceptor = acceptor.clone();
                    let expected = expected_secret.clone();
                    tokio::spawn(async move {
                        let Ok(mut tls) = acceptor.accept(stream).await else {
                            return;
                        };
                        // Read until the end of the request head; a client may split it
                        // across several TLS records.
                        let mut buf = [0u8; 8192];
                        let mut n = 0;
                        while !buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                            if n == buf.len() {
                                return;
                            }
                            match tls.read(&mut buf[n..]).await {
                                Ok(0) | Err(_) => return,
                                Ok(read) => n += read,
                            }
                        }
                        let req_text = String::from_utf8_lossy(&buf[..n]);
                        let first_line = req_text.lines().next().unwrap_or("");
                        if first_line.contains(" /sse") {
                            let header = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                            if tls.write_all(header.as_bytes()).await.is_err() {
                                return;
                            }
                            let c1 = format!("data: chunk1 {expected}\n\n");
                            let frame1 = format!("{:x}\r\n{c1}\r\n", c1.len());
                            if tls.write_all(frame1.as_bytes()).await.is_err() {
                                return;
                            }
                            let _ = tls.flush().await;
                            tokio::time::sleep(Duration::from_millis(150)).await;
                            let c2 = "data: chunk2\n\n";
                            let frame2 = format!("{:x}\r\n{c2}\r\n0\r\n\r\n", c2.len());
                            let _ = tls.write_all(frame2.as_bytes()).await;
                            let _ = tls.flush().await;
                        } else {
                            let mut token_val = String::new();
                            for line in req_text.lines().skip(1) {
                                if let Some((k, v)) = line.split_once(':')
                                    && k.trim().eq_ignore_ascii_case("x-doctor-token")
                                {
                                    token_val = v.trim().to_owned();
                                    break;
                                }
                            }
                            let swapped = token_val == expected;
                            let body = format!(r#"{{"swapped":{swapped},"echo":"{token_val}"}}"#);
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = tls.write_all(resp.as_bytes()).await;
                            let _ = tls.flush().await;
                        }
                    });
                }
            }
        }
    });

    Ok((addr, handle))
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use super::*;

    #[tokio::test]
    async fn gateway_ingress_skips_vault_io_until_admitted_and_loads_off_worker() {
        use base64::Engine as _;
        use hyperion_core::{
            CapabilityScope, CapabilityTokenService, SecretValue, VaultError, mint_lease,
        };

        #[derive(Default)]
        struct ObservedVault(Mutex<Vec<std::thread::ThreadId>>);

        impl SecretVault for ObservedVault {
            fn get(&self, placeholder: &str) -> Result<SecretValue, VaultError> {
                Err(VaultError::NotFound(placeholder.to_owned()))
            }

            fn set(&self, _: &str, _: SecretValue) -> Result<(), VaultError> {
                unreachable!("read-only test vault")
            }

            fn remove(&self, _: &str) -> Result<bool, VaultError> {
                unreachable!("read-only test vault")
            }

            fn list(&self) -> Result<Vec<String>, VaultError> {
                self.0
                    .lock()
                    .expect("vault reads")
                    .push(std::thread::current().id());
                Ok(Vec::new())
            }
        }

        let vault = Arc::new(ObservedVault::default());
        let ledger = Arc::new(AuditLedger::open_in_memory().expect("ledger"));
        let coordinator = Arc::new(EscalationCoordinator::new(
            Arc::clone(&ledger),
            Arc::new(CapabilityTokenService::generate()),
        ));
        let shared = Arc::new(
            ProxyShared::new(
                Arc::new(PolicyEngine::from_toml("version = 1").expect("policy")),
                vault.clone(),
                coordinator,
                Arc::clone(&ledger),
            )
            .with_gateway_mode(),
        );
        let mut handler = HyperionProxyHandler::new(shared);
        let uri = "https://api.github.com/repos/example/test";
        let request = Request::get(uri).body(Body::empty()).expect("request");
        assert!(matches!(
            handler.process_request(request).await,
            RequestOrResponse::Response(response)
                if response.status() == StatusCode::PROXY_AUTHENTICATION_REQUIRED
        ));
        assert!(vault.0.lock().expect("vault reads").is_empty());

        let lease = mint_lease(
            "test",
            vec![CapabilityScope::GithubRead],
            60_000,
            current_time_ms(),
        )
        .expect("lease");
        ledger.insert_lease(&lease.lease).expect("save lease");
        let credentials = base64::engine::general_purpose::STANDARD
            .encode(format!("lease:{}", lease.token.expose()));
        let request = Request::get(uri)
            .header(header::PROXY_AUTHORIZATION, format!("Basic {credentials}"))
            .body(Body::empty())
            .expect("request");
        assert!(matches!(
            handler.process_request(request).await,
            RequestOrResponse::Request(_)
        ));
        let reads = vault.0.lock().expect("vault reads");
        assert_eq!(reads.len(), 1);
        assert_ne!(reads[0], std::thread::current().id());
    }

    fn enc_headers(value: &str) -> Vec<(String, String)> {
        vec![
            ("content-type".to_owned(), "text/plain".to_owned()),
            ("Content-Encoding".to_owned(), value.to_owned()),
        ]
    }

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(data).expect("gzip write");
        enc.finish().expect("gzip finish")
    }

    fn zlib(data: &[u8]) -> Vec<u8> {
        let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(data).expect("zlib write");
        enc.finish().expect("zlib finish")
    }

    #[test]
    fn detect_supported_compression_accepts_only_single_gzip_or_deflate() {
        assert_eq!(
            detect_supported_compression(&enc_headers("gzip")),
            Some(FallbackCompression::Gzip)
        );
        assert_eq!(
            detect_supported_compression(&enc_headers(" X-GZIP ")),
            Some(FallbackCompression::Gzip)
        );
        assert_eq!(
            detect_supported_compression(&enc_headers("deflate")),
            Some(FallbackCompression::Deflate)
        );
        assert_eq!(
            detect_supported_compression(&enc_headers("identity, gzip")),
            Some(FallbackCompression::Gzip)
        );
        for unsupported in [
            "br",
            "zstd",
            "compress",
            "gzip, br",
            "gzip, gzip",
            "identity",
        ] {
            assert_eq!(
                detect_supported_compression(&enc_headers(unsupported)),
                None,
                "{unsupported}"
            );
        }
        // Stacked across multiple header lines is also rejected.
        let mut stacked = enc_headers("gzip");
        stacked.push(("content-encoding".to_owned(), "deflate".to_owned()));
        assert_eq!(detect_supported_compression(&stacked), None);
        assert_eq!(detect_supported_compression(&[]), None);
    }

    #[test]
    fn decompress_bounded_roundtrips_gzip_and_deflate() {
        let plain = b"hello sk-live-secret world".repeat(10);
        assert_eq!(
            decompress_bounded(&gzip(&plain), FallbackCompression::Gzip).expect("gzip"),
            plain
        );
        assert_eq!(
            decompress_bounded(&zlib(&plain), FallbackCompression::Deflate).expect("deflate"),
            plain
        );
    }

    #[test]
    fn decompress_bounded_rejects_garbage_and_wrong_format() {
        assert!(decompress_bounded(b"not gzip at all", FallbackCompression::Gzip).is_err());
        assert!(decompress_bounded(b"not zlib at all", FallbackCompression::Deflate).is_err());
        // gzip bytes labelled as deflate (zlib) must not decode.
        assert!(decompress_bounded(&gzip(b"payload"), FallbackCompression::Deflate).is_err());
    }

    #[test]
    fn decompress_bounded_enforces_ratio_cap() {
        // Small inputs get a 1 KiB floor -> up to 20 KiB output allowed.
        let at_floor = vec![b'a'; 20 * 1024];
        assert_eq!(
            decompress_bounded(&gzip(&at_floor), FallbackCompression::Gzip).expect("at cap"),
            at_floor
        );
        let over_floor = vec![b'a'; 20 * 1024 + 1];
        let err = decompress_bounded(&gzip(&over_floor), FallbackCompression::Gzip)
            .expect_err("one byte over cap");
        assert!(err.contains("safety cap"), "{err}");

        // Classic bomb: 4 MiB of zeros compresses ~1000x.
        let bomb = gzip(&vec![0u8; 4 * 1024 * 1024]);
        let err = decompress_bounded(&bomb, FallbackCompression::Gzip).expect_err("bomb");
        assert!(err.contains("safety cap"), "{err}");
        let bomb = zlib(&vec![0u8; 4 * 1024 * 1024]);
        assert!(decompress_bounded(&bomb, FallbackCompression::Deflate).is_err());
    }

    #[test]
    fn expired_entry_preserves_approval_destination_and_active_secret_redaction() {
        use hyperion_core::{ExpiryCheckingVault, InMemoryVault, SecretExpiryStore, SecretValue};

        let dir = tempfile::tempdir().expect("tempdir");
        let vault = ExpiryCheckingVault::new(
            InMemoryVault::new(),
            SecretExpiryStore::new(dir.path().join("expiries.json")),
        );
        vault
            .set_with_expiry("HYP_GHOST_EXPIRED", SecretValue::new("expired-value"), 1)
            .expect("store expired secret");
        vault
            .set("HYP_GHOST_ACTIVE", SecretValue::new("active-value"))
            .expect("store active secret");
        assert!(
            vault
                .list()
                .expect("list vault entries")
                .iter()
                .any(|name| name == "HYP_GHOST_EXPIRED")
        );
        assert!(matches!(
            vault.get("HYP_GHOST_EXPIRED"),
            Err(VaultError::Expired { .. })
        ));

        let scrubber = approval_scrubber(&vault).expect("build approval scrubber");
        assert_eq!(
            scrub_audit_host(Some(&scrubber), "api.example"),
            "api.example"
        );
        assert_eq!(scrub_preview_text(Some(&scrubber), "/v1/jobs"), "/v1/jobs");
        let preview = ApprovalPreview::new(Some(&scrubber), &[], b"token=active-value");
        assert_eq!(preview.body, b"token=[REDACTED:HYP_GHOST_ACTIVE]");
    }

    struct FailingListVault;

    impl SecretVault for FailingListVault {
        fn get(
            &self,
            placeholder: &str,
        ) -> Result<hyperion_core::SecretValue, hyperion_core::VaultError> {
            Err(hyperion_core::VaultError::NotFound(placeholder.to_owned()))
        }

        fn set(
            &self,
            _placeholder: &str,
            _value: hyperion_core::SecretValue,
        ) -> Result<(), hyperion_core::VaultError> {
            Ok(())
        }

        fn remove(&self, _placeholder: &str) -> Result<bool, hyperion_core::VaultError> {
            Ok(false)
        }

        fn list(&self) -> Result<Vec<String>, hyperion_core::VaultError> {
            Err(hyperion_core::VaultError::BackendUnavailable(
                "simulated vault outage".to_owned(),
            ))
        }
    }

    fn make_sni_test_handler(
        toml_policy: &str,
        vault: Arc<dyn SecretVault>,
    ) -> HyperionProxyHandler {
        let policy = Arc::new(PolicyEngine::from_toml(toml_policy).expect("valid policy"));
        let ledger = Arc::new(AuditLedger::open_in_memory().expect("in-memory ledger"));
        let tokens = Arc::new(hyperion_core::CapabilityTokenService::generate());
        let coordinator = Arc::new(EscalationCoordinator::new(Arc::clone(&ledger), tokens));
        let shared = Arc::new(ProxyShared::new(policy, vault, coordinator, ledger));
        HyperionProxyHandler::new(shared)
    }

    #[tokio::test]
    async fn dial_time_self_target_is_denied_and_audited_for_http_and_websocket() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;

        let dir = tempfile::tempdir().expect("tempdir");
        let ca = LocalCa::load_or_generate(dir.path()).expect("ca");
        let handler = make_sni_test_handler(
            "version = 1\n[defaults]\nunmatched_action = 'allow'",
            Arc::new(hyperion_core::InMemoryVault::new()),
        );
        let ledger = Arc::clone(&handler.shared.ledger);
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("proxy");
        let proxy = listener.local_addr().expect("addr");
        // Simulate a name whose address only becomes forbidden at dial time.
        let mut guarded = OwnListeners::default();
        guarded.extend([proxy]);
        let connector = tower::service_fn(move |_| {
            let guarded = guarded.clone();
            Box::pin(async move {
                guarded
                    .connect(
                        format!("http://localhost:{}/", proxy.port())
                            .parse()
                            .expect("uri"),
                        false,
                    )
                    .await
            })
        });
        let task = tokio::spawn(async move {
            start_proxy_with_connector(listener, &ca, 4, handler, connector, std::future::pending())
                .await
        });
        for headers in [
            "",
            "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
        ] {
            let mut stream = TcpStream::connect(proxy).await.expect("proxy");
            let request =
                format!("GET http://example.org/ HTTP/1.1\r\nHost: example.org\r\n{headers}\r\n");
            stream.write_all(request.as_bytes()).await.expect("request");
            let mut prefix = [0; 12];
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                stream.read_exact(&mut prefix),
            )
            .await
            .expect("timeout")
            .expect("status");
            assert_eq!(&prefix, b"HTTP/1.1 403");
        }
        let events = ledger.list_audit_events(10).expect("audit");
        assert_eq!(events.len(), 2);
        assert!(
            events
                .iter()
                .all(|e| e.action == PolicyAction::Deny
                    && e.rule_id.as_deref() == Some("self-target"))
        );
        task.abort();
    }

    #[test]
    fn only_an_explicit_git_guard_overrides_tls_splicing() {
        let base =
            "version = 1\n[defaults]\nunmatched_action = \"allow\"\nsplice_unmatched_tls = true\n";
        for (extra, expected) in [
            ("", SniDecision::Splice),
            ("[git_guard]\nenabled = false\n", SniDecision::Splice),
            ("[git_guard]\nenabled = true\n", SniDecision::Mitm),
        ] {
            let vault = Arc::new(hyperion_core::InMemoryVault::new());
            let mut handler = make_sni_test_handler(&format!("{base}{extra}"), vault);
            handler.connect_authority_host = Some("crates.io".to_owned());
            assert_eq!(
                handler.decide_tls_sni(Some("crates.io"), false),
                expected,
                "{extra}"
            );
        }
    }

    #[test]
    fn decide_tls_sni_fails_closed_on_missing_or_mismatched_authority_and_sni() {
        let vault = Arc::new(hyperion_core::InMemoryVault::new());
        let mut handler = make_sni_test_handler(
            r#"
            version = 1
            [defaults]
            unmatched_action = "allow"
            splice_unmatched_tls = true
            "#,
            vault,
        );

        // Missing connect_authority_host -> Reject
        assert_eq!(
            handler.decide_tls_sni(Some("crates.io"), false),
            SniDecision::Reject
        );

        // Missing SNI for a host nothing is bound to -> Mitm (never splice)
        handler.connect_authority_host = Some("crates.io".to_owned());
        assert_eq!(handler.decide_tls_sni(None, false), SniDecision::Mitm);
        assert_eq!(handler.decide_tls_sni(Some(""), false), SniDecision::Mitm);

        // SNI disagrees with CONNECT authority -> Reject, with or without a lease
        handler.connect_authority_host = Some("api.openai.com".to_owned());
        assert_eq!(
            handler.decide_tls_sni(Some("crates.io"), false),
            SniDecision::Reject
        );
        assert_eq!(
            handler.decide_tls_sni(Some("crates.io"), true),
            SniDecision::Reject
        );

        // Matching authority and SNI (case-insensitive) -> Splice
        handler.connect_authority_host = Some("crates.io".to_owned());
        assert_eq!(
            handler.decide_tls_sni(Some("CRATES.IO"), false),
            SniDecision::Splice
        );

        // Splicing is opt-in: without `splice_unmatched_tls` the same host is inspected.
        let mut default_handler = make_sni_test_handler(
            "version = 1\n[defaults]\nunmatched_action = \"allow\"\n",
            Arc::new(hyperion_core::InMemoryVault::new()),
        );
        default_handler.connect_authority_host = Some("crates.io".to_owned());
        assert_eq!(
            default_handler.decide_tls_sni(Some("crates.io"), false),
            SniDecision::Mitm
        );
    }

    #[test]
    fn decide_tls_sni_rejects_missing_sni_for_a_policy_bound_host() {
        let vault = Arc::new(hyperion_core::InMemoryVault::new());
        vault
            .set(
                "HYP_GHOST_OPENAI_API_KEY",
                hyperion_core::SecretValue::new("sk-test"),
            )
            .expect("set openai key");
        let mut handler = make_sni_test_handler(
            r#"
            version = 1
            [defaults]
            unmatched_action = "allow"
            splice_unmatched_tls = true
            "#,
            vault,
        );
        handler.connect_authority_host = Some("api.openai.com".to_owned());
        assert_eq!(handler.decide_tls_sni(None, false), SniDecision::Reject);
        assert_eq!(
            handler.decide_tls_sni(Some("API.OPENAI.COM."), false),
            SniDecision::Mitm
        );
    }

    #[test]
    fn decide_tls_sni_fails_closed_on_vault_list_error() {
        let mut handler = make_sni_test_handler(
            r#"
            version = 1
            [defaults]
            unmatched_action = "allow"
            splice_unmatched_tls = true
            "#,
            Arc::new(FailingListVault),
        );
        handler.connect_authority_host = Some("crates.io".to_owned());
        assert_eq!(
            handler.decide_tls_sni(Some("crates.io"), false),
            SniDecision::Mitm
        );
    }

    #[test]
    fn decide_tls_sni_handles_unscoped_custom_secret_tofu_including_postgres_dsns() {
        let pg_vault = Arc::new(hyperion_core::InMemoryVault::new());
        pg_vault
            .set(
                "HYP_GHOST_CUSTOM_DB",
                hyperion_core::SecretValue::new("postgres://alice:secret@db.internal:5432/app"),
            )
            .expect("set pg dsn");
        let mut pg_handler = make_sni_test_handler(
            r#"
            version = 1
            [defaults]
            unmatched_action = "allow"
            splice_unmatched_tls = true
            tofu_pin_unscoped_secrets = true
            "#,
            pg_vault,
        );
        pg_handler.connect_authority_host = Some("crates.io".to_owned());
        assert_eq!(
            pg_handler.decide_tls_sni(Some("crates.io"), false),
            SniDecision::Mitm,
            "a Postgres DSN is still an unscoped custom secret; never splice past it"
        );

        let http_vault = Arc::new(hyperion_core::InMemoryVault::new());
        http_vault
            .set(
                "HYP_GHOST_CUSTOM_API",
                hyperion_core::SecretValue::new("super-secret-api-token"),
            )
            .expect("set custom http secret");
        let mut http_handler = make_sni_test_handler(
            r#"
            version = 1
            [defaults]
            unmatched_action = "allow"
            splice_unmatched_tls = true
            tofu_pin_unscoped_secrets = true
            "#,
            http_vault,
        );
        http_handler.connect_authority_host = Some("crates.io".to_owned());
        assert_eq!(
            http_handler.decide_tls_sni(Some("crates.io"), false),
            SniDecision::Mitm
        );
    }

    #[test]
    fn connect_authority_preserves_wire_host_for_audit_and_normalizes_for_sni() {
        let vault = Arc::new(hyperion_core::InMemoryVault::new());
        let mut handler = make_sni_test_handler(
            r#"
            version = 1
            [defaults]
            unmatched_action = "allow"
            splice_unmatched_tls = true
            "#,
            vault,
        );
        let req = Request::builder()
            .method(http::Method::CONNECT)
            .uri("API.Example.COM.:443")
            .body(Body::empty())
            .expect("connect request");
        handler.record_connect_authority(&req);
        assert_eq!(
            handler.connect_authority_host.as_deref(),
            Some("API.Example.COM.")
        );
        assert_eq!(
            handler.decide_tls_sni(Some("api.example.com"), false),
            SniDecision::Splice
        );
    }
}
