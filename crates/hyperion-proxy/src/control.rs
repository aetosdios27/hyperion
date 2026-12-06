use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Json;
use axum::Router;
use axum::body::Body as AxumBody;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, HOST, ORIGIN};
use axum::http::{HeaderMap, HeaderValue, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use futures_util::{SinkExt, StreamExt};
use hyperion_core::{
    AuditFeedResponse, DecisionRequest, DecisionResponse, EscalationDetail, HealthResponse,
    WsServerEvent, is_relay_allowed_path,
};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::sync::broadcast::error::RecvError;
use tower::ServiceExt as _;
use zeroize::Zeroizing;

use crate::error::ProxyError;
use crate::escalate::{EscalationCoordinator, current_time_ms};

const DEFAULT_AUDIT_LIMIT: usize = 100;
const MAX_AUDIT_LIMIT: usize = 500;

/// Lifetime of a WebSocket ticket minted by `POST /api/ws-ticket`.
pub const WS_TICKET_TTL_MS: u64 = 20_000;

/// WebSocket subprotocol the dashboard negotiates. The ticket rides in a second offered
/// subprotocol (`hyperion.ticket.<hex>`) so it never appears in a URL that browsers log.
pub const WS_PROTOCOL: &str = "hyperion.v1";
const WS_TICKET_PROTOCOL_PREFIX: &str = "hyperion.ticket.";

/// Upper bound on outstanding (unconsumed, unexpired) WebSocket tickets.
const MAX_OUTSTANDING_WS_TICKETS: usize = 64;
const DASHBOARD_CODE_TTL: Duration = Duration::from_secs(30);

/// Header name for explicit local operator authentication alongside a per-escalation capability token.
pub const OPERATOR_TOKEN_HEADER: &str = "x-hyperion-operator-token";

fn ticket_digest(ticket: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(ticket.as_bytes()).into()
}

/// Generates a cryptographically random 32-byte (64 lowercase hex chars) operator token.
pub fn generate_operator_token() -> Zeroizing<String> {
    try_generate_token().unwrap_or_else(|| panic!("OS randomness is unavailable"))
}

fn try_generate_token() -> Option<Zeroizing<String>> {
    let mut raw = Zeroizing::new([0u8; 32]);
    OsRng.try_fill_bytes(&mut *raw).ok()?;
    let mut hex = Zeroizing::new(String::with_capacity(64));
    for byte in raw.iter() {
        let _ = write!(&mut hex, "{byte:02x}");
    }
    Some(hex)
}

struct DashboardCode {
    digest: [u8; 32],
    expires: Instant,
    handoff: Option<tempfile::NamedTempFile>,
}

/// Shared state for both the local control plane and the public relay router.
#[derive(Clone)]
pub struct ControlState {
    pub coordinator: Arc<EscalationCoordinator>,
    pub version: String,
    operator_token: Arc<Zeroizing<String>>,
    audit_token: Option<[u8; 32]>,
    allowed_port: Option<u16>,
    dashboard_code: Arc<Mutex<Option<DashboardCode>>>,
    /// Single-use WebSocket tickets, keyed by SHA-256 of the ticket (never the raw value) ->
    /// expiry ms. Never logged.
    ws_tickets: Arc<Mutex<HashMap<[u8; 32], u64>>>,
}

impl ControlState {
    pub fn new(coordinator: Arc<EscalationCoordinator>) -> Self {
        Self {
            coordinator,
            version: env!("CARGO_PKG_VERSION").to_owned(),
            operator_token: Arc::new(generate_operator_token()),
            audit_token: None,
            allowed_port: None,
            dashboard_code: Arc::new(Mutex::new(None)),
            ws_tickets: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn with_operator_token(mut self, token: Zeroizing<String>) -> Self {
        self.operator_token = Arc::new(token);
        self
    }

    pub fn with_allowed_port(mut self, port: u16) -> Self {
        self.allowed_port = Some(port);
        self
    }

    /// Adds a read-only bearer credential for agents that poll the audit feed.
    pub fn with_audit_token(mut self, token: &str) -> Self {
        self.audit_token = Some(ticket_digest(token));
        self
    }

    /// Mints a browser sign-in code. Only the foreground CLI calls this method.
    pub fn mint_dashboard_code(&self) -> Option<Zeroizing<String>> {
        let mut pending = self.dashboard_code.lock().ok()?;
        if pending
            .as_ref()
            .is_some_and(|code| code.expires > Instant::now())
        {
            return None;
        }
        let code = try_generate_token()?;
        *pending = Some(DashboardCode {
            digest: ticket_digest(&code),
            expires: Instant::now() + DASHBOARD_CODE_TTL,
            handoff: None,
        });
        Some(code)
    }

    /// Keeps the private launch file alive until redemption, expiry, or daemon shutdown.
    pub fn register_dashboard_handoff(
        &self,
        candidate: &str,
        file: tempfile::NamedTempFile,
    ) -> bool {
        let Ok(mut pending) = self.dashboard_code.lock() else {
            return false;
        };
        let Some(code) = pending.as_mut().filter(|code| {
            code.expires > Instant::now()
                && code.handoff.is_none()
                && bool::from(code.digest.ct_eq(&ticket_digest(candidate)))
        }) else {
            return false;
        };
        code.handoff = Some(file);

        let expires = code.expires;
        let pending = Arc::downgrade(&self.dashboard_code);
        tokio::spawn(async move {
            tokio::time::sleep_until(expires.into()).await;
            if let Some(state) = pending.upgrade()
                && let Ok(mut pending) = state.lock()
                && pending
                    .as_ref()
                    .is_some_and(|code| code.expires <= Instant::now())
            {
                pending.take();
            }
        });
        true
    }

    /// Removes a matching code atomically. A wrong code leaves the live code available.
    pub fn consume_dashboard_code(&self, candidate: &str) -> bool {
        let Ok(mut pending) = self.dashboard_code.lock() else {
            return false;
        };
        let Some(code) = pending.as_ref() else {
            return false;
        };
        let matches = bool::from(code.digest.ct_eq(&ticket_digest(candidate)));
        let valid = code.expires > Instant::now();
        if matches || !valid {
            pending.take();
        }
        matches && valid
    }

    /// Returns the active local operator token (never log or pass to agent child env).
    pub fn operator_token(&self) -> &str {
        self.operator_token.as_str()
    }

    /// Constant-time verification of a presented local operator token.
    pub fn verify_operator_token(&self, candidate: &str) -> bool {
        let expected = self.operator_token.as_bytes();
        let actual = candidate.as_bytes();
        expected.len() == actual.len() && bool::from(expected.ct_eq(actual))
    }

    /// True if ANY presented credential (operator header or bearer) is the operator token.
    /// Checking every candidate matters: the dashboard sends the operator token in its header
    /// while a per-escalation capability token may ride in the bearer.
    fn is_authorized_operator(&self, headers: &HeaderMap) -> bool {
        operator_token_candidates(headers)
            .iter()
            .any(|tok| self.verify_operator_token(tok))
    }

    /// Mints a random single-use WebSocket ticket valid for [`WS_TICKET_TTL_MS`].
    /// Returns `None` when too many unexpired tickets are outstanding (or the lock is poisoned).
    fn mint_ws_ticket(&self, now_ms: u64) -> Option<Zeroizing<String>> {
        let mut tickets = self.ws_tickets.lock().ok()?;
        tickets.retain(|_, expires_at| *expires_at > now_ms);
        if tickets.len() >= MAX_OUTSTANDING_WS_TICKETS {
            return None;
        }
        let ticket = try_generate_token()?;
        tickets.insert(
            ticket_digest(&ticket),
            now_ms.saturating_add(WS_TICKET_TTL_MS),
        );
        Some(ticket)
    }

    /// Atomically consumes `ticket`: it is removed under the lock whether or not it is still
    /// valid, so it can never be redeemed twice.
    fn consume_ws_ticket(&self, ticket: &str, now_ms: u64) -> bool {
        let Ok(mut tickets) = self.ws_tickets.lock() else {
            return false;
        };
        tickets
            .remove(&ticket_digest(ticket))
            .is_some_and(|expires_at| expires_at > now_ms)
    }
}

#[derive(Debug, Deserialize)]
struct AuditQuery {
    limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct TokenQuery {
    token: Option<String>,
}

#[derive(Serialize)]
struct WsTicketResponse {
    ticket: String,
    expires_in_ms: u64,
}

#[derive(Deserialize)]
struct DashboardCodeRequest {
    code: String,
}

#[derive(Serialize)]
struct DashboardSession<'a> {
    token: &'a str,
}

#[derive(Debug, Serialize)]
struct ErrorBody {
    error: String,
}

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }
}

impl From<ProxyError> for ApiError {
    fn from(err: ProxyError) -> Self {
        let status = match &err {
            ProxyError::Token(_) => StatusCode::UNAUTHORIZED,
            ProxyError::EscalationNotFound(_) => StatusCode::NOT_FOUND,
            ProxyError::EscalationAlreadyResolved { .. } => StatusCode::CONFLICT,
            ProxyError::InvalidDecision(_) => StatusCode::BAD_REQUEST,
            ProxyError::EscalationQueueFull { .. } => StatusCode::SERVICE_UNAVAILABLE,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        Self::new(status, err.to_string())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(ErrorBody {
                error: self.message,
            }),
        )
            .into_response()
    }
}

/// Builds the full localhost control-plane router (intended ONLY for loopback e.g. `127.0.0.1:8788`).
///
/// Enforces:
/// - Strict `Origin` and `Host` allowlist (`127.0.0.1:<port>`, `localhost:<port>`, `[::1]:<port>`)
///   to block DNS rebinding and Cross-Site WebSocket Hijacking (CSWSH).
/// - Operator authentication (`X-Hyperion-Operator-Token` header or Bearer) on `/api/audit`,
///   `/api/ws-ticket`, and `/api/escalations/{id}/decide`. No cookies: browsers send cookies to
///   every port on a host, so any other loopback service could harvest one.
/// - `/api/events` WebSocket upgrades authenticate with a single-use, short-lived ticket from
///   `POST /api/ws-ticket`, offered as a `hyperion.ticket.<hex>` subprotocol (browsers cannot set
///   upgrade headers, and URLs get logged), or the operator header for non-browser clients.
/// - CSP with `frame-ancestors 'none'`, `Referrer-Policy: no-referrer`, and `nosniff` on every
///   response.
/// - Stripping of raw `?token=` `capability_path` values from `EscalationSummary` HTTP/WS responses.
pub fn local_router(state: ControlState, static_fallback: Option<Router>) -> Router {
    let guard_state = state.clone();
    let router = Router::new()
        .route("/api/health", get(get_health))
        .route(
            "/api/dashboard-session",
            post(post_dashboard_session).layer(DefaultBodyLimit::max(128)),
        )
        .route("/api/ws-ticket", post(post_ws_ticket))
        .route("/api/audit", get(get_audit))
        .route("/api/events", get(ws_events))
        .route("/api/escalations/{id}", get(get_escalation_local))
        .route("/api/escalations/{id}/decide", post(post_decide_local))
        .with_state(state);

    let router = match static_fallback {
        Some(fallback) => router.fallback_service(fallback),
        None => router.fallback(not_found_handler),
    };

    router
        .layer(middleware::from_fn_with_state(
            guard_state,
            local_origin_host_guard,
        ))
        .layer(middleware::from_fn(security_headers))
}

/// Builds the strictly scoped public `--relay` router.
///
/// ONLY exposes token-gated escalation endpoints and static escalation UI assets.
/// Explicitly rejects `/api/audit`, `/api/events`, `/api/health`, `/api/ws-ticket`, `/`, and any
/// other path with `403 Forbidden` so no one with the relay hostname can scrape pending
/// capability tokens.
pub fn relay_router(state: ControlState, static_fallback: Option<Router>) -> Router {
    let mut router = Router::new()
        .route("/api/escalations/{id}", get(get_escalation_relay))
        .route("/api/escalations/{id}/decide", post(post_decide_relay))
        .with_state(state);

    if let Some(fallback) = static_fallback {
        let f1 = fallback.clone();
        let f2 = fallback.clone();
        let f3 = fallback.clone();
        let f4 = fallback;
        router = router
            .route(
                "/escalate/{id}",
                get(move |req: Request<AxumBody>| delegate_static(f1.clone(), req)),
            )
            .route(
                "/assets/{*path}",
                get(move |req: Request<AxumBody>| delegate_static(f2.clone(), req)),
            )
            .route(
                "/favicon.ico",
                get(move |req: Request<AxumBody>| delegate_static(f3.clone(), req)),
            )
            .route(
                "/favicon.svg",
                get(move |req: Request<AxumBody>| delegate_static(f4.clone(), req)),
            );
    } else {
        router = router
            .route("/escalate/{id}", get(not_found_handler))
            .route("/assets/{*path}", get(not_found_handler))
            .route("/favicon.ico", get(not_found_handler))
            .route("/favicon.svg", get(not_found_handler));
    }

    router
        .fallback(relay_forbidden_handler)
        .layer(middleware::from_fn(relay_path_guard))
        .layer(middleware::from_fn(security_headers))
}

async fn local_origin_host_guard(
    State(state): State<ControlState>,
    req: Request<AxumBody>,
    next: Next,
) -> Response {
    if let Some(host_hdr) = req.headers().get(HOST) {
        let Ok(host_str) = host_hdr.to_str() else {
            return ApiError::new(StatusCode::FORBIDDEN, "invalid Host header").into_response();
        };
        if !is_allowed_loopback_host(host_str, state.allowed_port) {
            return ApiError::new(
                StatusCode::FORBIDDEN,
                "Host header is not an allowed loopback control-plane address",
            )
            .into_response();
        }
    }

    if let Some(origin_hdr) = req.headers().get(ORIGIN) {
        let Ok(origin_str) = origin_hdr.to_str() else {
            return ApiError::new(StatusCode::FORBIDDEN, "invalid Origin header").into_response();
        };
        if !is_allowed_loopback_origin(origin_str, state.allowed_port) {
            return ApiError::new(
                StatusCode::FORBIDDEN,
                "cross-origin requests to the local control plane are forbidden",
            )
            .into_response();
        }
    }

    next.run(req).await
}

fn is_allowed_loopback_host(raw: &str, allowed_port: Option<u16>) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let uri_str = format!("http://{trimmed}");
    let Ok(uri) = uri_str.parse::<axum::http::Uri>() else {
        return false;
    };
    let Some(auth) = uri.authority() else {
        return false;
    };
    if auth.as_str().contains('@') {
        return false;
    }
    let host = auth.host();
    let is_loopback =
        host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "[::1]";
    if !is_loopback {
        return false;
    }
    match allowed_port {
        Some(expected) => auth.port_u16() == Some(expected),
        None => true,
    }
}

fn is_allowed_loopback_origin(raw: &str, allowed_port: Option<u16>) -> bool {
    let trimmed = raw.trim();
    let Ok(uri) = trimmed.parse::<axum::http::Uri>() else {
        return false;
    };
    if uri.scheme_str() != Some("http") {
        return false;
    }
    if uri.path_and_query().is_some_and(|pq| pq.as_str() != "/") {
        return false;
    }
    let Some(auth) = uri.authority() else {
        return false;
    };
    is_allowed_loopback_host(auth.as_str(), allowed_port)
}

async fn relay_path_guard(req: Request<AxumBody>, next: Next) -> Response {
    if !is_relay_allowed_path(req.uri().path()) {
        return relay_forbidden_handler().await.into_response();
    }
    next.run(req).await
}

async fn get_health(State(state): State<ControlState>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok".to_owned(),
        version: state.version,
        pending_escalations: state.coordinator.pending_count(),
    })
}

async fn post_ws_ticket(State(state): State<ControlState>, headers: HeaderMap) -> Response {
    if !state.is_authorized_operator(&headers) {
        return ApiError::new(StatusCode::UNAUTHORIZED, "operator authentication required")
            .into_response();
    }
    let Some(ticket) = state.mint_ws_ticket(current_time_ms()) else {
        return ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "too many outstanding WebSocket tickets",
        )
        .into_response();
    };
    let mut resp = Json(WsTicketResponse {
        ticket: ticket.as_str().to_owned(),
        expires_in_ms: WS_TICKET_TTL_MS,
    })
    .into_response();
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

async fn post_dashboard_session(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Json(DashboardCodeRequest { code }): Json<DashboardCodeRequest>,
) -> Response {
    let code = Zeroizing::new(code);
    // This exchange is for the dashboard page itself. Require the exact browser origin,
    // including the port, in addition to the general control-plane Host/Origin guard.
    let host = headers.get(HOST).and_then(|value| value.to_str().ok());
    let origin = headers.get(ORIGIN).and_then(|value| value.to_str().ok());
    let same_origin =
        host.is_some() && origin.and_then(|value| value.strip_prefix("http://")) == host;
    if !same_origin || code.len() != 64 || !state.consume_dashboard_code(&code) {
        return ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid or expired dashboard code",
        )
        .into_response();
    }

    let mut response = Json(DashboardSession {
        token: state.operator_token(),
    })
    .into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn get_audit(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Query(query): Query<AuditQuery>,
) -> Result<Json<AuditFeedResponse>, ApiError> {
    let audit_authorized = state.audit_token.is_some_and(|expected| {
        extract_bearer_token(&headers).is_some_and(|candidate| {
            bool::from(expected.ct_eq(&ticket_digest(&Zeroizing::new(candidate))))
        })
    });
    if !audit_authorized && !state.is_authorized_operator(&headers) {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "operator authentication required",
        ));
    }

    let limit = query
        .limit
        .unwrap_or(DEFAULT_AUDIT_LIMIT)
        .min(MAX_AUDIT_LIMIT);
    let ledger = state.coordinator.ledger();
    let events = ledger
        .list_audit_events(limit)
        .map_err(ProxyError::Ledger)?;
    let mut pending_escalations = ledger
        .list_pending_escalations()
        .map_err(ProxyError::Ledger)?;
    // Never expose raw `?token=` capability URLs in EscalationSummary HTTP responses.
    for esc in &mut pending_escalations {
        esc.capability_path = None;
    }

    Ok(Json(AuditFeedResponse {
        events,
        pending_escalations,
    }))
}

async fn get_escalation_local(
    State(state): State<ControlState>,
    Path(id): Path<String>,
    Query(query): Query<TokenQuery>,
    headers: HeaderMap,
) -> Result<Json<EscalationDetail>, ApiError> {
    if state.is_authorized_operator(&headers) {
        let detail = state.coordinator.get_detail_as_operator(&id)?;
        return Ok(Json(detail));
    }

    let token = extract_token_query_first(&headers, &query)
        .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "missing capability token"))?;
    let detail = state
        .coordinator
        .get_detail(&id, &token, current_time_ms())?;
    Ok(Json(detail))
}

async fn post_decide_local(
    State(state): State<ControlState>,
    Path(id): Path<String>,
    Query(query): Query<TokenQuery>,
    headers: HeaderMap,
    Json(body): Json<DecisionRequest>,
) -> Result<Json<DecisionResponse>, ApiError> {
    // An authenticated operator decides directly (a stale capability link alongside the session
    // cookie must not lock them out). Otherwise a per-escalation capability token (signed,
    // single-use, short-lived, never exposed by `/api/audit` or `/api/events`) authorizes the
    // decision on its own, exactly like the relay, so terminal-printed `/escalate/{id}?token=`
    // links and `hyp prompt` keep working.
    let response = if state.is_authorized_operator(&headers) {
        state
            .coordinator
            .decide_as_operator(&id, body, current_time_ms())
            .await?
    } else if let Some(cap_token) = extract_token_header_first(&headers, &query) {
        state
            .coordinator
            .decide(&id, &cap_token, body, current_time_ms())
            .await?
    } else {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "operator authentication required",
        ));
    };
    Ok(Json(response))
}

async fn get_escalation_relay(
    State(state): State<ControlState>,
    Path(id): Path<String>,
    Query(query): Query<TokenQuery>,
    headers: HeaderMap,
) -> Result<Json<EscalationDetail>, ApiError> {
    let token = extract_token_query_first(&headers, &query)
        .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "missing capability token"))?;

    let detail = state
        .coordinator
        .get_detail(&id, &token, current_time_ms())?;
    Ok(Json(detail))
}

async fn post_decide_relay(
    State(state): State<ControlState>,
    Path(id): Path<String>,
    Query(query): Query<TokenQuery>,
    headers: HeaderMap,
    Json(body): Json<DecisionRequest>,
) -> Result<Json<DecisionResponse>, ApiError> {
    let token = extract_token_header_first(&headers, &query)
        .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "missing capability token"))?;

    let response = state
        .coordinator
        .decide(&id, &token, body, current_time_ms())
        .await?;
    Ok(Json(response))
}

async fn ws_events(
    State(state): State<ControlState>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    // Ticket upgrades are browser-only, so they must carry an Origin (already validated as
    // loopback by the guard). The ticket is consumed atomically here, before the upgrade.
    let ticket_ok = headers.contains_key(ORIGIN)
        && offered_ws_ticket(&headers)
            .is_some_and(|t| state.consume_ws_ticket(&t, current_time_ms()));
    if !ticket_ok && !state.is_authorized_operator(&headers) {
        return ApiError::new(StatusCode::UNAUTHORIZED, "operator authentication required")
            .into_response();
    }
    // Only ever select the fixed protocol name, so the ticket is never echoed back.
    ws.protocols([WS_PROTOCOL])
        .on_upgrade(move |socket| handle_ws_connection(socket, state))
}

fn offered_ws_ticket(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(axum::http::header::SEC_WEBSOCKET_PROTOCOL)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .find_map(|p| p.trim().strip_prefix(WS_TICKET_PROTOCOL_PREFIX))
        .filter(|t| !t.is_empty())
        .map(str::to_owned)
}

/// Security headers for every local control-plane response (dashboard and API): no framing,
/// no referrer leakage, scripts and connections only from this origin.
async fn security_headers(req: Request<AxumBody>, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert(
        axum::http::header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; \
             img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; \
             form-action 'none'; frame-ancestors 'none'",
        ),
    );
    h.insert(
        axum::http::header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        axum::http::header::X_FRAME_OPTIONS,
        HeaderValue::from_static("DENY"),
    );
    h.insert(
        axum::http::header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

async fn handle_ws_connection(socket: WebSocket, state: ControlState) {
    let mut rx = state.coordinator.subscribe();
    let (mut sender, mut receiver) = socket.split();

    loop {
        tokio::select! {
            recv = rx.recv() => {
                let mut event = match recv {
                    Ok(ev) => ev,
                    Err(RecvError::Lagged(skipped)) => WsServerEvent::Lagged { skipped },
                    Err(RecvError::Closed) => break,
                };

                // Strip raw `?token=` capability URLs from WebSocket EscalationSummary broadcasts.
                if let WsServerEvent::EscalationCreated {
                    escalation: ref mut summary,
                } = event
                {
                    summary.capability_path = None;
                }

                let Ok(json) = serde_json::to_string(&event) else {
                    continue;
                };

                if sender.send(Message::Text(json.into())).await.is_err() {
                    break;
                }
            }
            incoming = receiver.next() => {
                match incoming {
                    Some(Ok(Message::Ping(payload))) => {
                        if sender.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    Some(Ok(_)) => {}
                }
            }
        }
    }
}

async fn delegate_static(fallback: Router, req: Request<AxumBody>) -> Response {
    match fallback.oneshot(req).await {
        Ok(res) => res,
        Err(infallible) => match infallible {},
    }
}

async fn not_found_handler() -> impl IntoResponse {
    ApiError::new(StatusCode::NOT_FOUND, "not found")
}

async fn relay_forbidden_handler() -> impl IntoResponse {
    ApiError::new(
        StatusCode::FORBIDDEN,
        "endpoint is not exposed on the public relay",
    )
}

fn operator_token_candidates(headers: &HeaderMap) -> Vec<String> {
    let explicit = headers
        .get(OPERATOR_TOKEN_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    explicit
        .into_iter()
        .chain(extract_bearer_token(headers))
        .collect()
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(AUTHORIZATION)?.to_str().ok()?;
    let trimmed = raw.trim();
    if trimmed.len() < 7 {
        return None;
    }
    let (scheme, rest) = trimmed.split_at(7);
    if !scheme.eq_ignore_ascii_case("bearer ") {
        return None;
    }
    let token = rest.trim();
    if token.is_empty() {
        None
    } else {
        Some(token.to_owned())
    }
}

fn extract_query_token(query: &TokenQuery) -> Option<String> {
    query
        .token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn extract_token_query_first(headers: &HeaderMap, query: &TokenQuery) -> Option<String> {
    extract_query_token(query).or_else(|| extract_bearer_token(headers))
}

fn extract_token_header_first(headers: &HeaderMap, query: &TokenQuery) -> Option<String> {
    extract_bearer_token(headers).or_else(|| extract_query_token(query))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use hyperion_core::{AuditLedger, CapabilityTokenService};

    use super::{ControlState, MAX_OUTSTANDING_WS_TICKETS, WS_TICKET_TTL_MS};
    use crate::escalate::EscalationCoordinator;

    fn state() -> ControlState {
        let ledger = Arc::new(AuditLedger::open_in_memory().expect("ledger"));
        let tokens = Arc::new(CapabilityTokenService::generate());
        ControlState::new(Arc::new(EscalationCoordinator::new(ledger, tokens)))
    }

    #[tokio::test]
    async fn dashboard_code_redeems_once_with_no_store_and_rejects_reuse() {
        use axum::body::{Body, to_bytes};
        use axum::http::{Request, StatusCode};
        use tower::ServiceExt as _;

        let state = state().with_allowed_port(8788);
        let code = state.mint_dashboard_code().expect("dashboard code");
        let file = tempfile::NamedTempFile::new().expect("handoff file");
        let path = file.path().to_owned();
        assert!(state.register_dashboard_handoff(&code, file));
        assert!(
            state.mint_dashboard_code().is_none(),
            "only one outstanding code"
        );
        let app = super::local_router(state.clone(), None);
        let request = |code: &str, origin: &str| {
            Request::post("/api/dashboard-session")
                .header("Host", "127.0.0.1:8788")
                .header("Origin", origin)
                .header("Content-Type", "application/json")
                .body(Body::from(serde_json::json!({ "code": code }).to_string()))
                .expect("request")
        };

        let blocked = app
            .clone()
            .oneshot(request(&code, "http://localhost:8788"))
            .await
            .expect("response");
        assert_eq!(blocked.status(), StatusCode::UNAUTHORIZED);
        let rejected = app
            .clone()
            .oneshot(request(&"a".repeat(256), "http://127.0.0.1:8788"))
            .await
            .expect("response");
        assert_eq!(rejected.status(), StatusCode::PAYLOAD_TOO_LARGE);

        let success = app
            .clone()
            .oneshot(request(&code, "http://127.0.0.1:8788"))
            .await
            .expect("response");
        assert_eq!(success.status(), StatusCode::OK);
        assert!(!path.exists(), "redemption removes the launch file");
        assert_eq!(success.headers()["cache-control"], "no-store");
        assert!(!success.headers().contains_key("set-cookie"));
        let body = to_bytes(success.into_body(), 128)
            .await
            .expect("read response");
        let json: serde_json::Value = serde_json::from_slice(&body).expect("JSON");
        assert!(state.verify_operator_token(json["token"].as_str().expect("operator token")));

        let replay = app
            .oneshot(request(&code, "http://127.0.0.1:8788"))
            .await
            .expect("response");
        assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
        let body = to_bytes(replay.into_body(), 128)
            .await
            .expect("read response");
        assert!(!String::from_utf8_lossy(&body).contains(state.operator_token()));

        let relay = super::relay_router(state, None);
        let response = relay
            .oneshot(request(&code, "http://127.0.0.1:8788"))
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn unused_dashboard_handoff_is_removed_at_expiry() {
        let state = state();
        let code = state.mint_dashboard_code().expect("dashboard code");
        let file = tempfile::NamedTempFile::new().expect("handoff file");
        let path = file.path().to_owned();
        let expires = super::Instant::now() + super::Duration::from_millis(100);
        state
            .dashboard_code
            .lock()
            .expect("code lock")
            .as_mut()
            .expect("pending code")
            .expires = expires;
        assert!(state.register_dashboard_handoff(&code, file));
        assert!(path.exists());
        tokio::time::timeout(super::Duration::from_secs(2), async {
            while path.exists() {
                tokio::time::sleep(super::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("expiry removes the launch file without a request");
        assert!(!state.consume_dashboard_code(&code));
    }

    #[test]
    fn dashboard_code_rejects_expiry_and_wrong_codes() {
        let state = state();
        let code = state.mint_dashboard_code().expect("dashboard code");
        let mut wrong = code.to_string();
        let substitute = if wrong.starts_with('a') { "b" } else { "a" };
        wrong.replace_range(..1, substitute);
        assert!(
            !state.consume_dashboard_code(&wrong),
            "same-length wrong code"
        );
        assert!(
            state.consume_dashboard_code(&code),
            "wrong code must not consume the correct one"
        );
        let expired = state.mint_dashboard_code().expect("dashboard code");
        {
            let mut pending = state.dashboard_code.lock().expect("code lock");
            pending.as_mut().expect("pending code").expires = std::time::Instant::now();
        }
        assert!(!state.consume_dashboard_code(&expired));
        assert!(state.dashboard_code.lock().expect("code lock").is_none());
    }

    #[test]
    fn dashboard_code_fails_closed_when_storage_is_unavailable() {
        let state = state();
        let code = state.mint_dashboard_code().expect("dashboard code");
        let pending = Arc::clone(&state.dashboard_code);
        std::thread::spawn(move || {
            let _guard = pending.lock().expect("lock");
            panic!("poison code storage for this test");
        })
        .join()
        .expect_err("thread must panic");
        assert!(!state.consume_dashboard_code(&code));
        assert!(state.mint_dashboard_code().is_none());
    }

    #[tokio::test]
    async fn persisted_audit_token_cannot_decide_or_mint_dashboard_tickets() {
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use tower::ServiceExt as _;

        let app = super::local_router(state().with_audit_token("audit-only"), None);
        for (method, route, status) in [
            ("GET", "/api/audit", StatusCode::OK),
            ("POST", "/api/ws-ticket", StatusCode::UNAUTHORIZED),
            (
                "POST",
                "/api/escalations/esc_1/decide",
                StatusCode::UNAUTHORIZED,
            ),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(route)
                        .header("Authorization", "Bearer audit-only")
                        .header("Content-Type", "application/json")
                        .body(Body::from(r#"{"action":"approve"}"#))
                        .expect("request"),
                )
                .await
                .expect("response");
            assert_eq!(response.status(), status);
        }
    }

    #[test]
    fn ws_ticket_is_single_use_short_lived_and_bounded() {
        let state = state();
        let now = 1_000_000;

        let ticket = state.mint_ws_ticket(now).expect("mint");
        assert!(state.consume_ws_ticket(&ticket, now + 1));
        assert!(
            !state.consume_ws_ticket(&ticket, now + 2),
            "replay must fail"
        );

        // Expired tickets are rejected (and removed even on a failed redemption).
        let ticket = state.mint_ws_ticket(now).expect("mint");
        assert!(!state.consume_ws_ticket(&ticket, now + WS_TICKET_TTL_MS));
        assert!(!state.consume_ws_ticket(&ticket, now + 1));

        // Outstanding tickets are capped; expired ones free their slots.
        for _ in 0..MAX_OUTSTANDING_WS_TICKETS {
            assert!(state.mint_ws_ticket(now).is_some());
        }
        assert!(state.mint_ws_ticket(now).is_none(), "cap must hold");
        assert!(state.mint_ws_ticket(now + WS_TICKET_TTL_MS + 1).is_some());
    }

    #[tokio::test]
    async fn relay_router_sets_security_headers() {
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use tower::ServiceExt as _;

        let app = super::relay_router(state(), None);

        // Allowed relay path (missing token -> 401) still carries security headers
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/escalations/esc_1")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("response");
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        assert!(
            res.headers()
                .get("content-security-policy")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.contains("frame-ancestors 'none'"))
        );
        assert_eq!(
            res.headers()
                .get("referrer-policy")
                .and_then(|v| v.to_str().ok()),
            Some("no-referrer")
        );
        assert_eq!(
            res.headers()
                .get("x-content-type-options")
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        assert_eq!(
            res.headers()
                .get("cache-control")
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );

        // Blocked relay path (403) also carries security headers
        let forbidden = app
            .oneshot(
                Request::builder()
                    .uri("/api/audit")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("response");
        assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
        assert!(forbidden.headers().contains_key("content-security-policy"));
        assert!(forbidden.headers().contains_key("referrer-policy"));
        assert!(forbidden.headers().contains_key("x-content-type-options"));
        assert_eq!(
            forbidden
                .headers()
                .get("cache-control")
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
    }
}
