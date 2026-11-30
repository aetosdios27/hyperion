use std::sync::Arc;

use axum::Json;
use axum::Router;
use axum::body::Body as AxumBody;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use futures_util::{SinkExt, StreamExt};
use hyperion_core::{
    AuditFeedResponse, DecisionRequest, DecisionResponse, EscalationDetail, HealthResponse,
    WsServerEvent, is_relay_allowed_path,
};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast::error::RecvError;
use tower::ServiceExt as _;

use crate::error::ProxyError;
use crate::escalate::{EscalationCoordinator, current_time_ms};

const DEFAULT_AUDIT_LIMIT: usize = 100;
const MAX_AUDIT_LIMIT: usize = 500;

/// Shared state for both the local control plane and the public relay router.
#[derive(Clone)]
pub struct ControlState {
    pub coordinator: Arc<EscalationCoordinator>,
    pub version: String,
}

impl ControlState {
    pub fn new(coordinator: Arc<EscalationCoordinator>) -> Self {
        Self {
            coordinator,
            version: env!("CARGO_PKG_VERSION").to_owned(),
        }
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
pub fn local_router(state: ControlState, static_fallback: Option<Router>) -> Router {
    let router = Router::new()
        .route("/api/health", get(get_health))
        .route("/api/audit", get(get_audit))
        .route("/api/events", get(ws_events))
        .route("/api/escalations/{id}", get(get_escalation))
        .route("/api/escalations/{id}/decide", post(post_decide))
        .with_state(state);

    match static_fallback {
        Some(fallback) => router.fallback_service(fallback),
        None => router.fallback(not_found_handler),
    }
}

/// Builds the strictly scoped public `--relay` router.
///
/// ONLY exposes token-gated escalation endpoints and static escalation UI assets.
/// Explicitly rejects `/api/audit`, `/api/events`, `/api/health`, `/`, and any other
/// path with `403 Forbidden` so no one with the relay hostname can scrape pending
/// capability tokens.
pub fn relay_router(state: ControlState, static_fallback: Option<Router>) -> Router {
    let mut router = Router::new()
        .route("/api/escalations/{id}", get(get_escalation))
        .route("/api/escalations/{id}/decide", post(post_decide))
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

async fn get_audit(
    State(state): State<ControlState>,
    Query(query): Query<AuditQuery>,
) -> Result<Json<AuditFeedResponse>, ApiError> {
    let limit = query
        .limit
        .unwrap_or(DEFAULT_AUDIT_LIMIT)
        .min(MAX_AUDIT_LIMIT);
    let ledger = state.coordinator.ledger();
    let events = ledger
        .list_audit_events(limit)
        .map_err(ProxyError::Ledger)?;
    let pending_escalations = ledger
        .list_pending_escalations()
        .map_err(ProxyError::Ledger)?;

    Ok(Json(AuditFeedResponse {
        events,
        pending_escalations,
    }))
}

async fn get_escalation(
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

async fn post_decide(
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
        .decide(&id, &token, body, current_time_ms())?;
    Ok(Json(response))
}

async fn ws_events(State(state): State<ControlState>, ws: WebSocketUpgrade) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_ws_connection(socket, state))
}

async fn handle_ws_connection(socket: WebSocket, state: ControlState) {
    let mut rx = state.coordinator.subscribe();
    let (mut sender, mut receiver) = socket.split();

    loop {
        tokio::select! {
            recv = rx.recv() => {
                let event = match recv {
                    Ok(ev) => ev,
                    Err(RecvError::Lagged(skipped)) => WsServerEvent::Lagged { skipped },
                    Err(RecvError::Closed) => break,
                };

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

fn extract_bearer_token(headers: &HeaderMap) -> Option<String> {
    let raw = headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?;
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
