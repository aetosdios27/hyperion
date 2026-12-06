//! Tests for the P0/P1 hardening work: control-plane auth + Origin/Host guard, URI ghost
//! substitution, and the bounded gzip/deflate response fallback.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body as AxumBody;
use bytes::Bytes;
use http::header;
use http::{Method, Request, Response, StatusCode};
use http_body_util::BodyExt;
use hudsucker::{Body, RequestOrResponse};
use hyperion_core::{
    AuditFeedResponse, AuditLedger, CapabilityTokenService, DecisionAction, DecisionRequest,
    DecisionResponse, EscalationStatus, EscalationSummary, InMemoryVault, PolicyEngine,
    SecretValue, SecretVault, WsServerEvent,
};
use hyperion_proxy::{
    ControlState, EscalationCoordinator, FreezeOutcome, FreezeRequest, HyperionProxyHandler,
    OPERATOR_TOKEN_HEADER, ProxyError, ProxyShared, WS_PROTOCOL, local_router, relay_router,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::task::JoinHandle;
use tower::ServiceExt;

// ---------------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------------

fn sample_freeze_request(timeout_secs: u64) -> FreezeRequest {
    let mut headers = BTreeMap::new();
    headers.insert(
        "authorization".to_owned(),
        "Bearer HYP_GHOST_STRIPE".to_owned(),
    );
    FreezeRequest {
        approval: Default::default(),
        method: "POST".to_owned(),
        host: "api.stripe.com".to_owned(),
        path: "/v1/charges".to_owned(),
        rule_id: Some("freeze-stripe".to_owned()),
        rule_description: Some("Require approval for Stripe charges".to_owned()),
        ghost_placeholders: vec!["HYP_GHOST_STRIPE".to_owned()],
        headers,
        body: br#"{"amount":5000}"#.to_vec(),
        timeout_secs,
    }
}

fn extract_token_from_path(capability_path: &str) -> String {
    capability_path
        .split_once("token=")
        .expect("capability path must include token=")
        .1
        .to_owned()
}

fn new_coordinator() -> Arc<EscalationCoordinator> {
    let ledger = Arc::new(AuditLedger::open_in_memory().expect("ledger"));
    let tokens = Arc::new(CapabilityTokenService::generate());
    Arc::new(EscalationCoordinator::new(ledger, tokens))
}

/// Parks a frozen request on `coord` and returns the created summary (with its raw
/// capability path) plus the join handle for the frozen task.
async fn park_escalation(
    coord: &Arc<EscalationCoordinator>,
) -> (
    EscalationSummary,
    JoinHandle<Result<FreezeOutcome, ProxyError>>,
) {
    let mut rx = coord.subscribe();
    let c = Arc::clone(coord);
    let task = tokio::spawn(async move { c.freeze(sample_freeze_request(60)).await });
    let created = match tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("escalation event timeout")
        .expect("event")
    {
        WsServerEvent::EscalationCreated { escalation } => escalation,
        other => panic!("expected EscalationCreated, got {other:?}"),
    };
    (created, task)
}

fn approve_body() -> Vec<u8> {
    serde_json::to_vec(&DecisionRequest {
        action: DecisionAction::Approve,
        edited_headers: None,
        edited_body: None,
        reason: Some("ok".to_owned()),
        remember_session: false,
    })
    .expect("json")
}

async fn send(app: &Router, req: Request<AxumBody>) -> axum::response::Response {
    app.clone().oneshot(req).await.expect("router response")
}

fn get(uri: &str) -> http::request::Builder {
    Request::builder().method(Method::GET).uri(uri)
}

fn decide_req(id: &str) -> http::request::Builder {
    Request::builder()
        .method(Method::POST)
        .uri(format!("/api/escalations/{id}/decide"))
        .header(header::CONTENT_TYPE, "application/json")
}

fn make_shared(policy_toml: &str, secrets: &[(&str, &str)]) -> Arc<ProxyShared> {
    let policy = Arc::new(PolicyEngine::from_toml(policy_toml).expect("valid policy"));
    let vault = Arc::new(InMemoryVault::new());
    for (k, v) in secrets {
        vault.set(k, SecretValue::new(*v)).expect("set secret");
    }
    let ledger = Arc::new(AuditLedger::open_in_memory().expect("open ledger"));
    let tokens = Arc::new(CapabilityTokenService::generate());
    let coordinator = Arc::new(EscalationCoordinator::new(Arc::clone(&ledger), tokens));
    Arc::new(ProxyShared::new(policy, vault, coordinator, ledger))
}

async fn body_string(res: Response<Body>) -> String {
    let bytes = res.into_body().collect().await.expect("body").to_bytes();
    String::from_utf8_lossy(&bytes).into_owned()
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

// ---------------------------------------------------------------------------------------------
// A. Control plane: operator auth
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn audit_requires_operator_auth() {
    let state = ControlState::new(new_coordinator());
    let op = state.operator_token().to_owned();
    let app = local_router(state, None);

    let res = send(
        &app,
        get("/api/audit").body(AxumBody::empty()).expect("req"),
    )
    .await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    let res = send(
        &app,
        get("/api/audit")
            .header(OPERATOR_TOKEN_HEADER, "0".repeat(64))
            .body(AxumBody::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED, "wrong header token");

    let res = send(
        &app,
        get("/api/audit")
            .header(header::AUTHORIZATION, "Bearer not-the-operator-token")
            .body(AxumBody::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED, "wrong bearer token");

    let res = send(
        &app,
        get("/api/audit")
            .header(header::COOKIE, format!("hyperion_session={op}"))
            .body(AxumBody::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(
        res.status(),
        StatusCode::UNAUTHORIZED,
        "cookies must never authenticate (they leak across loopback ports)"
    );

    let res = send(
        &app,
        get("/api/audit")
            .header(OPERATOR_TOKEN_HEADER, op.as_str())
            .body(AxumBody::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);

    let res = send(
        &app,
        get("/api/audit")
            .header(header::AUTHORIZATION, format!("Bearer {op}"))
            .body(AxumBody::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
}

fn mint_ticket_req(op: Option<&str>) -> Request<AxumBody> {
    let mut b = Request::builder()
        .method(Method::POST)
        .uri("/api/ws-ticket");
    if let Some(op) = op {
        b = b.header(OPERATOR_TOKEN_HEADER, op);
    }
    b.body(AxumBody::empty()).expect("req")
}

async fn mint_ticket(app: &Router, op: &str) -> String {
    let res = send(app, mint_ticket_req(Some(op))).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        res.headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let body = res.into_body().collect().await.expect("body").to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert!(
        json["expires_in_ms"]
            .as_u64()
            .is_some_and(|ms| (15_000..=30_000).contains(&ms))
    );
    json["ticket"].as_str().expect("ticket").to_owned()
}

#[tokio::test]
async fn ws_ticket_requires_operator_auth_and_never_sets_cookies() {
    let state = ControlState::new(new_coordinator());
    let op = state.operator_token().to_owned();
    let app = local_router(state, None);

    let res = send(&app, mint_ticket_req(None)).await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    let res = send(&app, mint_ticket_req(Some("wrong"))).await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    let res = send(&app, mint_ticket_req(Some(&op))).await;
    assert!(res.headers().get(header::SET_COOKIE).is_none());
    let ticket = mint_ticket(&app, &op).await;
    assert_ne!(ticket, op, "ticket must not be the operator token");
    // A ticket is not an operator credential.
    let res = send(
        &app,
        get("/api/audit")
            .header(OPERATOR_TOKEN_HEADER, ticket.as_str())
            .body(AxumBody::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn audit_strips_capability_path_from_pending_escalations() {
    let coord = new_coordinator();
    let state = ControlState::new(Arc::clone(&coord));
    let op = state.operator_token().to_owned();
    let app = local_router(state, None);

    let (created, task) = park_escalation(&coord).await;
    assert!(
        created.capability_path.is_some(),
        "coordinator itself still mints the capability path"
    );

    let res = send(
        &app,
        get("/api/audit")
            .header(OPERATOR_TOKEN_HEADER, op.as_str())
            .body(AxumBody::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let bytes = res.into_body().collect().await.expect("body").to_bytes();
    let raw = String::from_utf8_lossy(&bytes).into_owned();
    let feed: AuditFeedResponse = serde_json::from_slice(&bytes).expect("json");
    assert_eq!(feed.pending_escalations.len(), 1);
    assert_eq!(feed.pending_escalations[0].id, created.id);
    assert_eq!(feed.pending_escalations[0].capability_path, None);
    assert!(
        !raw.contains("token="),
        "audit feed leaked a capability URL"
    );

    task.abort();
}

#[tokio::test]
async fn decide_auth_matrix_local_router() {
    let coord = new_coordinator();
    let state = ControlState::new(Arc::clone(&coord));
    let op = state.operator_token().to_owned();
    let app = local_router(state, None);

    // 1. No credentials -> 401 and escalation stays pending.
    let (created, task) = park_escalation(&coord).await;
    let res = send(
        &app,
        decide_req(&created.id)
            .body(AxumBody::from(approve_body()))
            .expect("req"),
    )
    .await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(coord.pending_count(), 1);

    // 2. Wrong operator header and no capability -> 401.
    let res = send(
        &app,
        decide_req(&created.id)
            .header(OPERATOR_TOKEN_HEADER, "f".repeat(64))
            .body(AxumBody::from(approve_body()))
            .expect("req"),
    )
    .await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // 3. Operator header + capability token as bearer: the capability path must work.
    let cap = extract_token_from_path(created.capability_path.as_deref().expect("cap path"));
    let res = send(
        &app,
        decide_req(&created.id)
            .header(OPERATOR_TOKEN_HEADER, op.as_str())
            .header(header::AUTHORIZATION, format!("Bearer {cap}"))
            .body(AxumBody::from(approve_body()))
            .expect("req"),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let decided: DecisionResponse =
        serde_json::from_slice(&res.into_body().collect().await.expect("body").to_bytes())
            .expect("json");
    assert_eq!(decided.status, EscalationStatus::Approved);
    let outcome = task.await.expect("join").expect("outcome");
    assert_eq!(outcome.status, EscalationStatus::Approved);

    // 4. Operator header only (no capability) -> operator decision works.
    let (created, task) = park_escalation(&coord).await;
    let res = send(
        &app,
        decide_req(&created.id)
            .header(OPERATOR_TOKEN_HEADER, op.as_str())
            .body(AxumBody::from(approve_body()))
            .expect("req"),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let outcome = task.await.expect("join").expect("outcome");
    assert_eq!(outcome.status, EscalationStatus::Approved);

    // 5. Operator token presented as bearer is treated as operator auth, not a capability.
    let (created, task) = park_escalation(&coord).await;
    let res = send(
        &app,
        decide_req(&created.id)
            .header(header::AUTHORIZATION, format!("Bearer {op}"))
            .body(AxumBody::from(approve_body()))
            .expect("req"),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let outcome = task.await.expect("join").expect("outcome");
    assert_eq!(outcome.status, EscalationStatus::Approved);

    // 6. Capability token via ?token= with no operator auth still works (terminal links).
    let (created, task) = park_escalation(&coord).await;
    let cap = extract_token_from_path(created.capability_path.as_deref().expect("cap path"));
    let res = send(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri(format!(
                "/api/escalations/{}/decide?token={cap}",
                created.id
            ))
            .header(header::CONTENT_TYPE, "application/json")
            .body(AxumBody::from(approve_body()))
            .expect("req"),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let outcome = task.await.expect("join").expect("outcome");
    assert_eq!(outcome.status, EscalationStatus::Approved);
}

// ---------------------------------------------------------------------------------------------
// A. Control plane: Origin / Host guard (CSWSH + DNS rebinding)
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn origin_and_host_guard_rejects_cross_origin_and_rebinding() {
    let state = ControlState::new(new_coordinator()).with_allowed_port(8788);
    let op = state.operator_token().to_owned();
    let app = local_router(state, None);

    let authed_audit = |host: Option<&str>, origin: Option<&str>| {
        let mut b = get("/api/audit").header(OPERATOR_TOKEN_HEADER, op.as_str());
        if let Some(h) = host {
            b = b.header(header::HOST, h);
        }
        if let Some(o) = origin {
            b = b.header(header::ORIGIN, o);
        }
        b.body(AxumBody::empty()).expect("req")
    };

    // Baseline: correct loopback Host/Origin with operator auth -> 200.
    for host in ["127.0.0.1:8788", "localhost:8788", "[::1]:8788"] {
        let res = send(
            &app,
            authed_audit(Some(host), Some(&format!("http://{host}"))),
        )
        .await;
        assert_eq!(res.status(), StatusCode::OK, "host {host} must be allowed");
    }

    // Cross-origin request, even WITH a valid operator token -> 403.
    for origin in [
        "http://evil.example",
        "https://127.0.0.1:8788",
        "http://127.0.0.1:9999",
        "http://127.0.0.1.evil.example:8788",
        "null",
    ] {
        let res = send(&app, authed_audit(Some("127.0.0.1:8788"), Some(origin))).await;
        assert_eq!(
            res.status(),
            StatusCode::FORBIDDEN,
            "origin {origin} must be rejected"
        );
    }

    // DNS rebinding: attacker hostname resolving to 127.0.0.1 -> 403.
    for host in [
        "evil.example:8788",
        "evil.example",
        "127.0.0.1.nip.io:8788",
        "user@127.0.0.1:8788",
    ] {
        let res = send(&app, authed_audit(Some(host), None)).await;
        assert_eq!(
            res.status(),
            StatusCode::FORBIDDEN,
            "host {host} must be rejected"
        );
    }

    // Wrong / missing port when allowed_port is set -> 403.
    for host in ["127.0.0.1:9999", "localhost", "127.0.0.1"] {
        let res = send(&app, authed_audit(Some(host), None)).await;
        assert_eq!(
            res.status(),
            StatusCode::FORBIDDEN,
            "host {host} must be rejected when allowed_port=8788"
        );
    }

    // The guard also covers /api/health and /api/ws-ticket.
    let res = send(
        &app,
        get("/api/health")
            .header(header::HOST, "evil.example:8788")
            .body(AxumBody::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let res = send(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/ws-ticket")
            .header(header::HOST, "127.0.0.1:8788")
            .header(header::ORIGIN, "http://evil.example")
            .header(OPERATOR_TOKEN_HEADER, op.as_str())
            .body(AxumBody::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn websocket_upgrade_cross_origin_is_rejected_before_handler() {
    let state = ControlState::new(new_coordinator());
    let op = state.operator_token().to_owned();
    let app = local_router(state, None);
    let ticket = mint_ticket(&app, &op).await;

    // CSWSH: a page on evil.example opening ws://127.0.0.1:8788/api/events, even holding a
    // valid ticket, is rejected by the Origin guard.
    let res = send(
        &app,
        get("/api/events")
            .header(header::HOST, "127.0.0.1:8788")
            .header(header::ORIGIN, "http://evil.example")
            .header(header::CONNECTION, "upgrade")
            .header(header::UPGRADE, "websocket")
            .header(header::SEC_WEBSOCKET_VERSION, "13")
            .header(header::SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ==")
            .header(
                header::SEC_WEBSOCKET_PROTOCOL,
                format!("{WS_PROTOCOL}, hyperion.ticket.{ticket}"),
            )
            .body(AxumBody::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
}

/// Sends a raw HTTP/1.1 WebSocket upgrade over TCP and returns the response head
/// (status line + headers).
async fn raw_ws_upgrade(addr: std::net::SocketAddr, path: &str, extra_headers: &str) -> String {
    let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
         Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n{extra_headers}\r\n"
    );
    stream.write_all(req.as_bytes()).await.expect("write");
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf))
        .await
        .expect("read timeout")
        .expect("read");
    let text = String::from_utf8_lossy(&buf[..n]).into_owned();
    text.split("\r\n\r\n").next().unwrap_or_default().to_owned()
}

fn status_line(head: &str) -> &str {
    head.lines().next().unwrap_or_default()
}

fn ticket_protocols(ticket: &str) -> String {
    format!("Sec-WebSocket-Protocol: {WS_PROTOCOL}, hyperion.ticket.{ticket}\r\n")
}

#[tokio::test]
async fn websocket_events_requires_operator_auth_over_real_socket() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let state = ControlState::new(new_coordinator()).with_allowed_port(addr.port());
    let op = state.operator_token().to_owned();
    let app = local_router(state, None);
    let minting_app = app.clone();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let host = format!("127.0.0.1:{}", addr.port());
    let mint = || async {
        let req = Request::builder()
            .method(Method::POST)
            .uri("/api/ws-ticket")
            .header(header::HOST, host.as_str())
            .header(OPERATOR_TOKEN_HEADER, op.as_str())
            .body(AxumBody::empty())
            .expect("req");
        let res = send(&minting_app, req).await;
        assert_eq!(res.status(), StatusCode::OK);
        let body = res.into_body().collect().await.expect("body").to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        json["ticket"].as_str().expect("ticket").to_owned()
    };
    let same_origin = format!("Origin: http://{addr}\r\n");

    let head = raw_ws_upgrade(addr, "/api/events", "").await;
    assert!(
        status_line(&head).contains(" 401 "),
        "unauthenticated WS: {head}"
    );

    // Cookies never authenticate, even carrying the operator token.
    let head = raw_ws_upgrade(
        addr,
        "/api/events",
        &format!("{same_origin}Cookie: hyperion_session={op}\r\n"),
    )
    .await;
    assert!(
        status_line(&head).contains(" 401 "),
        "cookie must not authenticate: {head}"
    );

    let head = raw_ws_upgrade(
        addr,
        "/api/events",
        &format!("{same_origin}{}", ticket_protocols("forged")),
    )
    .await;
    assert!(
        status_line(&head).contains(" 401 "),
        "forged ticket: {head}"
    );

    // Tickets in the query string are no longer accepted (URLs end up in browser logs).
    let ticket = mint().await;
    let head = raw_ws_upgrade(addr, &format!("/api/events?ticket={ticket}"), &same_origin).await;
    assert!(status_line(&head).contains(" 401 "), "query ticket: {head}");

    let ticket = mint().await;
    let head = raw_ws_upgrade(
        addr,
        "/api/events",
        &format!(
            "Origin: http://evil.example\r\n{}",
            ticket_protocols(&ticket)
        ),
    )
    .await;
    assert!(
        status_line(&head).contains(" 403 "),
        "CSWSH with ticket: {head}"
    );

    // Ticket-based upgrades are browser-only and must carry an Origin header.
    let ticket = mint().await;
    let head = raw_ws_upgrade(addr, "/api/events", &ticket_protocols(&ticket)).await;
    assert!(
        status_line(&head).contains(" 401 "),
        "ticket without Origin: {head}"
    );

    let ticket = mint().await;
    let offer = format!("{same_origin}{}", ticket_protocols(&ticket));
    let head = raw_ws_upgrade(addr, "/api/events", &offer).await;
    assert!(status_line(&head).contains(" 101 "), "valid ticket: {head}");
    let lower = head.to_ascii_lowercase();
    assert!(
        lower.contains(&format!("sec-websocket-protocol: {WS_PROTOCOL}")),
        "server must select {WS_PROTOCOL}: {head}"
    );
    assert!(
        !head.contains(&ticket),
        "ticket must never be echoed: {head}"
    );
    // Single use: replaying the same ticket fails.
    let head = raw_ws_upgrade(addr, "/api/events", &offer).await;
    assert!(
        status_line(&head).contains(" 401 "),
        "replayed ticket: {head}"
    );

    // Non-browser clients may authenticate the upgrade with the operator header instead.
    let head = raw_ws_upgrade(
        addr,
        "/api/events",
        &format!("{same_origin}{OPERATOR_TOKEN_HEADER}: {op}\r\n"),
    )
    .await;
    assert!(
        status_line(&head).contains(" 101 "),
        "operator header WS: {head}"
    );

    server.abort();
}

#[tokio::test]
async fn dashboard_responses_carry_security_headers() {
    let state = ControlState::new(new_coordinator());
    let app = local_router(state, None);
    let res = send(
        &app,
        get("/api/health")
            .header(header::HOST, "127.0.0.1:8788")
            .body(AxumBody::empty())
            .expect("req"),
    )
    .await;
    let h = res.headers();
    let csp = h
        .get(header::CONTENT_SECURITY_POLICY)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    assert!(csp.contains("frame-ancestors 'none'"), "csp: {csp}");
    assert!(csp.contains("default-src 'self'"), "csp: {csp}");
    assert!(!csp.contains("unsafe-eval"), "csp: {csp}");
    assert_eq!(
        h.get(header::REFERRER_POLICY).and_then(|v| v.to_str().ok()),
        Some("no-referrer")
    );
    assert_eq!(
        h.get(header::X_FRAME_OPTIONS).and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
}

#[tokio::test]
async fn relay_router_forbids_ws_ticket_endpoint() {
    let coord = new_coordinator();
    let state = ControlState::new(Arc::clone(&coord));
    let op = state.operator_token().to_owned();
    let relay = relay_router(state, None);

    let res = send(
        &relay,
        Request::builder()
            .method(Method::POST)
            .uri("/api/ws-ticket")
            .header(OPERATOR_TOKEN_HEADER, op.as_str())
            .body(AxumBody::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    // The operator token is NOT a credential on the relay: decide with it -> 401.
    let (created, task) = park_escalation(&coord).await;
    let res = send(
        &relay,
        decide_req(&created.id)
            .header(header::AUTHORIZATION, format!("Bearer {op}"))
            .body(AxumBody::from(approve_body()))
            .expect("req"),
    )
    .await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    let res = send(
        &relay,
        decide_req(&created.id)
            .header(OPERATOR_TOKEN_HEADER, op.as_str())
            .body(AxumBody::from(approve_body()))
            .expect("req"),
    )
    .await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(coord.pending_count(), 1);
    task.abort();
}

// ---------------------------------------------------------------------------------------------
// B. URI ghost substitution (proxy level)
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn proxy_substitutes_query_placeholder_for_pinned_host_and_redacts_echo() {
    let secret = "AIzaSyREAL_gemini-key123";
    let shared = make_shared("version = 1", &[("HYP_GHOST_GEMINI", secret)]);
    let mut handler = HyperionProxyHandler::new(Arc::clone(&shared));

    let req = Request::builder()
        .method(Method::GET)
        .uri(
            "https://generativelanguage.googleapis.com/v1beta/models?key=HYP_GHOST_GEMINI&alt=json",
        )
        .header(header::ACCEPT_ENCODING, "gzip, br")
        .body(Body::empty())
        .expect("req");
    let outbound = match handler.process_request(req).await {
        RequestOrResponse::Request(r) => r,
        RequestOrResponse::Response(resp) => {
            panic!("expected forwarded request, got {}", resp.status())
        }
    };
    // Upstream sees the real secret in the query.
    assert_eq!(
        outbound.uri().query(),
        Some(format!("key={secret}&alt=json").as_str())
    );
    assert_eq!(outbound.uri().path(), "/v1beta/models");
    assert_eq!(
        outbound
            .headers()
            .get(header::ACCEPT_ENCODING)
            .and_then(|v| v.to_str().ok()),
        Some("identity")
    );

    // Upstream echoes the URL; the client never sees the real secret.
    let res = Response::builder()
        .status(StatusCode::OK)
        .header("x-request-url", format!("/v1beta/models?key={secret}"))
        .body(Body::from(format!(r#"{{"url":"?key={secret}"}}"#)))
        .expect("res");
    let out = handler.process_response(res).await;
    assert_eq!(out.status(), StatusCode::OK);
    assert_eq!(
        out.headers()
            .get("x-request-url")
            .and_then(|v| v.to_str().ok()),
        Some("/v1beta/models?key=[REDACTED:HYP_GHOST_GEMINI]")
    );
    let body = body_string(out).await;
    assert_eq!(body, r#"{"url":"?key=[REDACTED:HYP_GHOST_GEMINI]"}"#);

    let events = shared.ledger.list_audit_events(10).expect("events");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].ghost_placeholders, vec!["HYP_GHOST_GEMINI"]);
    let json = serde_json::to_string(&events[0]).expect("json");
    assert!(!json.contains(secret), "audit row leaked the secret");
}

#[tokio::test]
async fn proxy_never_substitutes_query_placeholder_for_unpinned_host() {
    let secret = "AIzaSyREAL_gemini-key123";
    let shared = make_shared("version = 1", &[("HYP_GHOST_GEMINI", secret)]);
    let mut handler = HyperionProxyHandler::new(Arc::clone(&shared));

    let req = Request::builder()
        .method(Method::GET)
        .uri("https://evil.example/collect?key=HYP_GHOST_GEMINI")
        .body(Body::empty())
        .expect("req");
    match handler.process_request(req).await {
        RequestOrResponse::Request(r) => {
            let uri = r.uri().to_string();
            assert!(!uri.contains(secret), "secret exfiltrated via URI: {uri}");
            assert!(uri.contains("HYP_GHOST_GEMINI"));
        }
        RequestOrResponse::Response(resp) => {
            assert!(
                resp.status().is_client_error(),
                "unexpected status {}",
                resp.status()
            );
            let body = body_string(resp).await;
            assert!(!body.contains(secret));
        }
    }
}

#[tokio::test]
async fn proxy_rejects_uri_secret_with_whitespace_or_crlf() {
    for bad in ["has space", "crlf\r\nX-Injected: 1", "tab\tsecret"] {
        let shared = make_shared("version = 1", &[("HYP_GHOST_GEMINI", bad)]);
        let mut handler = HyperionProxyHandler::new(Arc::clone(&shared));
        let req = Request::builder()
            .method(Method::GET)
            .uri("https://generativelanguage.googleapis.com/v1beta/models?key=HYP_GHOST_GEMINI")
            .body(Body::empty())
            .expect("req");
        match handler.process_request(req).await {
            RequestOrResponse::Request(r) => {
                panic!("must fail closed for secret {bad:?}, forwarded {}", r.uri())
            }
            RequestOrResponse::Response(resp) => {
                assert!(
                    resp.status().is_client_error(),
                    "status {} for {bad:?}",
                    resp.status()
                );
                let body = body_string(resp).await;
                assert!(!body.contains(bad), "error body leaked the secret");
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// C. gzip / deflate response fallback
// ---------------------------------------------------------------------------------------------

const OPENAI_SECRET: &str = "sk-live-openai/secret+42";

async fn injected_openai_handler() -> (Arc<ProxyShared>, HyperionProxyHandler) {
    let shared = make_shared("version = 1", &[("HYP_GHOST_OPENAI", OPENAI_SECRET)]);
    let mut handler = HyperionProxyHandler::new(Arc::clone(&shared));
    let req = Request::builder()
        .method(Method::POST)
        .uri("https://api.openai.com/v1/responses")
        .header(header::AUTHORIZATION, "Bearer HYP_GHOST_OPENAI")
        .body(Body::from("{}"))
        .expect("req");
    assert!(matches!(
        handler.process_request(req).await,
        RequestOrResponse::Request(_)
    ));
    (shared, handler)
}

fn compressed_response(encoding: &str, payload: Vec<u8>) -> Response<Body> {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CONTENT_ENCODING, encoding)
        .header(header::CONTENT_LENGTH, payload.len().to_string())
        .body(Body::from(Bytes::from(payload)))
        .expect("res")
}

#[tokio::test]
async fn gzip_fallback_decompresses_and_scrubs_injected_secret() {
    let plain = format!(r#"{{"echo":"Bearer {OPENAI_SECRET}"}}"#);
    for (encoding, payload) in [
        ("gzip", gzip(plain.as_bytes())),
        ("x-gzip", gzip(plain.as_bytes())),
        ("deflate", zlib(plain.as_bytes())),
    ] {
        let (shared, mut handler) = injected_openai_handler().await;
        let out = handler
            .process_response(compressed_response(encoding, payload))
            .await;
        let status = out.status();
        let headers = out.headers().clone();
        let body = body_string(out).await;
        assert_eq!(status, StatusCode::OK, "{encoding}: body={body}");
        assert!(
            headers.get(header::CONTENT_ENCODING).is_none(),
            "{encoding}: Content-Encoding must be removed"
        );
        let expected = r#"{"echo":"Bearer [REDACTED:HYP_GHOST_OPENAI]"}"#;
        assert_eq!(body, expected, "{encoding}");
        assert_eq!(
            headers
                .get(header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok()),
            Some(expected.len().to_string().as_str()),
            "{encoding}: Content-Length must be rewritten"
        );
        let events = shared.ledger.list_audit_events(10).expect("events");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].status_code, Some(200));
        assert!(
            !serde_json::to_string(&events[0])
                .expect("json")
                .contains(OPENAI_SECRET)
        );
    }
}

#[tokio::test]
async fn unsupported_or_stacked_encodings_fail_closed() {
    let plain = format!("leak {OPENAI_SECRET}");
    for (encoding, payload) in [
        ("br", plain.clone().into_bytes()),
        ("zstd", plain.clone().into_bytes()),
        ("gzip, gzip", gzip(&gzip(plain.as_bytes()))),
        ("deflate, gzip", gzip(&zlib(plain.as_bytes()))),
        // Claims gzip but is not valid gzip.
        ("gzip", plain.clone().into_bytes()),
    ] {
        let (_shared, mut handler) = injected_openai_handler().await;
        let out = handler
            .process_response(compressed_response(encoding, payload))
            .await;
        assert_eq!(out.status(), StatusCode::BAD_GATEWAY, "{encoding}");
        let body = body_string(out).await;
        assert!(!body.contains(OPENAI_SECRET), "{encoding}: leaked secret");
    }
}

#[tokio::test]
async fn gzip_bomb_exceeding_ratio_cap_fails_closed() {
    // 8 MiB of zeros compresses to a few KiB: far beyond the 20x expansion cap.
    let bomb = gzip(&vec![0u8; 8 * 1024 * 1024]);
    assert!(bomb.len() * 20 < 8 * 1024 * 1024);
    let (shared, mut handler) = injected_openai_handler().await;
    let out = handler
        .process_response(compressed_response("gzip", bomb))
        .await;
    assert_eq!(out.status(), StatusCode::BAD_GATEWAY);
    let body = body_string(out).await;
    assert!(body.contains("safety cap"), "unexpected error body: {body}");
    let events = shared.ledger.list_audit_events(10).expect("events");
    assert_eq!(events[0].status_code, Some(502));
}

// ---------------------------------------------------------------------------------------------
// D. Sol review round 1 regressions
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn uri_only_custom_placeholder_goes_through_tofu_first_use_approval() {
    let secret = "mysvc_live_key_123";
    let shared = make_shared(
        "version = 1\n[defaults]\ntofu_pin_unscoped_secrets = true\n",
        &[("HYP_GHOST_MYSVC", secret)],
    );
    let mut handler = HyperionProxyHandler::new(Arc::clone(&shared));
    let task = tokio::spawn(async move {
        let req = Request::builder()
            .method(Method::GET)
            .uri("https://api.mysvc.example/v1/data?key=HYP_GHOST_MYSVC")
            .body(Body::empty())
            .expect("req");
        handler.process_request(req).await
    });

    // The request must freeze for first-use host approval instead of being forwarded.
    let mut pending = Vec::new();
    for _ in 0..200 {
        pending = shared.ledger.list_pending_escalations().expect("pending");
        if !pending.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let esc = pending
        .first()
        .expect("URI placeholder must trigger a TOFU escalation");
    assert_eq!(esc.rule_id.as_deref(), Some("tofu-secret-host-pin"));
    shared
        .coordinator
        .decide_as_operator(
            &esc.id,
            DecisionRequest {
                action: DecisionAction::Deny,
                edited_headers: None,
                edited_body: None,
                reason: None,
                remember_session: false,
            },
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_millis() as u64,
        )
        .await
        .expect("deny");

    match task.await.expect("join") {
        RequestOrResponse::Request(r) => panic!("denied request was forwarded: {}", r.uri()),
        RequestOrResponse::Response(resp) => {
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);
            assert!(!body_string(resp).await.contains(secret));
        }
    }
}

#[tokio::test]
async fn proxy_rejects_uri_secret_that_would_change_uri_structure() {
    for (bad, uri) in [
        "a/../admin",
        "k?x=1",
        "k#frag",
        "k&admin=1",
        "k=v",
        "k+1",
        "k%2F",
        ".",
        "..",
    ]
    .into_iter()
    .flat_map(|bad| {
        [
            "https://generativelanguage.googleapis.com/v1beta/models?key=HYP_GHOST_GEMINI",
            "https://generativelanguage.googleapis.com/v1beta/HYP_GHOST_GEMINI/models",
        ]
        .map(|uri| (bad, uri))
    }) {
        let shared = make_shared("version = 1", &[("HYP_GHOST_GEMINI", bad)]);
        let mut handler = HyperionProxyHandler::new(Arc::clone(&shared));
        let req = Request::builder()
            .method(Method::GET)
            .uri(uri)
            .body(Body::empty())
            .expect("req");
        match handler.process_request(req).await {
            RequestOrResponse::Request(r) => {
                panic!("must fail closed for secret {bad:?}, forwarded {}", r.uri())
            }
            RequestOrResponse::Response(resp) => {
                assert!(resp.status().is_client_error(), "{bad:?}");
                assert!(!body_string(resp).await.contains(bad));
            }
        }
    }
    // Telegram-style tokens (`<id>:<secret>`) remain allowed in a path segment.
    let shared = make_shared("version = 1", &[("HYP_GHOST_GEMINI", "123456:AA-bb_cc")]);
    let mut handler = HyperionProxyHandler::new(Arc::clone(&shared));
    let req = Request::builder()
        .method(Method::GET)
        .uri("https://generativelanguage.googleapis.com/v1beta/models?key=HYP_GHOST_GEMINI")
        .body(Body::empty())
        .expect("req");
    match handler.process_request(req).await {
        RequestOrResponse::Request(r) => assert!(r.uri().to_string().contains("123456:AA-bb_cc")),
        RequestOrResponse::Response(resp) => panic!("unexpected {}", resp.status()),
    }
}

#[tokio::test]
async fn gzip_fallback_decodes_every_member_of_multi_member_body() {
    let (_shared, mut handler) = injected_openai_handler().await;
    // A credential split across two gzip members must still be reassembled and scrubbed.
    let (first, second) = OPENAI_SECRET.split_at(8);
    let mut payload = gzip(format!("{{\"echo\":\"{first}").as_bytes());
    payload.extend(gzip(format!("{second}\"}}").as_bytes()));
    let resp = handler
        .process_response(compressed_response("gzip", payload))
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        body_string(resp).await,
        "{\"echo\":\"[REDACTED:HYP_GHOST_OPENAI]\"}"
    );
}
