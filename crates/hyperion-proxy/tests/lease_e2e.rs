//! Capability Lease enforcement through the proxy: per-request `X-Hyperion-Lease` tokens and
//! session-bound leases, checked before policy and Ghost Credential substitution.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::extract::State;
use axum::http::HeaderMap as AxumHeaderMap;
use axum::routing::any;
use bytes::Bytes;
use futures_util::StreamExt;
use http::header::{self, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hudsucker::hyper_util::rt::TokioIo;
use hudsucker::{Body, RequestOrResponse};
use hyperion_core::{
    AuditEvent, AuditLedger, CapabilityScope, CapabilityTokenService, DecisionAction,
    DecisionRequest, EscalationStatus, InMemoryVault, PolicyAction, PolicyEngine, SecretValue,
    SecretVault, WsServerEvent, mint_lease,
};
use hyperion_proxy::{
    DEFAULT_CA_CACHE_SIZE, EscalationCoordinator, HyperionProxyHandler, LEASE_AUDIT_RULE_ID,
    LEASE_DENIED_ERROR, LEASE_HEADER, LocalCa, ProxyShared, start_proxy,
};
use tempfile::tempdir;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

const GITHUB_SECRET: &str = "ghp_real_github_secret_never_leak_0001";
const STRIPE_SECRET: &str = "sk_live_real_stripe_secret_never_leak_02";

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock")
        .as_millis() as u64
}

struct Harness {
    shared: Arc<ProxyShared>,
    ledger: Arc<AuditLedger>,
}

fn harness(policy_toml: &str, session_lease: Option<&str>, ledger: Arc<AuditLedger>) -> Harness {
    let policy = Arc::new(PolicyEngine::from_toml(policy_toml).expect("valid policy"));
    let vault = Arc::new(InMemoryVault::new());
    vault
        .set("HYP_GHOST_GITHUB", SecretValue::new(GITHUB_SECRET))
        .expect("set github secret");
    vault
        .set("HYP_GHOST_STRIPE", SecretValue::new(STRIPE_SECRET))
        .expect("set stripe secret");
    let tokens = Arc::new(CapabilityTokenService::generate());
    let coordinator = Arc::new(EscalationCoordinator::new(Arc::clone(&ledger), tokens));
    let mut shared = ProxyShared::new(policy, vault, coordinator, Arc::clone(&ledger));
    if let Some(lease_id) = session_lease {
        shared = shared.with_session_lease(lease_id);
    }
    Harness {
        shared: Arc::new(shared),
        ledger,
    }
}

/// Mints a lease, stores only its hash in `ledger`, and returns `(lease_id, raw_token)`.
fn mint_into(
    ledger: &AuditLedger,
    scopes: Vec<CapabilityScope>,
    ttl_ms: u64,
    now: u64,
) -> (String, String) {
    let minted = mint_lease("lease-test", scopes, ttl_ms, now).expect("mint lease");
    ledger.insert_lease(&minted.lease).expect("insert lease");
    (minted.lease.id, minted.token.expose().to_owned())
}

fn request(method: Method, uri: &str, ghost: &str, lease_token: Option<&str>) -> Request<Body> {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {ghost}"));
    if let Some(token) = lease_token {
        builder = builder.header(LEASE_HEADER, token);
    }
    builder
        .body(Body::from(format!(r#"{{"credential":"{ghost}"}}"#)))
        .expect("build request")
}

async fn forwarded(handler: &mut HyperionProxyHandler, req: Request<Body>) -> Request<Body> {
    match handler.process_request(req).await {
        RequestOrResponse::Request(out) => out,
        RequestOrResponse::Response(res) => {
            let status = res.status();
            let body = res.into_body().collect().await.expect("body").to_bytes();
            panic!(
                "expected forwarded request, got {status}: {}",
                String::from_utf8_lossy(&body)
            )
        }
    }
}

/// Asserts the proxy answered locally (nothing forwarded upstream) and returns `(status, body)`.
async fn answered_locally(
    handler: &mut HyperionProxyHandler,
    req: Request<Body>,
) -> (StatusCode, Response<Body>) {
    match handler.process_request(req).await {
        RequestOrResponse::Response(res) => (res.status(), res),
        RequestOrResponse::Request(out) => panic!(
            "request must NOT be forwarded upstream, but proxy emitted {} {}",
            out.method(),
            out.uri()
        ),
    }
}

async fn lease_denial(handler: &mut HyperionProxyHandler, req: Request<Body>) -> serde_json::Value {
    let (status, res) = answered_locally(handler, req).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        res.headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/json")
    );
    let body = res.into_body().collect().await.expect("body").to_bytes();
    let text = String::from_utf8_lossy(&body);
    assert!(!text.contains(GITHUB_SECRET) && !text.contains(STRIPE_SECRET));
    assert!(
        !text.contains("hyp_lease_"),
        "token echoed in denial: {text}"
    );
    let json: serde_json::Value = serde_json::from_slice(&body).expect("denial is JSON");
    assert_eq!(json["error"], LEASE_DENIED_ERROR);
    json
}

async fn complete_ok(handler: &mut HyperionProxyHandler) {
    let res = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_LENGTH, "2")
        .body(Body::from("ok"))
        .expect("response");
    let out = handler.process_response(res).await;
    assert_eq!(out.status(), StatusCode::OK);
}

fn assert_no_leaks(events: &[AuditEvent], tokens: &[&str]) {
    for event in events {
        let json = serde_json::to_string(event).expect("serialize audit event");
        assert!(!json.contains(GITHUB_SECRET), "secret in audit row: {json}");
        assert!(!json.contains(STRIPE_SECRET), "secret in audit row: {json}");
        for token in tokens {
            assert!(!json.contains(token), "lease token in audit row: {json}");
        }
    }
}

fn latest_event(ledger: &AuditLedger) -> AuditEvent {
    ledger
        .list_audit_events(1)
        .expect("list audit events")
        .into_iter()
        .next()
        .expect("an audit event")
}

#[tokio::test]
async fn header_lease_allows_in_scope_request_strips_header_and_substitutes_ghosts() {
    let ledger = Arc::new(AuditLedger::open_in_memory().expect("ledger"));
    let (lease_id, token) = mint_into(&ledger, vec![CapabilityScope::GithubRead], 60_000, now_ms());
    let h = harness(
        r#"
        version = 1

        [secrets.HYP_GHOST_GITHUB]
        hosts = ["api.github.com"]
        allow_body = true
        "#,
        None,
        ledger,
    );
    let mut handler = HyperionProxyHandler::new(Arc::clone(&h.shared));

    let out = forwarded(
        &mut handler,
        request(
            Method::GET,
            "https://api.github.com/repos/org/repo",
            "HYP_GHOST_GITHUB",
            Some(&token),
        ),
    )
    .await;

    assert!(
        out.headers().get(LEASE_HEADER).is_none(),
        "X-Hyperion-Lease must be stripped before forwarding"
    );
    for (name, value) in out.headers() {
        let v = String::from_utf8_lossy(value.as_bytes());
        assert!(!v.contains(&token), "lease token leaked in header {name}");
    }
    assert_eq!(
        out.headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok()),
        Some(format!("Bearer {GITHUB_SECRET}").as_str()),
        "Ghost Credential must be substituted after the lease allows"
    );
    let body = out.into_body().collect().await.expect("body").to_bytes();
    assert_eq!(
        String::from_utf8_lossy(&body),
        format!(r#"{{"credential":"{GITHUB_SECRET}"}}"#)
    );

    complete_ok(&mut handler).await;
    let event = latest_event(&h.ledger);
    assert_eq!(event.action, PolicyAction::Allow);
    assert_eq!(event.status_code, Some(200));
    assert_eq!(event.lease_id.as_deref(), Some(lease_id.as_str()));
    assert_eq!(event.ghost_placeholders, vec!["HYP_GHOST_GITHUB"]);
    assert_no_leaks(&h.ledger.list_audit_events(10).expect("events"), &[&token]);
}

#[tokio::test]
async fn header_lease_scope_mismatch_fails_closed_before_ghost_substitution() {
    let ledger = Arc::new(AuditLedger::open_in_memory().expect("ledger"));
    let (lease_id, token) = mint_into(&ledger, vec![CapabilityScope::GithubRead], 60_000, now_ms());
    let h = harness("version = 1", None, ledger);

    for (method, uri, ghost) in [
        // Wrong method on the right host.
        (
            Method::POST,
            "https://api.github.com/repos/org/repo/issues",
            "HYP_GHOST_GITHUB",
        ),
        // Wrong host entirely.
        (
            Method::GET,
            "https://api.stripe.com/v1/charges",
            "HYP_GHOST_STRIPE",
        ),
    ] {
        let mut handler = HyperionProxyHandler::new(Arc::clone(&h.shared));
        let json = lease_denial(
            &mut handler,
            request(method.clone(), uri, ghost, Some(&token)),
        )
        .await;
        assert_eq!(json["reason"], "scope_mismatch", "{method} {uri}");
        assert_eq!(json["lease_id"], lease_id.as_str());

        let event = latest_event(&h.ledger);
        assert_eq!(event.action, PolicyAction::Deny);
        assert_eq!(event.rule_id.as_deref(), Some(LEASE_AUDIT_RULE_ID));
        assert_eq!(event.status_code, Some(403));
        assert_eq!(event.lease_id.as_deref(), Some(lease_id.as_str()));
        assert!(
            event
                .error
                .as_deref()
                .is_some_and(|e| e.contains("scope_mismatch")),
            "deny reason must be audited: {event:?}"
        );
        assert_eq!(event.ghost_placeholders, vec![ghost.to_owned()]);
    }
    assert_no_leaks(&h.ledger.list_audit_events(10).expect("events"), &[&token]);
}

#[tokio::test]
async fn revoking_a_lease_blocks_the_very_next_request() {
    let ledger = Arc::new(AuditLedger::open_in_memory().expect("ledger"));
    let (lease_id, token) = mint_into(&ledger, vec![CapabilityScope::GithubRead], 60_000, now_ms());
    let h = harness("version = 1", None, ledger);
    let uri = "https://api.github.com/repos/org/repo";

    let mut handler = HyperionProxyHandler::new(Arc::clone(&h.shared));
    forwarded(
        &mut handler,
        request(Method::GET, uri, "HYP_GHOST_GITHUB", Some(&token)),
    )
    .await;
    complete_ok(&mut handler).await;

    assert!(h.ledger.revoke_lease(&lease_id, now_ms()).expect("revoke"));

    let mut handler = HyperionProxyHandler::new(Arc::clone(&h.shared));
    let json = lease_denial(
        &mut handler,
        request(Method::GET, uri, "HYP_GHOST_GITHUB", Some(&token)),
    )
    .await;
    assert_eq!(json["reason"], "revoked");
    assert_eq!(json["lease_id"], lease_id.as_str());
    assert_eq!(
        latest_event(&h.ledger).lease_id.as_deref(),
        Some(lease_id.as_str())
    );
}

#[tokio::test]
async fn expired_unknown_and_malformed_tokens_fail_closed() {
    let ledger = Arc::new(AuditLedger::open_in_memory().expect("ledger"));
    let ten_minutes_ago = now_ms() - 600_000;
    let (expired_id, expired_token) = mint_into(
        &ledger,
        vec![CapabilityScope::GithubRead],
        60_000,
        ten_minutes_ago,
    );
    // Minted but never stored: a well-formed token the ledger has never seen.
    let stranger = mint_lease(
        "stranger",
        vec![CapabilityScope::GithubRead],
        60_000,
        now_ms(),
    )
    .expect("mint");
    let h = harness("version = 1", None, ledger);
    let uri = "https://api.github.com/repos/org/repo";

    let mut handler = HyperionProxyHandler::new(Arc::clone(&h.shared));
    let json = lease_denial(
        &mut handler,
        request(Method::GET, uri, "HYP_GHOST_GITHUB", Some(&expired_token)),
    )
    .await;
    assert_eq!(json["reason"], "expired");
    assert_eq!(json["lease_id"], expired_id.as_str());

    let mut handler = HyperionProxyHandler::new(Arc::clone(&h.shared));
    let json = lease_denial(
        &mut handler,
        request(
            Method::GET,
            uri,
            "HYP_GHOST_GITHUB",
            Some(stranger.token.expose()),
        ),
    )
    .await;
    assert_eq!(json["reason"], "unknown");
    assert!(json.get("lease_id").is_none());
    assert_eq!(latest_event(&h.ledger).lease_id, None);

    for malformed in [
        "hyp_lease_tooshort",
        "Bearer something",
        "HYP_LEASE_SHOUTING",
    ] {
        let mut handler = HyperionProxyHandler::new(Arc::clone(&h.shared));
        let json = lease_denial(
            &mut handler,
            request(Method::GET, uri, "HYP_GHOST_GITHUB", Some(malformed)),
        )
        .await;
        assert_eq!(json["reason"], "malformed", "{malformed}");
    }

    // A duplicated header is ambiguous and fails closed even if one copy is valid.
    let (_, good_token) = mint_into(
        &h.ledger,
        vec![CapabilityScope::GithubRead],
        60_000,
        now_ms(),
    );
    let mut handler = HyperionProxyHandler::new(Arc::clone(&h.shared));
    let mut req = request(Method::GET, uri, "HYP_GHOST_GITHUB", Some(&good_token));
    req.headers_mut().append(
        LEASE_HEADER,
        HeaderValue::from_str(&good_token).expect("header value"),
    );
    let json = lease_denial(&mut handler, req).await;
    assert_eq!(json["reason"], "malformed");

    let events = h.ledger.list_audit_events(20).expect("events");
    assert!(events.iter().all(|e| e.action == PolicyAction::Deny));
    assert_no_leaks(
        &events,
        &[&expired_token, stranger.token.expose(), &good_token],
    );
}

#[tokio::test]
async fn session_lease_enforces_scope_on_every_request_without_a_header() {
    let ledger = Arc::new(AuditLedger::open_in_memory().expect("ledger"));
    let (session_id, _never_shown) =
        mint_into(&ledger, vec![CapabilityScope::GithubRead], 60_000, now_ms());
    let (_, wide_token) = mint_into(
        &ledger,
        vec![CapabilityScope::StripeWrite, CapabilityScope::GithubPr],
        60_000,
        now_ms(),
    );
    let h = harness("version = 1", Some(&session_id), ledger);
    assert_eq!(h.shared.session_lease_id(), Some(session_id.as_str()));

    // In scope, no header needed: forwarded with the real secret.
    let mut handler = HyperionProxyHandler::new(Arc::clone(&h.shared));
    let out = forwarded(
        &mut handler,
        request(
            Method::GET,
            "https://api.github.com/repos/org/repo/pulls",
            "HYP_GHOST_GITHUB",
            None,
        ),
    )
    .await;
    assert_eq!(
        out.headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok()),
        Some(format!("Bearer {GITHUB_SECRET}").as_str())
    );
    complete_ok(&mut handler).await;
    assert_eq!(
        latest_event(&h.ledger).lease_id.as_deref(),
        Some(session_id.as_str())
    );

    // Out of scope (method, then host): fails closed with the session lease named.
    for (method, uri, ghost) in [
        (
            Method::POST,
            "https://api.github.com/repos/org/repo/pulls",
            "HYP_GHOST_GITHUB",
        ),
        (
            Method::POST,
            "https://api.stripe.com/v1/charges",
            "HYP_GHOST_STRIPE",
        ),
    ] {
        let mut handler = HyperionProxyHandler::new(Arc::clone(&h.shared));
        let json = lease_denial(&mut handler, request(method, uri, ghost, None)).await;
        assert_eq!(json["reason"], "scope_mismatch");
        assert_eq!(json["lease_id"], session_id.as_str());
    }

    // A wider per-request lease cannot widen the session lease.
    let mut handler = HyperionProxyHandler::new(Arc::clone(&h.shared));
    let json = lease_denial(
        &mut handler,
        request(
            Method::POST,
            "https://api.stripe.com/v1/charges",
            "HYP_GHOST_STRIPE",
            Some(&wide_token),
        ),
    )
    .await;
    assert_eq!(json["reason"], "scope_mismatch");
    assert_eq!(json["lease_id"], session_id.as_str());

    // Revoking the session lease mid-session blocks the next in-scope request.
    assert!(
        h.ledger
            .revoke_lease(&session_id, now_ms())
            .expect("revoke")
    );
    let mut handler = HyperionProxyHandler::new(Arc::clone(&h.shared));
    let json = lease_denial(
        &mut handler,
        request(
            Method::GET,
            "https://api.github.com/repos/org/repo",
            "HYP_GHOST_GITHUB",
            None,
        ),
    )
    .await;
    assert_eq!(json["reason"], "revoked");
    assert_no_leaks(
        &h.ledger.list_audit_events(20).expect("events"),
        &[&wide_token],
    );
}

const DENY_AND_FREEZE_POLICY: &str = r#"
    version = 1

    [[rules]]
    id = "deny-private-repo"
    action = "deny"
    hosts = ["api.github.com"]
    methods = ["GET"]
    paths = ["/repos/org/private*"]

    [[rules]]
    id = "freeze-admin-repo"
    action = "freeze"
    hosts = ["api.github.com"]
    methods = ["GET"]
    paths = ["/repos/org/admin*"]
    timeout_secs = 30
"#;

async fn recv_created(
    rx: &mut tokio::sync::broadcast::Receiver<WsServerEvent>,
) -> hyperion_core::EscalationSummary {
    loop {
        match tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("timed out waiting for EscalationCreated")
            .expect("event channel")
        {
            WsServerEvent::EscalationCreated { escalation } => return escalation,
            _ => continue,
        }
    }
}

fn capability_token(summary: &hyperion_core::EscalationSummary) -> String {
    summary
        .capability_path
        .as_deref()
        .and_then(|p| p.split_once("token="))
        .map(|(_, t)| t.to_owned())
        .expect("capability token")
}

async fn decide(h: &Harness, summary: &hyperion_core::EscalationSummary, action: DecisionAction) {
    h.shared
        .coordinator
        .decide(
            &summary.id,
            &capability_token(summary),
            DecisionRequest {
                action,
                edited_headers: None,
                edited_body: None,
                reason: None,
                remember_session: false,
            },
            now_ms(),
        )
        .await
        .expect("decide escalation");
}

#[tokio::test]
async fn lease_never_overrides_policy_deny_or_freeze() {
    let ledger = Arc::new(AuditLedger::open_in_memory().expect("ledger"));
    let (lease_id, token) = mint_into(&ledger, vec![CapabilityScope::GithubRead], 60_000, now_ms());
    let h = harness(DENY_AND_FREEZE_POLICY, None, ledger);
    let mut rx = h.shared.coordinator.subscribe();

    // Lease allows GET api.github.com, but the explicit deny rule still wins.
    let mut handler = HyperionProxyHandler::new(Arc::clone(&h.shared));
    let (status, _) = answered_locally(
        &mut handler,
        request(
            Method::GET,
            "https://api.github.com/repos/org/private-repo",
            "HYP_GHOST_GITHUB",
            Some(&token),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let event = latest_event(&h.ledger);
    assert_eq!(event.rule_id.as_deref(), Some("deny-private-repo"));
    assert_eq!(event.lease_id.as_deref(), Some(lease_id.as_str()));

    // And the freeze rule still freezes; the token never reaches the persisted escalation.
    let shared = Arc::clone(&h.shared);
    let token_for_task = token.clone();
    let task = tokio::spawn(async move {
        let mut handler = HyperionProxyHandler::new(shared);
        handler
            .process_request(request(
                Method::GET,
                "https://api.github.com/repos/org/admin-repo",
                "HYP_GHOST_GITHUB",
                Some(&token_for_task),
            ))
            .await
    });
    let created = recv_created(&mut rx).await;
    assert_eq!(created.rule_id.as_deref(), Some("freeze-admin-repo"));
    let persisted = h
        .ledger
        .get_escalation(&created.id)
        .expect("get escalation")
        .expect("escalation persisted");
    assert!(!persisted.headers.contains_key(LEASE_HEADER.as_str()));
    let persisted_json = serde_json::to_string(&persisted).expect("serialize escalation");
    assert!(
        !persisted_json.contains(&token),
        "token persisted with escalation"
    );
    assert!(!persisted_json.contains(GITHUB_SECRET));

    decide(&h, &created, DecisionAction::Deny).await;
    match task.await.expect("join") {
        RequestOrResponse::Response(res) => assert_eq!(res.status(), StatusCode::FORBIDDEN),
        RequestOrResponse::Request(_) => panic!("denied escalation must not forward"),
    }
    let event = latest_event(&h.ledger);
    assert_eq!(event.escalation_status, Some(EscalationStatus::Denied));
    assert_eq!(event.lease_id.as_deref(), Some(lease_id.as_str()));
    assert_no_leaks(&h.ledger.list_audit_events(20).expect("events"), &[&token]);
}

#[tokio::test]
async fn lease_revoked_while_frozen_fails_closed_even_if_approved() {
    let ledger = Arc::new(AuditLedger::open_in_memory().expect("ledger"));
    let (lease_id, token) = mint_into(&ledger, vec![CapabilityScope::GithubRead], 60_000, now_ms());
    let h = harness(DENY_AND_FREEZE_POLICY, None, ledger);
    let mut rx = h.shared.coordinator.subscribe();

    let shared = Arc::clone(&h.shared);
    let token_for_task = token.clone();
    let task = tokio::spawn(async move {
        let mut handler = HyperionProxyHandler::new(shared);
        let res = handler
            .process_request(request(
                Method::GET,
                "https://api.github.com/repos/org/admin-repo",
                "HYP_GHOST_GITHUB",
                Some(&token_for_task),
            ))
            .await;
        (handler, res)
    });
    let created = recv_created(&mut rx).await;

    assert!(h.ledger.revoke_lease(&lease_id, now_ms()).expect("revoke"));
    decide(&h, &created, DecisionAction::Approve).await;

    let (mut handler, res) = task.await.expect("join");
    let RequestOrResponse::Response(res) = res else {
        panic!("approval must not forward a request whose lease was revoked mid-freeze");
    };
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let body = res.into_body().collect().await.expect("body").to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(json["reason"], "revoked");
    // No in-flight state was left behind for a response to pick up.
    let passthrough = Response::builder()
        .status(StatusCode::OK)
        .body(Body::empty())
        .expect("response");
    assert_eq!(
        handler.process_response(passthrough).await.status(),
        StatusCode::OK
    );

    let event = latest_event(&h.ledger);
    assert_eq!(event.rule_id.as_deref(), Some(LEASE_AUDIT_RULE_ID));
    assert_eq!(event.escalation_id.as_deref(), Some(created.id.as_str()));
    assert_eq!(event.escalation_status, Some(EscalationStatus::Approved));
    assert_eq!(event.lease_id.as_deref(), Some(lease_id.as_str()));
}

// ---------------------------------------------------------------------------------------
// Real sockets: a client talks to the proxy listener, which forwards to a recording upstream.
// ---------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Seen {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
}

async fn record(
    State(seen): State<Arc<Mutex<Vec<Seen>>>>,
    method: http::Method,
    uri: http::Uri,
    headers: AxumHeaderMap,
) -> &'static str {
    let headers = headers
        .iter()
        .map(|(k, v)| {
            (
                k.as_str().to_owned(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect();
    if let Ok(mut guard) = seen.lock() {
        guard.push(Seen {
            method: method.to_string(),
            path: uri.path().to_owned(),
            headers,
        });
    }
    "ok"
}

async fn send_via_proxy(
    proxy: SocketAddr,
    method: Method,
    url: &str,
    host: &str,
    lease_token: Option<&str>,
) -> (StatusCode, Bytes) {
    let tcp = TcpStream::connect(proxy).await.expect("connect proxy");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .expect("http1 handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut builder = Request::builder()
        .method(method)
        .uri(url)
        .header(header::HOST, host)
        .header(header::AUTHORIZATION, "Bearer HYP_GHOST_LOCAL_API");
    if let Some(token) = lease_token {
        builder = builder.header(LEASE_HEADER, token);
    }
    let req = builder.body(Full::new(Bytes::new())).expect("request");
    let res = tokio::time::timeout(Duration::from_secs(10), sender.send_request(req))
        .await
        .expect("proxy response in time")
        .expect("send through proxy");
    let status = res.status();
    let body = res.into_body().collect().await.expect("body").to_bytes();
    (status, body)
}

#[tokio::test]
async fn real_upstream_never_sees_the_lease_header_or_a_denied_request() {
    const LOCAL_SECRET: &str = "local_api_real_secret_value_9876";

    // Recording upstream on loopback.
    let seen: Arc<Mutex<Vec<Seen>>> = Arc::default();
    let upstream_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let upstream_addr = upstream_listener.local_addr().expect("upstream addr");
    let app = Router::new()
        .fallback(any(record))
        .with_state(Arc::clone(&seen));
    let upstream_task = tokio::spawn(async move {
        let _ = axum::serve(upstream_listener, app).await;
    });

    // Proxy with a scoped Ghost Credential for the loopback upstream.
    let policy = Arc::new(
        PolicyEngine::from_toml(
            r#"
            version = 1

            [secrets.LOCAL_API]
            hosts = ["127.0.0.1"]
            "#,
        )
        .expect("policy"),
    );
    let vault = Arc::new(InMemoryVault::new());
    vault
        .set("HYP_GHOST_LOCAL_API", SecretValue::new(LOCAL_SECRET))
        .expect("set secret");
    let ledger = Arc::new(AuditLedger::open_in_memory().expect("ledger"));
    let scope = CapabilityScope::parse("custom:127.0.0.1:GET:/repos").expect("custom scope");
    let (lease_id, token) = mint_into(&ledger, vec![scope], 60_000, now_ms());
    let coordinator = Arc::new(EscalationCoordinator::new(
        Arc::clone(&ledger),
        Arc::new(CapabilityTokenService::generate()),
    ));
    let shared = Arc::new(ProxyShared::new(
        policy,
        vault,
        coordinator,
        Arc::clone(&ledger),
    ));

    let ca_dir = tempdir().expect("ca dir");
    let ca = LocalCa::load_or_generate(ca_dir.path()).expect("local CA");
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
    let proxy_addr = proxy_listener.local_addr().expect("proxy addr");
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let handler = HyperionProxyHandler::new(Arc::clone(&shared));
    let proxy_task = tokio::spawn(async move {
        start_proxy(
            proxy_listener,
            &ca,
            DEFAULT_CA_CACHE_SIZE,
            handler,
            async move {
                let _ = stop_rx.await;
            },
        )
        .await
    });

    let host = upstream_addr.to_string();
    let base = format!("http://{host}");
    let in_scope = format!("{base}/repos/org/repo");

    // 1. In-scope GET is forwarded: real secret arrives, lease header does not.
    let (status, body) =
        send_via_proxy(proxy_addr, Method::GET, &in_scope, &host, Some(&token)).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    {
        let seen = seen.lock().expect("seen");
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].method, "GET");
        assert_eq!(seen[0].path, "/repos/org/repo");
        assert!(
            seen[0]
                .headers
                .iter()
                .any(|(k, v)| k == "authorization" && v == &format!("Bearer {LOCAL_SECRET}")),
            "upstream must receive the substituted secret: {:?}",
            seen[0].headers
        );
        assert!(
            seen[0]
                .headers
                .iter()
                .all(|(k, v)| k != LEASE_HEADER.as_str() && !v.contains(&token)),
            "upstream must never see the lease header or token: {:?}",
            seen[0].headers
        );
    }

    // 2. Out-of-scope POST and path are rejected by the proxy; upstream receives nothing.
    for (method, url) in [
        (Method::POST, in_scope.clone()),
        (Method::GET, format!("{base}/admin")),
    ] {
        let (status, body) = send_via_proxy(proxy_addr, method, &url, &host, Some(&token)).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json denial");
        assert_eq!(json["reason"], "scope_mismatch");
    }
    assert_eq!(
        seen.lock().expect("seen").len(),
        1,
        "denied requests reached upstream"
    );

    // 3. Revocation takes effect on the very next request over a fresh connection.
    assert!(ledger.revoke_lease(&lease_id, now_ms()).expect("revoke"));
    let (status, body) =
        send_via_proxy(proxy_addr, Method::GET, &in_scope, &host, Some(&token)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json denial");
    assert_eq!(json["reason"], "revoked");
    assert_eq!(
        seen.lock().expect("seen").len(),
        1,
        "revoked lease reached upstream"
    );

    let events = ledger.list_audit_events(20).expect("events");
    for event in &events {
        let json = serde_json::to_string(event).expect("serialize");
        assert!(
            !json.contains(LOCAL_SECRET) && !json.contains(&token),
            "{json}"
        );
    }

    let _ = stop_tx.send(());
    let _ = tokio::time::timeout(Duration::from_secs(5), proxy_task).await;
    upstream_task.abort();
}

#[tokio::test]
async fn websocket_upgrade_fails_closed_under_capability_lease() {
    let ledger = Arc::new(AuditLedger::open_in_memory().expect("ledger"));
    let (_lease_id, token) =
        mint_into(&ledger, vec![CapabilityScope::GithubRead], 60_000, now_ms());
    let h = harness("version = 1", None, ledger);

    let mut req = request(
        Method::GET,
        "https://api.github.com/repos/org/repo/events",
        "HYP_GHOST_GITHUB",
        Some(&token),
    );
    req.headers_mut()
        .insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    req.headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));

    let mut handler = HyperionProxyHandler::new(Arc::clone(&h.shared));
    match handler.process_request(req).await {
        RequestOrResponse::Response(res) => {
            assert_eq!(res.status(), StatusCode::FORBIDDEN);
            let bytes = res.into_body().collect().await.expect("body").to_bytes();
            let text = String::from_utf8_lossy(&bytes);
            assert!(
                text.contains("protocol upgrades"),
                "expected upgrade denial message, got: {text}"
            );
            assert!(!text.contains(GITHUB_SECRET));
            assert!(!text.contains(&token));
        }
        RequestOrResponse::Request(_) => {
            panic!("WebSocket upgrade must be denied under a capability lease");
        }
    }

    let event = latest_event(&h.ledger);
    assert_eq!(event.action, PolicyAction::Deny);
    assert_eq!(event.rule_id.as_deref(), Some(LEASE_AUDIT_RULE_ID));
}

#[tokio::test]
async fn lease_revoked_while_frozen_does_not_record_session_allow() {
    let ledger = Arc::new(AuditLedger::open_in_memory().expect("ledger"));
    let (lease_id, token) = mint_into(&ledger, vec![CapabilityScope::GithubRead], 60_000, now_ms());
    let h = harness(DENY_AND_FREEZE_POLICY, None, ledger);
    let mut rx = h.shared.coordinator.subscribe();

    let shared_for_task = Arc::clone(&h.shared);
    let token_for_task = token.clone();
    let req_task = tokio::spawn(async move {
        let mut handler = HyperionProxyHandler::new(shared_for_task);
        let req = request(
            Method::GET,
            "https://api.github.com/repos/org/admin-repo",
            "HYP_GHOST_GITHUB",
            Some(&token_for_task),
        );
        handler.process_request(req).await
    });

    let created = recv_created(&mut rx).await;
    let cap_token = created
        .capability_path
        .as_deref()
        .expect("capability_path")
        .split_once("token=")
        .expect("token query param")
        .1;

    // Revoke the lease while frozen, then approve with `remember_session: true`.
    assert!(h.ledger.revoke_lease(&lease_id, now_ms()).expect("revoke"));
    h.shared
        .coordinator
        .decide(
            &created.id,
            cap_token,
            hyperion_core::DecisionRequest {
                action: hyperion_core::DecisionAction::Approve,
                reason: Some("approved after revoke".to_owned()),
                edited_headers: None,
                edited_body: None,
                remember_session: true,
            },
            now_ms(),
        )
        .await
        .expect("decide");

    match req_task.await.expect("join") {
        RequestOrResponse::Response(res) => assert_eq!(res.status(), StatusCode::FORBIDDEN),
        RequestOrResponse::Request(_) => panic!("revoked lease must not be forwarded"),
    }

    assert!(
        !h.shared
            .is_session_allowed("GET", "api.github.com", "/repos/org/admin-repo"),
        "lease-vetoed approval must not mutate session_allow state"
    );
}

#[tokio::test]
async fn builtin_scope_rejects_cleartext_http_and_non_443_ports_through_proxy() {
    let ledger = Arc::new(AuditLedger::open_in_memory().expect("ledger"));
    let (lease_id, token) = mint_into(&ledger, vec![CapabilityScope::GithubRead], 60_000, now_ms());
    let h = harness("version = 1", None, ledger);

    // HTTPS on default 443 and explicit :443 are allowed.
    for uri in [
        "https://api.github.com/repos/org/repo",
        "https://api.github.com:443/repos/org/repo",
    ] {
        let mut handler = HyperionProxyHandler::new(Arc::clone(&h.shared));
        let out = forwarded(
            &mut handler,
            request(Method::GET, uri, "HYP_GHOST_GITHUB", Some(&token)),
        )
        .await;
        assert!(out.headers().get(LEASE_HEADER).is_none());
        complete_ok(&mut handler).await;
    }

    // Cleartext HTTP and non-443 HTTPS ports MUST fail closed.
    for uri in [
        "http://api.github.com/repos/org/repo",
        "http://api.github.com:443/repos/org/repo",
        "https://api.github.com:8443/repos/org/repo",
        "https://api.github.com:80/repos/org/repo",
    ] {
        let mut handler = HyperionProxyHandler::new(Arc::clone(&h.shared));
        let json = lease_denial(
            &mut handler,
            request(Method::GET, uri, "HYP_GHOST_GITHUB", Some(&token)),
        )
        .await;
        assert_eq!(json["reason"], "scope_mismatch", "{uri}");
        assert_eq!(json["lease_id"], lease_id.as_str(), "{uri}");
    }
}

#[tokio::test]
async fn declarative_policy_scope_in_hyperion_toml_enforced_end_to_end() {
    let policy_toml = r#"
        version = 1

        [leases.scopes.linear_read]
        hosts = ["api.linear.app"]
        methods = ["GET", "HEAD"]
        paths = ["/graphql"]
    "#;

    let ledger = Arc::new(AuditLedger::open_in_memory().expect("ledger"));
    let linear_scope = CapabilityScope::parse("policy:linear_read").expect("parse policy scope");
    let undefined_scope =
        CapabilityScope::parse("policy:missing_scope").expect("parse undefined scope");

    let (linear_id, linear_token) = mint_into(&ledger, vec![linear_scope], 60_000, now_ms());
    let (missing_id, missing_token) = mint_into(&ledger, vec![undefined_scope], 60_000, now_ms());

    let h = harness(policy_toml, None, ledger);

    let build_req = |method: Method, uri: &str, token: &str| {
        Request::builder()
            .method(method)
            .uri(uri)
            .header(LEASE_HEADER, token)
            .body(Body::empty())
            .expect("build request")
    };

    // Matching request (HTTPS, port 443, GET, api.linear.app, /graphql) is allowed.
    let mut handler = HyperionProxyHandler::new(Arc::clone(&h.shared));
    let out = forwarded(
        &mut handler,
        build_req(Method::GET, "https://api.linear.app/graphql", &linear_token),
    )
    .await;
    assert!(out.headers().get(LEASE_HEADER).is_none());
    complete_ok(&mut handler).await;
    let event = latest_event(&h.ledger);
    assert_eq!(event.action, PolicyAction::Allow);
    assert_eq!(event.lease_id.as_deref(), Some(linear_id.as_str()));

    // Out-of-scope method, path, scheme, port, and host all fail closed.
    for (method, uri) in [
        (Method::POST, "https://api.linear.app/graphql"),
        (Method::GET, "https://api.linear.app/admin"),
        (Method::GET, "http://api.linear.app/graphql"),
        (Method::GET, "https://api.linear.app:8443/graphql"),
        (Method::GET, "https://evil.linear.app/graphql"),
    ] {
        let mut handler = HyperionProxyHandler::new(Arc::clone(&h.shared));
        let json = lease_denial(&mut handler, build_req(method.clone(), uri, &linear_token)).await;
        assert_eq!(json["reason"], "scope_mismatch", "{method} {uri}");
        assert_eq!(json["lease_id"], linear_id.as_str());
    }

    // Undefined policy:<name> scope fails closed even on a valid HTTPS request.
    let mut handler = HyperionProxyHandler::new(Arc::clone(&h.shared));
    let json = lease_denial(
        &mut handler,
        build_req(
            Method::GET,
            "https://api.linear.app/graphql",
            &missing_token,
        ),
    )
    .await;
    assert_eq!(json["reason"], "scope_mismatch");
    assert_eq!(json["lease_id"], missing_id.as_str());
}

const OPENAI_CHAT_URL: &str = "https://api.openai.com/v1/chat/completions";
const SPEND_POLICY: &str = r#"
version = 1
[defaults]
unmatched_action = "allow"
max_response_body_bytes = 128
"#;

fn mint_budget(ledger: &AuditLedger, limits: hyperion_core::SpendLimitConfig) -> (String, String) {
    let scope = CapabilityScope::parse("custom:api.openai.com:POST:/v1").expect("scope");
    let mut minted = mint_lease("metered", vec![scope], 60_000, now_ms()).expect("mint lease");
    minted.lease.budget.limits = limits;
    ledger.insert_lease(&minted.lease).expect("insert lease");
    (minted.lease.id, minted.token.expose().to_owned())
}

fn llm_request(token: Option<&str>, json: &'static str, ghost: bool) -> Request<Body> {
    let mut req = Request::post(OPENAI_CHAT_URL).header(header::CONTENT_TYPE, "application/json");
    if let Some(token) = token {
        req = req.header(LEASE_HEADER, token);
    }
    if ghost {
        req = req.header(header::AUTHORIZATION, "Bearer HYP_GHOST_OPENAI_API_KEY");
    }
    req.body(Body::from(json)).expect("request")
}

async fn assert_budget_denial(
    h: &Harness,
    handler: &mut HyperionProxyHandler,
    token: Option<&str>,
    lease_id: &str,
    status: StatusCode,
    reason: &str,
) {
    let (actual, denied) = answered_locally(handler, llm_request(token, "{}", false)).await;
    assert_eq!(actual, status);
    assert_eq!(denied.headers()[header::CONTENT_TYPE], "application/json");
    let body = denied
        .into_body()
        .collect()
        .await
        .expect("denial")
        .to_bytes();
    let text = std::str::from_utf8(&body).expect("denial text");
    assert!(!text.contains("hyp_lease_"));
    let json: serde_json::Value = serde_json::from_slice(&body).expect("denial JSON");
    assert_eq!(json["error"], LEASE_DENIED_ERROR);
    assert_eq!(json["reason"], reason);
    assert_eq!(json["lease_id"], lease_id);
    assert!(text.contains("budget exceeded"));
    let event = latest_event(&h.ledger);
    assert_eq!(event.lease_id.as_deref(), Some(lease_id));
    assert_eq!(event.action, PolicyAction::Deny);
    assert_eq!(event.status_code, Some(status.as_u16()));
    assert_eq!(event.rule_id.as_deref(), Some(LEASE_AUDIT_RULE_ID));
    assert!(
        event
            .error
            .as_deref()
            .is_some_and(|message| message.contains(reason))
    );
}

#[tokio::test]
async fn fixed_json_charge_persists_and_denies_the_next_request_after_restart() {
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join("audit.db");
    let (id, token) = {
        let ledger = Arc::new(AuditLedger::open(&path).expect("ledger"));
        let (id, token) = mint_budget(
            &ledger,
            hyperion_core::SpendLimitConfig {
                max_spend_usd_micros: Some(30),
                max_total_tokens: None,
            },
        );
        let h = harness(SPEND_POLICY, None, ledger);
        let mut handler = HyperionProxyHandler::new(Arc::clone(&h.shared));
        let outbound = forwarded(&mut handler, llm_request(Some(&token), "{}", false)).await;
        assert!(!outbound.headers().contains_key(LEASE_HEADER));

        let payload = r#"{"model":"gpt-4o","usage":{"prompt_tokens":4,"completion_tokens":2}}"#;
        let res = Response::builder()
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::CONTENT_LENGTH, payload.len())
            .body(Body::from(payload))
            .expect("response");
        let out = handler.process_response(res).await;
        let mut body = out.into_body();
        // Delivery of the last data frame follows the ledger commit.
        let frame = body.frame().await.expect("frame").expect("data");
        assert_eq!(frame.into_data().expect("data"), payload);
        let budget = h
            .ledger
            .get_lease(&id)
            .expect("read")
            .expect("lease")
            .budget;
        assert_eq!(budget.spent_usd_micros, 30);
        assert_eq!(budget.spent_tokens, 6);

        assert_budget_denial(
            &h,
            &mut handler,
            Some(&token),
            &id,
            StatusCode::PAYMENT_REQUIRED,
            "spend_limit_exceeded",
        )
        .await;
        (id, token)
    };

    let ledger = Arc::new(AuditLedger::open(&path).expect("reopen ledger"));
    let h = harness(SPEND_POLICY, None, ledger);
    let mut handler = HyperionProxyHandler::new(Arc::clone(&h.shared));
    assert_budget_denial(
        &h,
        &mut handler,
        Some(&token),
        &id,
        StatusCode::PAYMENT_REQUIRED,
        "spend_limit_exceeded",
    )
    .await;
}

#[tokio::test]
async fn sse_charge_uses_late_usage_and_each_distinct_authorizing_lease() {
    use http_body_util::StreamBody;

    const SECRET: &str = "sk-live-openai-test-value";
    let ledger = Arc::new(AuditLedger::open_in_memory().expect("ledger"));
    let (session_id, session_token) = mint_budget(
        &ledger,
        hyperion_core::SpendLimitConfig {
            max_spend_usd_micros: None,
            max_total_tokens: Some(20),
        },
    );
    let (header_id, header_token) =
        mint_budget(&ledger, hyperion_core::SpendLimitConfig::default());
    let h = harness(SPEND_POLICY, Some(&session_id), ledger);
    h.shared
        .vault
        .set("HYP_GHOST_OPENAI_API_KEY", SecretValue::new(SECRET))
        .expect("set secret");
    let mut handler = HyperionProxyHandler::new(Arc::clone(&h.shared));

    for token in [&session_token, &header_token] {
        let outbound = forwarded(&mut handler, llm_request(Some(token),
            r#"{"stream":true,"stream_options":{"include_usage":false,"include_obfuscation":false}}"#,
            true,
        )).await;
        assert_eq!(outbound.headers()[header::ACCEPT_ENCODING], "identity");
        assert_eq!(
            outbound.headers()[header::AUTHORIZATION],
            format!("Bearer {SECRET}")
        );
        let bytes = outbound
            .into_body()
            .collect()
            .await
            .expect("request body")
            .to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&bytes).expect("JSON request");
        assert_eq!(json["stream_options"]["include_usage"], true);
        assert_eq!(json["stream_options"]["include_obfuscation"], false);

        let first = format!(
            "data: {{\"delta\":\"{SECRET} {}\"}}\r\n\r\n",
            "x".repeat(1024)
        );
        let (release, wait) = oneshot::channel::<()>();
        let stream = futures_util::stream::once(async move {
            Ok(http_body::Frame::data(Bytes::from(first)))
        })
        .chain(futures_util::stream::once(async move {
            wait.await.expect("release final event");
            Ok(http_body::Frame::data(Bytes::from_static(
                b"data: {\"model\":\"gpt-4o-mini\",\"usage\":{\"prompt_tokens\":8,\"completion_tokens\":2}}\n\ndata: [DONE]\n\n",
            )))
        }));
        let res = Response::builder()
            .header(header::CONTENT_TYPE, "text/event-stream")
            .body(Body::from(StreamBody::new(stream)))
            .expect("response");
        let mut body = handler.process_response(res).await.into_body();
        let first = tokio::time::timeout(Duration::from_secs(2), body.frame())
            .await
            .expect("first frame should stream")
            .expect("first frame")
            .expect("data");
        assert!(!String::from_utf8_lossy(&first.into_data().expect("data")).contains(SECRET));
        release.send(()).expect("release stream");
        let tail = body.collect().await.expect("tail").to_bytes();
        assert!(!String::from_utf8_lossy(&tail).contains(SECRET));
        assert!(String::from_utf8_lossy(&tail).contains("[DONE]"));
    }

    let read_tokens = |id| {
        h.ledger
            .get_lease(id)
            .expect("read")
            .expect("lease")
            .budget
            .spent_tokens
    };
    assert_eq!(read_tokens(&session_id), 20);
    assert_eq!(read_tokens(&header_id), 10);

    assert_budget_denial(
        &h,
        &mut handler,
        Some(&header_token),
        &session_id,
        StatusCode::TOO_MANY_REQUESTS,
        "token_limit_exceeded",
    )
    .await;
    assert_budget_denial(
        &h,
        &mut handler,
        None,
        &session_id,
        StatusCode::TOO_MANY_REQUESTS,
        "token_limit_exceeded",
    )
    .await;
}

#[tokio::test]
async fn budget_overflow_is_persisted_as_a_veto() {
    let ledger = Arc::new(AuditLedger::open_in_memory().expect("ledger"));
    let (id, token) = mint_budget(&ledger, hyperion_core::SpendLimitConfig::default());
    let usage = hyperion_core::extract_llm_usage(
        "api.openai.com",
        "application/json",
        br#"{"usage":{"prompt_tokens":18446744073709551615,"completion_tokens":12}}"#,
    )
    .expect("usage");
    ledger
        .record_lease_usage(std::slice::from_ref(&id), &usage)
        .expect("record full u64 counters");
    let h = harness(SPEND_POLICY, None, ledger);
    let mut handler = HyperionProxyHandler::new(Arc::clone(&h.shared));
    assert_budget_denial(
        &h,
        &mut handler,
        Some(&token),
        &id,
        StatusCode::PAYMENT_REQUIRED,
        "spend_limit_exceeded",
    )
    .await;
}

const USAGE_PAYLOAD: &str =
    r#"{"model":"gpt-4o","usage":{"prompt_tokens":4,"completion_tokens":2}}"#;
const USAGE_TOKENS: u64 = 6;

fn json_response(status: StatusCode, payload: &'static str) -> Response<Body> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CONTENT_LENGTH, payload.len())
        .body(Body::from(payload))
        .expect("response")
}

fn token_cap(tokens: u64) -> hyperion_core::SpendLimitConfig {
    hyperion_core::SpendLimitConfig {
        max_spend_usd_micros: None,
        max_total_tokens: Some(tokens),
    }
}

fn spent_tokens(ledger: &AuditLedger, id: &str) -> u64 {
    let lease = ledger.get_lease(id).expect("read").expect("lease");
    lease.budget.spent_tokens
}

/// One metered request through its own handler, as hudsucker does. Returns the denial status.
async fn metered_call(shared: Arc<ProxyShared>, token: String) -> Option<StatusCode> {
    let mut handler = HyperionProxyHandler::new(shared);
    match handler
        .process_request(llm_request(Some(&token), "{}", false))
        .await
    {
        RequestOrResponse::Response(res) => Some(res.status()),
        RequestOrResponse::Request(_) => {
            // Keep the request in flight long enough for the others to arrive.
            tokio::time::sleep(Duration::from_millis(10)).await;
            let res = handler
                .process_response(json_response(StatusCode::OK, USAGE_PAYLOAD))
                .await;
            res.into_body().collect().await.expect("body");
            None
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_requests_cannot_overspend_a_capped_lease() {
    const CAP_REQUESTS: usize = 3;
    const CALLERS: usize = 24;
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join("audit.db");
    let ledger = Arc::new(AuditLedger::open(&path).expect("ledger"));
    let cap = CAP_REQUESTS as u64 * USAGE_TOKENS;
    let (id, token) = mint_budget(&ledger, token_cap(cap));

    // Two proxies with separate ledger connections, like two processes sharing the database.
    let proxies = [
        harness(SPEND_POLICY, None, ledger),
        harness(
            SPEND_POLICY,
            None,
            Arc::new(AuditLedger::open(&path).expect("second connection")),
        ),
    ];
    let calls: Vec<_> = (0..CALLERS)
        .map(|n| {
            tokio::spawn(metered_call(
                Arc::clone(&proxies[n % 2].shared),
                token.clone(),
            ))
        })
        .collect();

    let mut forwarded = 0;
    for call in calls {
        match call.await.expect("join") {
            None => forwarded += 1,
            Some(status) => assert_eq!(status, StatusCode::TOO_MANY_REQUESTS),
        }
    }
    assert_eq!(forwarded, CAP_REQUESTS);
    assert_eq!(spent_tokens(&proxies[0].ledger, &id), cap);
}

/// Forwards one metered request, failing if an earlier one still holds the budget.
async fn forwarded_with_free_budget(h: &Harness, token: &str) -> HyperionProxyHandler {
    let mut handler = HyperionProxyHandler::new(Arc::clone(&h.shared));
    let req = llm_request(Some(token), "{}", false);
    tokio::time::timeout(Duration::from_secs(2), forwarded(&mut handler, req))
        .await
        .expect("budget must be free");
    handler
}

#[tokio::test]
async fn failed_and_abandoned_requests_release_the_budget_without_a_charge() {
    let ledger = Arc::new(AuditLedger::open_in_memory().expect("ledger"));
    let (id, token) = mint_budget(&ledger, token_cap(100));
    let h = harness(SPEND_POLICY, None, ledger);

    // Upstream error status: the response body carries no usage.
    let mut handler = forwarded_with_free_budget(&h, &token).await;
    let res = handler
        .process_response(json_response(StatusCode::INTERNAL_SERVER_ERROR, "{}"))
        .await;
    res.into_body().collect().await.expect("body");

    // Transport failure or client disconnect: the in-flight request is just dropped.
    drop(forwarded_with_free_budget(&h, &token).await);

    // A response that cannot be metered.
    let mut handler = forwarded_with_free_budget(&h, &token).await;
    drop(handler.process_response(Response::new(Body::empty())).await);

    // The client abandons the response body without reading it.
    let mut handler = forwarded_with_free_budget(&h, &token).await;
    let unread = json_response(StatusCode::OK, "{}");
    drop(handler.process_response(unread).await);

    forwarded_with_free_budget(&h, &token).await;
    assert_eq!(spent_tokens(&h.ledger, &id), 0);
}

#[tokio::test]
async fn unreservable_budget_is_denied_before_forwarding() {
    let dir = tempdir().expect("tempdir");
    let ledger = Arc::new(AuditLedger::open(dir.path().join("audit.db")).expect("ledger"));
    let (id, token) = mint_budget(&ledger, token_cap(100));
    std::fs::create_dir(dir.path().join(format!("audit.db.{id}.lock"))).expect("block lock file");
    let h = harness(SPEND_POLICY, None, ledger);
    let mut handler = HyperionProxyHandler::new(Arc::clone(&h.shared));

    let denied = lease_denial(&mut handler, llm_request(Some(&token), "{}", true)).await;
    assert_eq!(denied["reason"], "unverifiable");
    assert_eq!(latest_event(&h.ledger).action, PolicyAction::Deny);
}
