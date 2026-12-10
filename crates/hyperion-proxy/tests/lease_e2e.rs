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
    LEASE_DENIED_ERROR, LEASE_HEADER, LocalCa, OUTPUT_CLAMPED_HEADER, ProxyShared, start_proxy,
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

/// 33 bytes, so it holds 11 input tokens plus 1 output token: 38 micro-dollars on gpt-4o.
const SMALL_CHAT: &str = r#"{"model":"gpt-4o","max_tokens":1}"#;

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
    let (actual, denied) = answered_locally(handler, llm_request(token, SMALL_CHAT, false)).await;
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
                max_spend_usd_micros: Some(40),
                max_total_tokens: None,
            },
        );
        let h = harness(SPEND_POLICY, None, ledger);
        let mut handler = HyperionProxyHandler::new(Arc::clone(&h.shared));
        let outbound = forwarded(&mut handler, llm_request(Some(&token), SMALL_CHAT, false)).await;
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
            max_total_tokens: Some(1_000),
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
        // No limit was requested, so one that fits the capped lease is written in.
        let limit = json["max_completion_tokens"].as_u64().expect("clamped");
        assert!(limit < 1_000);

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
                b"data: {\"model\":\"gpt-4o-mini\",\"usage\":{\"prompt_tokens\":400,\"completion_tokens\":100}}\n\ndata: [DONE]\n\n",
            )))
        }));
        let res = Response::builder()
            .header(header::CONTENT_TYPE, "text/event-stream")
            .body(Body::from(StreamBody::new(stream)))
            .expect("response");
        let res = handler.process_response(res).await;
        assert_eq!(res.headers()[OUTPUT_CLAMPED_HEADER], limit.to_string());
        let mut body = res.into_body();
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
    assert_eq!(read_tokens(&session_id), 1_000);
    assert_eq!(read_tokens(&header_id), 500);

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

// --- Authorization holds ---------------------------------------------------------------

/// 35 bytes: 12 input tokens, so 112 tokens held.
const HUNDRED_CHAT: &str = r#"{"model":"gpt-4o","max_tokens":100}"#;
const HUNDRED_HOLD: u64 = 112;

fn token_cap(tokens: u64) -> hyperion_core::SpendLimitConfig {
    hyperion_core::SpendLimitConfig {
        max_spend_usd_micros: None,
        max_total_tokens: Some(tokens),
    }
}

/// `(spent, held)` tokens for a lease.
fn tokens_of(ledger: &AuditLedger, id: &str) -> (u64, u64) {
    let spent = ledger
        .get_lease(id)
        .expect("read")
        .expect("lease")
        .budget
        .spent_tokens;
    let held = ledger.held_lease_amounts().expect("held");
    (spent, held.get(id).map_or(0, |held| held.tokens))
}

fn capped_harness(limits: hyperion_core::SpendLimitConfig) -> (Harness, String, String) {
    let ledger = Arc::new(AuditLedger::open_in_memory().expect("ledger"));
    let (id, token) = mint_budget(&ledger, limits);
    (harness(SPEND_POLICY, None, ledger), id, token)
}

fn chat(token: &str, body: &'static str) -> Request<Body> {
    llm_request(Some(token), body, false)
}

fn usage_response(content_type: &str, payload: &'static str) -> Response<Body> {
    Response::builder()
        .header(header::CONTENT_TYPE, content_type)
        .body(Body::from(payload))
        .expect("response")
}

async fn denial(
    handler: &mut HyperionProxyHandler,
    req: Request<Body>,
) -> (StatusCode, serde_json::Value) {
    let (status, res) = answered_locally(handler, req).await;
    let body = res.into_body().collect().await.expect("body").to_bytes();
    (status, serde_json::from_slice(&body).expect("denial JSON"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_requests_hold_their_cost_and_run_in_parallel() {
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join("audit.db");
    // Two proxies with their own connections, as two processes sharing audit.db would be.
    let first = Arc::new(AuditLedger::open(&path).expect("ledger"));
    let (id, token) = mint_budget(&first, token_cap(3 * HUNDRED_HOLD));
    let second = Arc::new(AuditLedger::open(&path).expect("second"));
    let proxies = [
        harness(SPEND_POLICY, None, first),
        harness(SPEND_POLICY, None, second),
    ];

    // Admitted requests meet here before any response arrives. Had they been queued
    // behind one another, the barrier would never open.
    let in_flight = Arc::new(tokio::sync::Barrier::new(4));
    let denied = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let tasks: Vec<_> = (0..24)
        .map(|i| {
            let mut handler = HyperionProxyHandler::new(Arc::clone(&proxies[i % 2].shared));
            let (token, in_flight) = (token.clone(), Arc::clone(&in_flight));
            let denied = Arc::clone(&denied);
            tokio::spawn(async move {
                match handler.process_request(chat(&token, HUNDRED_CHAT)).await {
                    RequestOrResponse::Request(_) => {
                        in_flight.wait().await;
                        in_flight.wait().await;
                        let res = usage_response(
                            "application/json",
                            r#"{"usage":{"prompt_tokens":12,"completion_tokens":100}}"#,
                        );
                        let res = handler.process_response(res).await;
                        res.into_body().collect().await.expect("body");
                    }
                    RequestOrResponse::Response(res) => {
                        assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
                        denied.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                }
            })
        })
        .collect();

    let ledger = &proxies[0].ledger;
    tokio::time::timeout(Duration::from_secs(20), async {
        in_flight.wait().await;
        while denied.load(std::sync::atomic::Ordering::SeqCst) < 21 {
            tokio::task::yield_now().await;
        }
        assert_eq!(tokens_of(ledger, &id), (0, 3 * HUNDRED_HOLD));
        in_flight.wait().await;
        for task in tasks {
            task.await.expect("task");
        }
    })
    .await
    .expect("admitted requests must overlap");
    assert_eq!(denied.load(std::sync::atomic::Ordering::SeqCst), 21);
    assert_eq!(tokens_of(ledger, &id), (3 * HUNDRED_HOLD, 0));
}

#[tokio::test]
async fn an_oversized_output_limit_is_clamped_to_what_the_budget_can_pay() {
    let (h, id, token) = capped_harness(token_cap(1_000));
    let mut handler = HyperionProxyHandler::new(Arc::clone(&h.shared));
    let outbound = forwarded(
        &mut handler,
        chat(&token, r#"{"model":"gpt-4o","max_tokens":90000}"#),
    )
    .await;
    let length: usize = outbound.headers()[header::CONTENT_LENGTH]
        .to_str()
        .expect("ascii")
        .parse()
        .expect("number");
    let body = outbound
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    assert_eq!(body.len(), length);
    let json: serde_json::Value = serde_json::from_slice(&body).expect("JSON");
    // 37 bytes in: 13 input tokens, leaving 987.
    assert_eq!(json["max_tokens"], 987);
    assert_eq!(tokens_of(&h.ledger, &id), (0, 1_000));

    let res = usage_response(
        "application/json",
        r#"{"usage":{"prompt_tokens":10,"completion_tokens":5}}"#,
    );
    let res = handler.process_response(res).await;
    assert_eq!(res.headers()[OUTPUT_CLAMPED_HEADER], "987");
    res.into_body().collect().await.expect("body");
    assert_eq!(tokens_of(&h.ledger, &id), (15, 0));
}

#[tokio::test]
async fn a_budget_too_small_for_a_useful_answer_is_denied() {
    let (h, id, token) = capped_harness(token_cap(200));
    let mut handler = HyperionProxyHandler::new(Arc::clone(&h.shared));
    let (status, json) = denial(&mut handler, chat(&token, r#"{"model":"gpt-4o"}"#)).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(json["reason"], "token_limit_exceeded");
    assert!(
        json["message"]
            .as_str()
            .expect("message")
            .contains("budget exceeded")
    );
    assert_eq!(tokens_of(&h.ledger, &id), (0, 0));
}

#[tokio::test]
async fn a_client_that_disconnects_mid_stream_is_charged_the_whole_hold() {
    use http_body_util::StreamBody;

    let (h, id, token) = capped_harness(token_cap(10_000));
    let mut handler = HyperionProxyHandler::new(Arc::clone(&h.shared));
    forwarded(&mut handler, chat(&token, HUNDRED_CHAT)).await;

    // The opening event reports usage, but it is not the final count.
    let opening = futures_util::stream::once(async {
        Ok(http_body::Frame::data(Bytes::from_static(
            b"data: {\"choices\":[{}],\"usage\":{\"prompt_tokens\":1}}\n\n",
        )))
    })
    .chain(futures_util::stream::pending());
    let res = Response::builder()
        .header(header::CONTENT_TYPE, "text/event-stream")
        .body(Body::from(StreamBody::new(opening)))
        .expect("response");
    let mut body = handler.process_response(res).await.into_body();
    body.frame().await.expect("frame").expect("data");
    drop(body);

    tokio::time::timeout(Duration::from_secs(5), async {
        while tokens_of(&h.ledger, &id) != (HUNDRED_HOLD, 0) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("hold captured");
}

#[tokio::test]
async fn upstream_failures_release_only_what_never_reached_the_provider() {
    for (connect, status, spent) in [
        (true, None, 0),
        (false, None, HUNDRED_HOLD),
        (false, Some(StatusCode::BAD_REQUEST), 0),
        // Provider errors (including Anthropic's 529 overload) generated nothing, so
        // retry loops don't burn the budget.
        (false, Some(StatusCode::INTERNAL_SERVER_ERROR), 0),
        (false, StatusCode::from_u16(529).ok(), 0),
        (false, Some(StatusCode::OK), HUNDRED_HOLD),
    ] {
        let (h, id, token) = capped_harness(token_cap(10_000));
        let mut handler = HyperionProxyHandler::new(Arc::clone(&h.shared));
        forwarded(&mut handler, chat(&token, HUNDRED_CHAT)).await;
        match status {
            None => {
                let res = handler.process_upstream_error(connect, "boom").await;
                assert_eq!(res.status(), StatusCode::BAD_GATEWAY);
            }
            Some(status) => {
                // No usage report of any kind.
                let mut res = usage_response("application/json", r#"{"error":"x"}"#);
                *res.status_mut() = status;
                let res = handler.process_response(res).await;
                res.into_body().collect().await.expect("body");
            }
        }
        assert_eq!(
            tokens_of(&h.ledger, &id),
            (spent, 0),
            "connect={connect} status={status:?}"
        );
    }
}

#[tokio::test]
async fn usage_beyond_the_hold_is_charged_and_noted_in_the_audit_log() {
    let (h, id, token) = capped_harness(token_cap(10_000));
    let mut handler = HyperionProxyHandler::new(Arc::clone(&h.shared));
    forwarded(&mut handler, chat(&token, HUNDRED_CHAT)).await;
    let res = usage_response(
        "application/json",
        r#"{"usage":{"prompt_tokens":900,"completion_tokens":100}}"#,
    );
    let res = handler.process_response(res).await;
    assert_eq!(res.status(), StatusCode::OK);
    res.into_body().collect().await.expect("body");
    assert_eq!(tokens_of(&h.ledger, &id), (1_000, 0));
    let events = h.ledger.list_audit_events(10).expect("events");
    let note = events
        .iter()
        .find_map(|event| event.error.as_deref().filter(|e| e.contains("exceeded")))
        .expect("overage row");
    assert!(
        note.contains("held 112 tokens") && note.contains("charged 1000 tokens"),
        "{note}"
    );
}

#[tokio::test]
async fn starting_a_proxy_captures_holds_left_by_a_dead_one() {
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join("audit.db");
    let id = {
        let ledger = AuditLedger::open(&path).expect("ledger");
        let (id, _) = mint_budget(&ledger, token_cap(10_000));
        place_raw_hold(&ledger, &id);
        assert_eq!(tokens_of(&ledger, &id), (0, HUNDRED_HOLD));
        id
    };
    let h = harness(
        SPEND_POLICY,
        None,
        Arc::new(AuditLedger::open(&path).expect("reopen")),
    );
    assert_eq!(tokens_of(&h.ledger, &id), (HUNDRED_HOLD, 0));
}

fn place_raw_hold(ledger: &AuditLedger, id: &str) {
    let Some(hyperion_core::RequestClass::Generation(generation)) = hyperion_core::classify_request(
        "api.openai.com",
        "POST",
        "/v1/chat/completions",
        HUNDRED_CHAT.as_bytes(),
    ) else {
        panic!("generation");
    };
    let quote = generation.quote(&hyperion_core::PriceTable::default(), HUNDRED_CHAT.len());
    ledger
        .place_lease_hold(&[id.to_owned()], &quote, now_ms())
        .expect("ledger")
        .expect("admitted");
}

#[tokio::test]
async fn requests_in_flight_per_lease_are_bounded() {
    let (h, id, token) = capped_harness(token_cap(u64::MAX));
    for _ in 0..hyperion_core::MAX_ACTIVE_HOLDS_PER_LEASE {
        place_raw_hold(&h.ledger, &id);
    }
    let mut handler = HyperionProxyHandler::new(Arc::clone(&h.shared));
    let (status, json) = denial(&mut handler, chat(&token, HUNDRED_CHAT)).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(json["reason"], "too_many_in_flight");
}

#[tokio::test]
async fn a_dollar_cap_refuses_a_model_without_a_price() {
    const BODY: &str = r#"{"model":"gpt-unreleased","max_tokens":10}"#;
    let dollars = hyperion_core::SpendLimitConfig {
        max_spend_usd_micros: Some(1_000_000),
        max_total_tokens: None,
    };
    let (h, id, token) = capped_harness(dollars);
    let mut handler = HyperionProxyHandler::new(Arc::clone(&h.shared));
    let (status, json) = denial(&mut handler, chat(&token, BODY)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(json["reason"], "unknown_model");
    assert_eq!(json["lease_id"], id.as_str());
    assert!(
        json["message"]
            .as_str()
            .expect("message")
            .contains("gpt-unreleased")
    );

    // A configured price admits it, and a token cap never needed one.
    let ledger = Arc::new(AuditLedger::open_in_memory().expect("ledger"));
    let (_, token) = mint_budget(&ledger, dollars);
    let priced = format!(
        "{SPEND_POLICY}\n[leases.prices.gpt-unreleased]\n\
         input_usd_per_million = 1.0\noutput_usd_per_million = 2.0\n"
    );
    let h = harness(&priced, None, ledger);
    let mut handler = HyperionProxyHandler::new(Arc::clone(&h.shared));
    forwarded(&mut handler, chat(&token, BODY)).await;

    let (h, _, token) = capped_harness(token_cap(1_000));
    let mut handler = HyperionProxyHandler::new(Arc::clone(&h.shared));
    forwarded(&mut handler, chat(&token, BODY)).await;
}

#[tokio::test]
async fn work_that_cannot_be_bounded_is_refused_under_a_cap() {
    let (h, _, token) = capped_harness(token_cap(1_000_000));
    let mut handler = HyperionProxyHandler::new(Arc::clone(&h.shared));
    let batch = Request::post("https://api.openai.com/v1/batches")
        .header(LEASE_HEADER, &token)
        .body(Body::from("{}"))
        .expect("request");
    let (status, json) = denial(&mut handler, batch).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(json["reason"], "unbounded_cost");
}

#[tokio::test]
async fn a_ledger_that_cannot_record_the_hold_denies_the_request() {
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join("audit.db");
    let ledger = Arc::new(AuditLedger::open(&path).expect("ledger"));
    let (_, token) = mint_budget(&ledger, token_cap(1_000));
    let h = harness(SPEND_POLICY, None, ledger);
    rusqlite::Connection::open(&path)
        .expect("raw connection")
        .execute_batch("DROP TABLE lease_holds;")
        .expect("drop");
    let mut handler = HyperionProxyHandler::new(Arc::clone(&h.shared));
    let (status, json) = denial(&mut handler, chat(&token, HUNDRED_CHAT)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(json["reason"], "unverifiable");
}
