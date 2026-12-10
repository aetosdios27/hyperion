use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Body as AxumBody;
use axum::routing::get;
use bytes::Bytes;
use http::header::{self, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use http_body_util::BodyExt;
use hudsucker::futures::channel::mpsc;
use hudsucker::{Body, RequestOrResponse};
use hyperion_core::{
    AuditFeedResponse, AuditLedger, CapabilityTokenService, DecisionAction, DecisionRequest,
    DecisionResponse, EscalationDetail, EscalationStatus, HealthResponse, InMemoryVault,
    PolicyAction, PolicyEngine, SecretValue, SecretVault, WsServerEvent,
};
use hyperion_proxy::{
    ControlState, DEFAULT_CA_CACHE_SIZE, EscalationCoordinator, FreezeRequest, FreezeResolution,
    HyperionProxyHandler, LocalCa, ProxyError, ProxyShared, local_router, relay_router,
};
use tempfile::tempdir;
use tower::ServiceExt;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock")
        .as_millis() as u64
}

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

#[test]
fn local_ca_generates_persists_reloads_and_builds_authority() {
    let dir = tempdir().expect("tempdir");
    let ca1 = LocalCa::load_or_generate(dir.path()).expect("generate CA");
    assert!(ca1.cert_pem_path().exists());
    assert!(ca1.key_pem_path().exists());
    assert!(ca1.cert_pem().contains("BEGIN CERTIFICATE"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(ca1.key_pem_path())
            .expect("key metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "CA private key must have 0600 permissions");
    }

    // Debug output must never leak private key material.
    let dbg = format!("{ca1:?}");
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains("PRIVATE KEY"));

    // Trust env vars point to cert_pem_path.
    let env_vars = ca1.trust_env_vars();
    assert_eq!(env_vars.len(), 4);
    for (_, path) in env_vars {
        assert_eq!(path, ca1.cert_pem_path());
    }

    // Reloading from same dir preserves identical cert.
    let ca2 = LocalCa::load_or_generate(dir.path()).expect("reload CA");
    assert_eq!(ca1.cert_pem(), ca2.cert_pem());

    // Building Hudsucker RcgenAuthority succeeds.
    let _authority = ca2
        .build_authority(DEFAULT_CA_CACHE_SIZE)
        .expect("build RcgenAuthority");
}

#[tokio::test]
async fn freeze_coordinator_approve_edit_deny_timeout_and_queue_full() {
    let ledger = Arc::new(AuditLedger::open_in_memory().expect("ledger"));
    let tokens = Arc::new(CapabilityTokenService::generate());
    let coord = Arc::new(EscalationCoordinator::with_limits(
        Arc::clone(&ledger),
        Arc::clone(&tokens),
        2,
        1024,
    ));
    let mut events_rx = coord.subscribe();

    // 1. Approve flow
    let c1 = Arc::clone(&coord);
    let freeze_handle = tokio::spawn(async move { c1.freeze(sample_freeze_request(30)).await });

    let created = match tokio::time::timeout(Duration::from_secs(2), events_rx.recv())
        .await
        .expect("recv timeout")
        .expect("event")
    {
        WsServerEvent::EscalationCreated { escalation } => escalation,
        other => panic!("expected EscalationCreated, got {other:?}"),
    };
    let token =
        extract_token_from_path(created.capability_path.as_deref().expect("capability_path"));

    let resp = coord
        .decide(
            &created.id,
            &token,
            DecisionRequest {
                action: DecisionAction::Approve,
                edited_headers: None,
                edited_body: None,
                reason: Some("looks good".to_owned()),
                remember_session: false,
            },
            now_ms(),
        )
        .await
        .expect("approve");
    assert_eq!(resp.status, EscalationStatus::Approved);

    let outcome = freeze_handle.await.expect("join").expect("freeze approve");
    assert_eq!(outcome.status, EscalationStatus::Approved);
    assert!(outcome.is_allowed());
    assert_eq!(outcome.resolution, FreezeResolution::Approve);

    let resolved = events_rx.recv().await.expect("resolved event");
    assert!(matches!(
        resolved,
        WsServerEvent::EscalationResolved {
            status: EscalationStatus::Approved,
            ..
        }
    ));

    // 2. Edit flow
    let c2 = Arc::clone(&coord);
    let edit_handle = tokio::spawn(async move { c2.freeze(sample_freeze_request(30)).await });
    let created_edit = match events_rx.recv().await.expect("created") {
        WsServerEvent::EscalationCreated { escalation } => escalation,
        other => panic!("expected EscalationCreated, got {other:?}"),
    };
    let edit_token = extract_token_from_path(
        created_edit
            .capability_path
            .as_deref()
            .expect("capability_path"),
    );
    let mut new_headers = BTreeMap::new();
    new_headers.insert("x-reviewed-by".to_owned(), "operator".to_owned());
    coord
        .decide(
            &created_edit.id,
            &edit_token,
            DecisionRequest {
                action: DecisionAction::Edit,
                edited_headers: Some(new_headers.clone()),
                edited_body: Some(r#"{"amount":1000}"#.to_owned()),
                reason: Some("lowered amount".to_owned()),
                remember_session: false,
            },
            now_ms(),
        )
        .await
        .expect("edit");
    let edit_outcome = edit_handle.await.expect("join").expect("freeze edit");
    assert_eq!(edit_outcome.status, EscalationStatus::EditedAndApproved);
    assert!(edit_outcome.is_allowed());
    assert_eq!(
        edit_outcome.resolution,
        FreezeResolution::Edit {
            headers: Some(new_headers),
            body: Some(r#"{"amount":1000}"#.to_owned()),
        }
    );
    let _ = events_rx.recv().await.expect("resolved");

    // 3. Deny flow
    let c3 = Arc::clone(&coord);
    let deny_handle = tokio::spawn(async move { c3.freeze(sample_freeze_request(30)).await });
    let created_deny = match events_rx.recv().await.expect("created") {
        WsServerEvent::EscalationCreated { escalation } => escalation,
        other => panic!("expected EscalationCreated, got {other:?}"),
    };
    let deny_token = extract_token_from_path(
        created_deny
            .capability_path
            .as_deref()
            .expect("capability_path"),
    );
    coord
        .decide(
            &created_deny.id,
            &deny_token,
            DecisionRequest {
                action: DecisionAction::Deny,
                edited_headers: None,
                edited_body: None,
                reason: Some("too risky".to_owned()),
                remember_session: false,
            },
            now_ms(),
        )
        .await
        .expect("deny");
    let deny_outcome = deny_handle.await.expect("join").expect("freeze deny");
    assert_eq!(deny_outcome.status, EscalationStatus::Denied);
    assert!(!deny_outcome.is_allowed());
    let _ = events_rx.recv().await.expect("resolved");

    // 4. Timeout flow (fails closed)
    let timeout_outcome = coord
        .freeze(sample_freeze_request(1))
        .await
        .expect("timeout outcome");
    assert_eq!(timeout_outcome.status, EscalationStatus::TimedOut);
    assert!(!timeout_outcome.is_allowed());
    let persisted = ledger
        .get_escalation(&timeout_outcome.escalation_id)
        .expect("get")
        .expect("present");
    assert_eq!(persisted.status, EscalationStatus::TimedOut);

    // 5. Queue full flow (max_pending = 2 -> 3rd fails closed with EscalationQueueFull)
    let cq1 = Arc::clone(&coord);
    let cq2 = Arc::clone(&coord);
    let h1 = tokio::spawn(async move { cq1.freeze(sample_freeze_request(30)).await });
    let h2 = tokio::spawn(async move { cq2.freeze(sample_freeze_request(30)).await });

    // Wait until both are parked.
    for _ in 0..50 {
        if coord.pending_count() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(coord.pending_count(), 2);

    let err = coord
        .freeze(sample_freeze_request(30))
        .await
        .expect_err("3rd escalation must fail closed when queue is full");
    assert!(matches!(err, ProxyError::EscalationQueueFull { max: 2 }));

    // Cancel remaining pending escalations cleanly.
    coord.cancel_all_pending();
    let r1 = h1.await.expect("join 1").expect("cancel 1");
    let r2 = h2.await.expect("join 2").expect("cancel 2");
    assert_eq!(r1.status, EscalationStatus::Cancelled);
    assert_eq!(r2.status, EscalationStatus::Cancelled);
}

#[tokio::test]
async fn control_plane_local_router_endpoints_and_token_enforcement() {
    let ledger = Arc::new(AuditLedger::open_in_memory().expect("ledger"));
    let tokens = Arc::new(CapabilityTokenService::generate());
    let coord = Arc::new(EscalationCoordinator::new(
        Arc::clone(&ledger),
        Arc::clone(&tokens),
    ));
    let control_state = ControlState::new(Arc::clone(&coord));
    let operator_token = control_state.operator_token().to_owned();
    let app = local_router(control_state, None);

    // GET /api/health
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/health")
                .body(AxumBody::empty())
                .expect("req"),
        )
        .await
        .expect("health");
    assert_eq!(res.status(), StatusCode::OK);
    let body = res.into_body().collect().await.expect("body").to_bytes();
    let health: HealthResponse = serde_json::from_slice(&body).expect("json");
    assert_eq!(health.status, "ok");
    assert_eq!(health.pending_escalations, 0);

    // Park a frozen request so we have a real pending escalation.
    let mut rx = coord.subscribe();
    let c_spawn = Arc::clone(&coord);
    let freeze_task = tokio::spawn(async move { c_spawn.freeze(sample_freeze_request(60)).await });
    let created = match rx.recv().await.expect("event") {
        WsServerEvent::EscalationCreated { escalation } => escalation,
        other => panic!("unexpected event {other:?}"),
    };
    let token =
        extract_token_from_path(created.capability_path.as_deref().expect("capability_path"));

    // GET /api/audit (operator-authenticated) includes the pending escalation but never its
    // raw capability_path.
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/audit?limit=50")
                .header("x-hyperion-operator-token", operator_token.as_str())
                .body(AxumBody::empty())
                .expect("req"),
        )
        .await
        .expect("audit");
    assert_eq!(res.status(), StatusCode::OK);
    let body = res.into_body().collect().await.expect("body").to_bytes();
    let feed: AuditFeedResponse = serde_json::from_slice(&body).expect("json");
    assert_eq!(feed.pending_escalations.len(), 1);
    assert_eq!(feed.pending_escalations[0].id, created.id);
    assert!(feed.pending_escalations[0].capability_path.is_none());

    // GET /api/escalations/{id} without token -> 401
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/escalations/{}", created.id))
                .body(AxumBody::empty())
                .expect("req"),
        )
        .await
        .expect("missing token");
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // GET /api/escalations/{id} with wrong token -> 401
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/escalations/{}?token=bad.token", created.id))
                .body(AxumBody::empty())
                .expect("req"),
        )
        .await
        .expect("bad token");
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // GET /api/escalations/{id} with expired token -> 401
    let expired_token = tokens.mint(&created.id, 1).expect("mint expired");
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/escalations/{}?token={}",
                    created.id, expired_token
                ))
                .body(AxumBody::empty())
                .expect("req"),
        )
        .await
        .expect("expired token");
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // GET /api/escalations/{id} with valid token -> 200
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/escalations/{}?token={}", created.id, token))
                .body(AxumBody::empty())
                .expect("req"),
        )
        .await
        .expect("valid get");
    assert_eq!(res.status(), StatusCode::OK);
    let body = res.into_body().collect().await.expect("body").to_bytes();
    let detail: EscalationDetail = serde_json::from_slice(&body).expect("json");
    assert_eq!(detail.id, created.id);
    assert_eq!(detail.status, EscalationStatus::Pending);

    // POST /api/escalations/{id}/decide with valid Bearer token -> 200 Approved
    let approve_body = serde_json::to_vec(&DecisionRequest {
        action: DecisionAction::Approve,
        edited_headers: None,
        edited_body: None,
        reason: Some("ok".to_owned()),
        remember_session: false,
    })
    .expect("json");
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/escalations/{}/decide", created.id))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(AxumBody::from(approve_body.clone()))
                .expect("req"),
        )
        .await
        .expect("decide approve");
    assert_eq!(res.status(), StatusCode::OK);
    let body = res.into_body().collect().await.expect("body").to_bytes();
    let decided: DecisionResponse = serde_json::from_slice(&body).expect("json");
    assert_eq!(decided.status, EscalationStatus::Approved);

    let outcome = freeze_task.await.expect("join").expect("outcome");
    assert_eq!(outcome.status, EscalationStatus::Approved);

    // Replay same token -> 401 Unauthorized
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/escalations/{}/decide", created.id))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(AxumBody::from(approve_body.clone()))
                .expect("req"),
        )
        .await
        .expect("replay");
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // Fresh valid token on already-resolved escalation -> 409 Conflict
    let second_token = tokens
        .mint(&created.id, now_ms() + 60_000)
        .expect("mint second");
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/escalations/{}/decide", created.id))
                .header(header::AUTHORIZATION, format!("Bearer {second_token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(AxumBody::from(approve_body))
                .expect("req"),
        )
        .await
        .expect("conflict");
    assert_eq!(res.status(), StatusCode::CONFLICT);

    // Invalid edit (empty edited_headers and edited_body) -> 400 Bad Request
    let third_token = tokens
        .mint(&created.id, now_ms() + 60_000)
        .expect("mint third");
    let bad_edit = serde_json::to_vec(&DecisionRequest {
        action: DecisionAction::Edit,
        edited_headers: None,
        edited_body: None,
        reason: None,
        remember_session: false,
    })
    .expect("json");
    let res = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/escalations/{}/decide", created.id))
                .header(header::AUTHORIZATION, format!("Bearer {third_token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(AxumBody::from(bad_edit))
                .expect("req"),
        )
        .await
        .expect("bad edit");
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn relay_router_strictly_blocks_dashboard_and_allows_token_gated_escalations() {
    let ledger = Arc::new(AuditLedger::open_in_memory().expect("ledger"));
    let tokens = Arc::new(CapabilityTokenService::generate());
    let coord = Arc::new(EscalationCoordinator::new(
        Arc::clone(&ledger),
        Arc::clone(&tokens),
    ));

    let static_ui = Router::new()
        .route("/escalate/{id}", get(|| async { "escalate-ui" }))
        .route("/assets/{*path}", get(|| async { "asset-js" }))
        .route("/favicon.ico", get(|| async { "icon" }))
        .route("/favicon.svg", get(|| async { "svg" }));

    let relay = relay_router(ControlState::new(Arc::clone(&coord)), Some(static_ui));

    // All non-escalation routes and traversal/encoded-separator paths MUST return 403 Forbidden
    // so relay users cannot scrape tokens or escape the allowlist.
    for forbidden_path in [
        "/api/audit",
        "/api/events",
        "/api/health",
        "/",
        "/unknown/path",
        "/assets/../secret.txt",
        "/assets/%2e%2e/secret.txt",
        "/escalate/esc_1%2fdecide",
    ] {
        let res = relay
            .clone()
            .oneshot(
                Request::builder()
                    .uri(forbidden_path)
                    .body(AxumBody::empty())
                    .expect("req"),
            )
            .await
            .expect("relay response");
        assert_eq!(
            res.status(),
            StatusCode::FORBIDDEN,
            "relay must forbid {forbidden_path}"
        );
    }

    // Static escalation UI routes are delegated cleanly.
    for allowed_static in [
        "/escalate/esc_1",
        "/assets/app.js",
        "/favicon.ico",
        "/favicon.svg",
    ] {
        let res = relay
            .clone()
            .oneshot(
                Request::builder()
                    .uri(allowed_static)
                    .body(AxumBody::empty())
                    .expect("req"),
            )
            .await
            .expect("static response");
        assert_eq!(
            res.status(),
            StatusCode::OK,
            "relay should serve {allowed_static}"
        );
    }

    // Park a frozen request and verify GET + POST work on relay with valid token.
    let mut rx = coord.subscribe();
    let c_spawn = Arc::clone(&coord);
    let freeze_task = tokio::spawn(async move { c_spawn.freeze(sample_freeze_request(60)).await });
    let created = match rx.recv().await.expect("event") {
        WsServerEvent::EscalationCreated { escalation } => escalation,
        other => panic!("unexpected event {other:?}"),
    };
    let token =
        extract_token_from_path(created.capability_path.as_deref().expect("capability_path"));

    let res = relay
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/escalations/{}?token={}", created.id, token))
                .body(AxumBody::empty())
                .expect("req"),
        )
        .await
        .expect("relay get escalation");
    assert_eq!(res.status(), StatusCode::OK);

    let decide_body = serde_json::to_vec(&DecisionRequest {
        action: DecisionAction::Deny,
        edited_headers: None,
        edited_body: None,
        reason: Some("denied from phone".to_owned()),
        remember_session: false,
    })
    .expect("json");
    let res = relay
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/escalations/{}/decide", created.id))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(AxumBody::from(decide_body))
                .expect("req"),
        )
        .await
        .expect("relay decide");
    assert_eq!(res.status(), StatusCode::OK);

    let outcome = freeze_task.await.expect("join").expect("outcome");
    assert_eq!(outcome.status, EscalationStatus::Denied);
}

#[tokio::test]
async fn proxy_forces_accept_encoding_identity_and_blocks_compressed_responses() {
    let shared = make_shared(
        "version = 1",
        &[("HYP_GHOST_OPENAI", "sk-live-openai/secret+42")],
    );

    // Test 1: Outbound request with injected secret strips gzip/br and forces Accept-Encoding: identity.
    // Upstream response with Content-Encoding: gzip fails closed with 502 Bad Gateway.
    for encoding in ["gzip", "br"] {
        let mut handler = HyperionProxyHandler::new(Arc::clone(&shared));
        let req = Request::builder()
            .method(Method::POST)
            .uri("https://api.openai.com/v1/responses")
            .header(header::AUTHORIZATION, "Bearer HYP_GHOST_OPENAI")
            .header(header::ACCEPT_ENCODING, "gzip, deflate, br")
            .body(Body::from(r#"{"key":"HYP_GHOST_OPENAI"}"#))
            .expect("req");

        let outbound = match handler.process_request(req).await {
            RequestOrResponse::Request(r) => r,
            RequestOrResponse::Response(resp) => {
                panic!("expected forwarded request, got status {}", resp.status())
            }
        };

        assert_eq!(
            outbound
                .headers()
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok()),
            Some("Bearer sk-live-openai/secret+42")
        );
        let accept_encodings: Vec<&str> = outbound
            .headers()
            .get_all(header::ACCEPT_ENCODING)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        assert_eq!(
            accept_encodings,
            vec!["identity"],
            "must force Accept-Encoding: identity exactly once when secrets are injected"
        );

        let compressed_res = Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_ENCODING, encoding)
            .header(header::CONTENT_LENGTH, "16")
            .body(Body::from("fake-compressed!"))
            .expect("res");

        let final_res = handler.process_response(compressed_res).await;
        assert_eq!(
            final_res.status(),
            StatusCode::BAD_GATEWAY,
            "upstream {encoding} response on secret-injected request must fail closed with 502"
        );
        let body = final_res
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        assert!(!String::from_utf8_lossy(&body).contains("fake-compressed!"));
    }

    // Verify audit ledger recorded placeholder names only, never real secret values.
    let events = shared.ledger.list_audit_events(10).expect("events");
    assert_eq!(events.len(), 2);
    for ev in &events {
        assert_eq!(ev.status_code, Some(502));
        assert_eq!(ev.ghost_placeholders, vec!["HYP_GHOST_OPENAI"]);
        let json = serde_json::to_string(ev).expect("json");
        assert!(!json.contains("sk-live-openai"));
    }
}

#[tokio::test]
async fn proxy_requires_https_for_ghost_substitution_outside_loopback() {
    let policy = r#"
        version = 1
        [secrets.STRIPE]
        hosts = ["api.stripe.com", "127.0.0.1", "localhost", "[::1]"]
        allow_body = true
    "#;
    let shared = make_shared(policy, &[("HYP_GHOST_STRIPE", "stripe-test-secret")]);

    for (origin, expected) in [
        ("http://api.stripe.com", "HYP_GHOST_STRIPE"),
        ("http://api.stripe.com:443", "HYP_GHOST_STRIPE"),
        ("https://api.stripe.com", "stripe-test-secret"),
        ("http://127.0.0.1:1234", "stripe-test-secret"),
        ("http://localhost:1234", "stripe-test-secret"),
        ("http://[::1]:1234", "stripe-test-secret"),
    ] {
        let mut handler = HyperionProxyHandler::new(Arc::clone(&shared));
        let req = Request::post(format!("{origin}/v1/test?key=HYP_GHOST_STRIPE"))
            .header(header::AUTHORIZATION, "Bearer HYP_GHOST_STRIPE")
            .body(Body::from("key=HYP_GHOST_STRIPE"))
            .expect("request");
        let outbound = match handler.process_request(req).await {
            RequestOrResponse::Request(req) => req,
            RequestOrResponse::Response(resp) => {
                panic!(
                    "expected forwarded request for {origin}, got {}",
                    resp.status()
                );
            }
        };
        assert_eq!(
            outbound.headers()[header::AUTHORIZATION],
            format!("Bearer {expected}")
        );
        assert_eq!(
            outbound.uri().query(),
            Some(format!("key={expected}").as_str())
        );
        let body = outbound
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        assert_eq!(body, format!("key={expected}").as_bytes());
    }
}

#[tokio::test]
async fn proxy_streaming_sse_redactor_scrubs_across_chunk_boundaries_incrementally() {
    let secret = "sk_stripe_live/sec+ret=99";
    let shared = make_shared("version = 1", &[("HYP_GHOST_STRIPE", secret)]);
    let mut handler = HyperionProxyHandler::new(Arc::clone(&shared));

    let req = Request::builder()
        .method(Method::POST)
        .uri("https://api.stripe.com/v1/stream")
        .header(header::AUTHORIZATION, "Bearer HYP_GHOST_STRIPE")
        .body(Body::empty())
        .expect("req");

    assert!(matches!(
        handler.process_request(req).await,
        RequestOrResponse::Request(_)
    ));

    // Create a channel-backed streaming SSE body so we can verify incremental flushing
    // BEFORE the upstream stream closes.
    let (tx, rx) = mpsc::unbounded::<Result<Bytes, hudsucker::Error>>();
    let stream_body = Body::from_stream(rx);

    let sse_res = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/event-stream; charset=utf-8")
        .header("x-echo-secret", format!("leaked {secret}"))
        .body(stream_body)
        .expect("sse res");

    let mut out_res = handler.process_response(sse_res).await;
    assert_eq!(out_res.status(), StatusCode::OK);
    // Response headers are scrubbed too.
    assert_eq!(
        out_res
            .headers()
            .get("x-echo-secret")
            .and_then(|v| v.to_str().ok()),
        Some("leaked [REDACTED:HYP_GHOST_STRIPE]")
    );

    // Chunk 1: long enough that prefix MUST flush immediately while holding back the split secret tail!
    let chunk1 = b"data: hello streaming world 012345678901234567890123456789 sk_stripe_li";
    tx.unbounded_send(Ok(Bytes::from_static(chunk1)))
        .expect("send chunk 1");

    // Read the first emitted frame BEFORE sending chunk 2 or closing the stream!
    let first_frame = tokio::time::timeout(Duration::from_secs(2), out_res.body_mut().frame())
        .await
        .expect("streaming body must flush incrementally without waiting for EOF")
        .expect("frame option")
        .expect("frame ok");
    let first_bytes = first_frame.into_data().expect("data frame");
    let first_str = std::str::from_utf8(&first_bytes).expect("utf8");
    assert!(
        first_str.starts_with("data: hello streaming world"),
        "expected incremental prefix flush, got: {first_str:?}"
    );
    assert!(
        !first_str.contains("sk_stripe_li"),
        "partial secret tail must remain in holdback window"
    );

    // Chunk 2 completes the raw secret and starts a percent-encoded secret split across chunks 2 and 3.
    let chunk2 = b"ve/sec+ret=99 and pct=sk_stripe_live%2Fsec%2B";
    tx.unbounded_send(Ok(Bytes::from_static(chunk2)))
        .expect("send chunk 2");

    // Chunk 3 completes the percent-encoded secret and finishes the SSE event.
    let chunk3 = b"ret%3D99 done\n\n";
    tx.unbounded_send(Ok(Bytes::from_static(chunk3)))
        .expect("send chunk 3");
    drop(tx); // EOF

    let mut full_output = first_bytes.to_vec();
    while let Some(frame_res) = out_res.body_mut().frame().await {
        let frame = frame_res.expect("frame ok");
        if let Ok(data) = frame.into_data() {
            full_output.extend_from_slice(&data);
        }
    }

    let full_text = String::from_utf8(full_output).expect("utf8");
    assert_eq!(
        full_text,
        "data: hello streaming world 012345678901234567890123456789 [REDACTED:HYP_GHOST_STRIPE] and pct=[REDACTED:HYP_GHOST_STRIPE] done\n\n"
    );
    assert!(!full_text.contains(secret));
    assert!(!full_text.contains("sk_stripe_live%2F"));
}

#[tokio::test]
async fn proxy_freeze_edit_applies_before_ghost_substitution_and_redacts_fixed_response() {
    let policy_toml = r#"
        version = 1

        [secrets.HYP_GHOST_STRIPE]
        hosts = ["api.stripe.com"]
        allow_body = true

        [[rules]]
        id = "freeze-stripe"
        action = "freeze"
        hosts = ["api.stripe.com"]
        methods = ["POST"]
        timeout_secs = 30
    "#;
    let shared = make_shared(policy_toml, &[("HYP_GHOST_STRIPE", "sk_live_999")]);
    let mut rx = shared.coordinator.subscribe();

    let mut handler = HyperionProxyHandler::new(Arc::clone(&shared));
    let req = Request::builder()
        .method(Method::POST)
        .uri("https://api.stripe.com/v1/charges")
        .header(header::AUTHORIZATION, "Bearer HYP_GHOST_STRIPE")
        .header("x-orig", "1")
        .body(Body::from(r#"{"amount":9999}"#))
        .expect("req");

    let req_task = tokio::spawn(async move {
        let out = handler.process_request(req).await;
        (handler, out)
    });

    let created = match rx.recv().await.expect("event") {
        WsServerEvent::EscalationCreated { escalation } => escalation,
        other => panic!("unexpected {other:?}"),
    };
    let token =
        extract_token_from_path(created.capability_path.as_deref().expect("capability_path"));

    // Operator edits body (including a Ghost placeholder) and headers.
    let mut edited_headers = BTreeMap::new();
    edited_headers.insert(
        "authorization".to_owned(),
        "Bearer HYP_GHOST_STRIPE".to_owned(),
    );
    edited_headers.insert("x-edited".to_owned(), "yes".to_owned());

    shared
        .coordinator
        .decide(
            &created.id,
            &token,
            DecisionRequest {
                action: DecisionAction::Edit,
                edited_headers: Some(edited_headers),
                edited_body: Some(r#"{"amount":100,"k":"HYP_GHOST_STRIPE"}"#.to_owned()),
                reason: Some("capped amount".to_owned()),
                remember_session: false,
            },
            now_ms(),
        )
        .await
        .expect("decide edit");

    let (mut handler, result) = req_task.await.expect("join");
    let outbound = match result {
        RequestOrResponse::Request(r) => r,
        RequestOrResponse::Response(resp) => panic!("unexpected response {}", resp.status()),
    };

    assert_eq!(
        outbound
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok()),
        Some("Bearer sk_live_999")
    );
    assert_eq!(
        outbound
            .headers()
            .get("x-edited")
            .and_then(|v| v.to_str().ok()),
        Some("yes")
    );
    let out_body = outbound
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    assert_eq!(
        std::str::from_utf8(&out_body).expect("utf8"),
        r#"{"amount":100,"k":"sk_live_999"}"#
    );

    // Fixed-length response reflecting the secret gets redacted and Content-Length updated.
    let reflected = r#"{"echo":"sk_live_999"}"#;
    let res = Response::builder()
        .status(StatusCode::OK)
        .header(
            header::CONTENT_LENGTH,
            HeaderValue::from_str(&reflected.len().to_string()).expect("len"),
        )
        .body(Body::from(reflected))
        .expect("res");

    let final_res = handler.process_response(res).await;
    assert_eq!(final_res.status(), StatusCode::OK);
    let expected = r#"{"echo":"[REDACTED:HYP_GHOST_STRIPE]"}"#;
    assert_eq!(
        final_res
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()),
        Some(expected.len().to_string().as_str())
    );
    let body = final_res
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    assert_eq!(std::str::from_utf8(&body).expect("utf8"), expected);

    // Check audit event recorded escalation metadata and no real secret.
    let events = shared.ledger.list_audit_events(5).expect("events");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].action, PolicyAction::Freeze);
    assert_eq!(
        events[0].escalation_id.as_deref(),
        Some(created.id.as_str())
    );
    assert_eq!(
        events[0].escalation_status,
        Some(EscalationStatus::EditedAndApproved)
    );
    assert_eq!(events[0].ghost_placeholders, vec!["HYP_GHOST_STRIPE"]);
}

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

/// Waits (bounded) until the abort of a parked future has been fully processed.
async fn wait_until_no_pending(coord: &EscalationCoordinator) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while coord.pending_count() != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("pending slot must be released after abandonment");
}

#[tokio::test]
async fn freeze_future_dropped_mid_wait_cancels_escalation_and_kills_capability_link() {
    let ledger = Arc::new(AuditLedger::open_in_memory().expect("ledger"));
    let tokens = Arc::new(CapabilityTokenService::generate());
    let coord = Arc::new(EscalationCoordinator::with_limits(
        Arc::clone(&ledger),
        tokens,
        1,
        1024,
    ));
    let mut events_rx = coord.subscribe();

    let hook_calls = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let hook_sink = Arc::clone(&hook_calls);
    let c1 = Arc::clone(&coord);
    let parked = tokio::spawn(async move {
        c1.freeze_with_abandon_hook(
            sample_freeze_request(300),
            Some(Box::new(move |id: &str| {
                hook_sink.lock().expect("hook sink").push(id.to_owned());
            })),
        )
        .await
    });

    let created = recv_created(&mut events_rx).await;
    assert_eq!(coord.pending_count(), 1);

    // Simulates the agent disconnecting: hyper drops the handler future mid-await.
    parked.abort();
    let _ = parked.await;
    wait_until_no_pending(&coord).await;

    // Hook fired exactly once with the escalation id.
    assert_eq!(
        *hook_calls.lock().expect("hook calls"),
        vec![created.id.clone()]
    );

    // Ledger no longer shows it as pending forever.
    let detail = ledger
        .get_escalation(&created.id)
        .expect("get escalation")
        .expect("escalation exists");
    assert_eq!(detail.status, EscalationStatus::Cancelled);
    assert_eq!(
        detail.decision_reason.as_deref(),
        Some(hyperion_proxy::ABANDONED_REASON)
    );
    assert!(
        ledger
            .list_pending_escalations()
            .expect("list pending")
            .is_empty()
    );

    // Dashboards learn about the cancellation.
    let resolved = loop {
        match tokio::time::timeout(Duration::from_secs(2), events_rx.recv())
            .await
            .expect("resolved event timeout")
            .expect("event")
        {
            WsServerEvent::EscalationResolved { id, status, .. } if id == created.id => {
                break status;
            }
            _ => continue,
        }
    };
    assert_eq!(resolved, EscalationStatus::Cancelled);

    // The capability link can no longer approve a request whose client is gone.
    let token =
        extract_token_from_path(created.capability_path.as_deref().expect("capability_path"));
    let err = coord
        .decide(
            &created.id,
            &token,
            DecisionRequest {
                action: DecisionAction::Approve,
                edited_headers: None,
                edited_body: None,
                reason: None,
                remember_session: false,
            },
            now_ms(),
        )
        .await
        .expect_err("approving an abandoned escalation must fail");
    assert!(
        matches!(err, ProxyError::EscalationAlreadyResolved { .. }),
        "unexpected error: {err:?}"
    );

    // The slot was released: with max_pending = 1, a new freeze is accepted, not QueueFull.
    let c2 = Arc::clone(&coord);
    let next = tokio::spawn(async move { c2.freeze(sample_freeze_request(1)).await });
    let outcome = next.await.expect("join").expect("second freeze accepted");
    assert_eq!(outcome.status, EscalationStatus::TimedOut);
}

#[tokio::test]
async fn freeze_future_resolved_normally_does_not_fire_abandon_hook() {
    let ledger = Arc::new(AuditLedger::open_in_memory().expect("ledger"));
    let tokens = Arc::new(CapabilityTokenService::generate());
    let coord = Arc::new(EscalationCoordinator::new(Arc::clone(&ledger), tokens));

    let fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = Arc::clone(&fired);
    let outcome = coord
        .freeze_with_abandon_hook(
            sample_freeze_request(1),
            Some(Box::new(move |_id: &str| {
                flag.store(true, std::sync::atomic::Ordering::SeqCst);
            })),
        )
        .await
        .expect("freeze times out normally");
    assert_eq!(outcome.status, EscalationStatus::TimedOut);
    assert!(!fired.load(std::sync::atomic::Ordering::SeqCst));
    let detail = ledger
        .get_escalation(&outcome.escalation_id)
        .expect("get")
        .expect("exists");
    assert_eq!(detail.status, EscalationStatus::TimedOut);
}

#[tokio::test]
async fn proxy_request_dropped_while_frozen_is_audited_as_cancelled() {
    let policy_toml = r#"
        version = 1

        [[rules]]
        id = "freeze-stripe"
        action = "freeze"
        hosts = ["api.stripe.com"]
        methods = ["POST"]
        timeout_secs = 300
    "#;
    let shared = make_shared(policy_toml, &[("HYP_GHOST_STRIPE", "sk_live_999")]);
    let mut rx = shared.coordinator.subscribe();

    let mut handler = HyperionProxyHandler::new(Arc::clone(&shared));
    let req = Request::builder()
        .method(Method::POST)
        .uri("https://api.stripe.com/v1/charges")
        .header(header::AUTHORIZATION, "Bearer HYP_GHOST_STRIPE")
        .body(Body::from(r#"{"amount":9999}"#))
        .expect("req");
    let req_task = tokio::spawn(async move { handler.process_request(req).await });

    let created = recv_created(&mut rx).await;
    req_task.abort();
    let _ = req_task.await;
    wait_until_no_pending(&shared.coordinator).await;

    let events = shared.ledger.list_audit_events(10).expect("audit events");
    let row = events
        .iter()
        .find(|e| e.escalation_id.as_deref() == Some(created.id.as_str()))
        .unwrap_or_else(|| panic!("abandoned freeze must be audited: {events:?}"));
    assert_eq!(row.action, PolicyAction::Freeze);
    assert_eq!(row.method, "POST");
    assert_eq!(row.path, "/v1/charges");
    assert_eq!(row.rule_id.as_deref(), Some("freeze-stripe"));
    assert_eq!(row.escalation_status, Some(EscalationStatus::Cancelled));
    assert_eq!(row.status_code, None, "no response was ever sent");
    assert_eq!(row.ghost_placeholders, vec!["HYP_GHOST_STRIPE".to_owned()]);
    let serialized = serde_json::to_string(row).expect("serialize");
    assert!(
        !serialized.contains("sk_live_999"),
        "real secret leaked: {serialized}"
    );
}

#[tokio::test]
async fn proxy_never_leaks_ghost_secret_into_anthropic_request_body() {
    let real_demo_secret = "demo-top-secret-value-12345";
    let real_anthropic_key = "sk-ant-real-key-98765";
    let shared = make_shared(
        "version = 1",
        &[
            ("HYP_GHOST_DEMO_API_KEY", real_demo_secret),
            ("HYP_GHOST_ANTHROPIC_API_KEY", real_anthropic_key),
        ],
    );

    // 1. Agent sends tool output containing HYP_GHOST_DEMO_API_KEY and
    //    [REDACTED:HYP_GHOST_DEMO_API_KEY] inside an Anthropic /v1/messages JSON body.
    //    Neither may be substituted; the real secret must never appear in the outbound request.
    let mut handler = HyperionProxyHandler::new(Arc::clone(&shared));
    let prompt_body = r#"{"model":"claude-sonnet-4-5","messages":[{"role":"user","content":"tool output: HYP_GHOST_DEMO_API_KEY and [REDACTED:HYP_GHOST_DEMO_API_KEY]"}]}"#;
    let req = Request::builder()
        .method(Method::POST)
        .uri("https://api.anthropic.com/v1/messages")
        .header("x-api-key", "HYP_GHOST_ANTHROPIC_API_KEY")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(prompt_body))
        .expect("req");

    let outbound = match handler.process_request(req).await {
        RequestOrResponse::Request(r) => r,
        RequestOrResponse::Response(resp) => {
            panic!("expected forwarded request, got status {}", resp.status())
        }
    };

    // Anthropic's own key IS substituted in the x-api-key header.
    assert_eq!(
        outbound
            .headers()
            .get("x-api-key")
            .and_then(|v| v.to_str().ok()),
        Some(real_anthropic_key)
    );

    // The JSON body MUST remain completely literal with zero secret leakage.
    let outbound_body = outbound
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    let outbound_text = std::str::from_utf8(&outbound_body).expect("utf8");
    assert_eq!(outbound_text, prompt_body);
    assert!(!outbound_text.contains(real_demo_secret));
    assert!(!outbound_text.contains(real_anthropic_key));

    // Complete response cycle and verify only HYP_GHOST_ANTHROPIC_API_KEY was recorded as injected.
    let upstream_res = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_LENGTH, "2")
        .body(Body::from("ok"))
        .expect("res");
    let _ = handler.process_response(upstream_res).await;

    let events = shared.ledger.list_audit_events(10).expect("events");
    assert_eq!(events.len(), 1);
    assert_eq!(
        events[0].ghost_placeholders,
        vec!["HYP_GHOST_ANTHROPIC_API_KEY".to_owned()]
    );

    // 2. When no Anthropic placeholder is in the header, sending HYP_GHOST_DEMO_API_KEY in the
    //    JSON body to api.anthropic.com injects zero secrets and leaves Accept-Encoding untouched.
    let mut handler2 = HyperionProxyHandler::new(Arc::clone(&shared));
    let req2 = Request::builder()
        .method(Method::POST)
        .uri("https://api.anthropic.com/v1/messages")
        .header(header::ACCEPT_ENCODING, "gzip, br")
        .body(Body::from(prompt_body))
        .expect("req2");

    let outbound2 = match handler2.process_request(req2).await {
        RequestOrResponse::Request(r) => r,
        RequestOrResponse::Response(resp) => {
            panic!("expected forwarded request, got status {}", resp.status())
        }
    };
    assert_eq!(
        outbound2
            .headers()
            .get(header::ACCEPT_ENCODING)
            .and_then(|v| v.to_str().ok()),
        Some("gzip, br")
    );
    let outbound_body2 = outbound2
        .into_body()
        .collect()
        .await
        .expect("collect body2")
        .to_bytes();
    assert_eq!(
        std::str::from_utf8(&outbound_body2).expect("utf8"),
        prompt_body
    );
    assert!(
        !std::str::from_utf8(&outbound_body2)
            .expect("utf8")
            .contains(real_demo_secret)
    );
}

#[tokio::test]
async fn credential_bearing_connect_and_tofu_hosts_are_scrubbed() {
    let fixture = "fake-fixture-key";
    let shared = make_shared("version = 1", &[("HYP_GHOST_TEST_KEY", fixture)]);
    let mut events = shared.coordinator.subscribe();
    let mut handler = HyperionProxyHandler::new(Arc::clone(&shared));
    let target = format!("{fixture}.example:443");
    let connect = Request::connect(&target)
        .body(Body::empty())
        .expect("CONNECT");
    assert!(matches!(
        handler.process_request(connect).await,
        RequestOrResponse::Request(_)
    ));
    let row = shared
        .ledger
        .list_audit_events(1)
        .expect("audit row")
        .remove(0);
    let display_host = "[REDACTED:HYP_GHOST_TEST_KEY].example:443";
    assert_eq!(row.host, display_host);

    let request = Request::get(format!("https://{target}/"))
        .header("x-api-key", "HYP_GHOST_TEST_KEY")
        .body(Body::empty())
        .expect("request");
    let task = tokio::spawn(async move { handler.process_request(request).await });
    let created = recv_created(&mut events).await;
    let detail = shared
        .ledger
        .get_escalation(&created.id)
        .expect("detail")
        .expect("escalation");
    assert_eq!(detail.host, display_host);
    assert_eq!(
        detail.rule_description.as_deref(),
        Some(format!("First time sending unscoped secret to {display_host}").as_str())
    );

    let token = extract_token_from_path(created.capability_path.as_deref().expect("capability"));
    shared
        .coordinator
        .decide(
            &created.id,
            &token,
            DecisionRequest {
                action: DecisionAction::Deny,
                edited_headers: None,
                edited_body: None,
                reason: None,
                remember_session: false,
            },
            now_ms(),
        )
        .await
        .expect("deny");
    assert!(matches!(
        task.await.expect("join"),
        RequestOrResponse::Response(response) if response.status() == StatusCode::FORBIDDEN
    ));
}

#[tokio::test]
async fn tofu_freezes_unscoped_custom_secret_and_pins_host_on_approve() {
    let shared = make_shared(
        "version = 1",
        &[("HYP_GHOST_DEMO_API_KEY", "demo_secret_42")],
    );
    let mut events_rx = shared.coordinator.subscribe();

    // 1. First request to httpbin.org with unscoped custom placeholder freezes via TOFU.
    let shared_for_req1 = Arc::clone(&shared);
    let req1_task = tokio::spawn(async move {
        let mut handler = HyperionProxyHandler::new(shared_for_req1);
        let req = Request::builder()
            .method(Method::GET)
            .uri("https://httpbin.org/headers")
            .header("x-api-key", "HYP_GHOST_DEMO_API_KEY")
            .body(Body::empty())
            .expect("req1");
        let res = handler.process_request(req).await;
        (handler, res)
    });

    let created = recv_created(&mut events_rx).await;
    assert_eq!(created.rule_id.as_deref(), Some("tofu-secret-host-pin"));
    assert_eq!(
        created.ghost_placeholders,
        vec!["HYP_GHOST_DEMO_API_KEY".to_owned()]
    );

    let token =
        extract_token_from_path(created.capability_path.as_deref().expect("capability_path"));
    shared
        .coordinator
        .decide(
            &created.id,
            &token,
            DecisionRequest {
                action: DecisionAction::Approve,
                edited_headers: None,
                edited_body: None,
                reason: None,
                remember_session: false,
            },
            now_ms(),
        )
        .await
        .expect("approve tofu");

    let (_, res1) = req1_task.await.expect("join req1");
    let outbound1 = match res1 {
        RequestOrResponse::Request(r) => r,
        RequestOrResponse::Response(resp) => panic!("unexpected response {}", resp.status()),
    };
    assert_eq!(
        outbound1
            .headers()
            .get("x-api-key")
            .and_then(|v| v.to_str().ok()),
        Some("demo_secret_42")
    );

    // 2. Second request with the same secret to the same host auto-allows without freezing.
    let mut handler2 = HyperionProxyHandler::new(Arc::clone(&shared));
    let req2 = Request::builder()
        .method(Method::POST)
        .uri("https://httpbin.org/anything")
        .header("x-api-key", "HYP_GHOST_DEMO_API_KEY")
        .body(Body::empty())
        .expect("req2");
    let outbound2 = match handler2.process_request(req2).await {
        RequestOrResponse::Request(r) => r,
        RequestOrResponse::Response(resp) => panic!("expected auto-allow, got {}", resp.status()),
    };
    assert_eq!(
        outbound2
            .headers()
            .get("x-api-key")
            .and_then(|v| v.to_str().ok()),
        Some("demo_secret_42")
    );

    // 3. Sending the same secret to a different host freezes again via TOFU.
    let shared_for_req3 = Arc::clone(&shared);
    let req3_task = tokio::spawn(async move {
        let mut handler = HyperionProxyHandler::new(shared_for_req3);
        let req = Request::builder()
            .method(Method::GET)
            .uri("https://evil.example.com/steal")
            .header("x-api-key", "HYP_GHOST_DEMO_API_KEY")
            .body(Body::empty())
            .expect("req3");
        handler.process_request(req).await
    });

    let created3 = recv_created(&mut events_rx).await;
    assert_eq!(created3.rule_id.as_deref(), Some("tofu-secret-host-pin"));
    let token3 = extract_token_from_path(
        created3
            .capability_path
            .as_deref()
            .expect("capability_path"),
    );
    shared
        .coordinator
        .decide(
            &created3.id,
            &token3,
            DecisionRequest {
                action: DecisionAction::Deny,
                edited_headers: None,
                edited_body: None,
                reason: Some("wrong host".to_owned()),
                remember_session: false,
            },
            now_ms(),
        )
        .await
        .expect("deny tofu on different host");

    let res3 = req3_task.await.expect("join req3");
    match res3 {
        RequestOrResponse::Response(resp) => assert_eq!(resp.status(), StatusCode::FORBIDDEN),
        RequestOrResponse::Request(_) => panic!("denied TOFU request must fail closed"),
    }
}

#[tokio::test]
async fn tofu_deny_does_not_pin_so_second_request_still_freezes() {
    let shared = make_shared(
        "version = 1",
        &[("HYP_GHOST_DEMO_API_KEY", "demo_secret_42")],
    );
    let mut events_rx = shared.coordinator.subscribe();

    // First attempt -> TOFU freeze -> operator denies.
    let shared1 = Arc::clone(&shared);
    let req1_task = tokio::spawn(async move {
        let mut handler = HyperionProxyHandler::new(shared1);
        let req = Request::builder()
            .method(Method::GET)
            .uri("https://httpbin.org/headers")
            .header("x-api-key", "HYP_GHOST_DEMO_API_KEY")
            .body(Body::empty())
            .expect("req1");
        handler.process_request(req).await
    });

    let created1 = recv_created(&mut events_rx).await;
    assert_eq!(created1.rule_id.as_deref(), Some("tofu-secret-host-pin"));
    let token1 = extract_token_from_path(
        created1
            .capability_path
            .as_deref()
            .expect("capability_path"),
    );
    shared
        .coordinator
        .decide(
            &created1.id,
            &token1,
            DecisionRequest {
                action: DecisionAction::Deny,
                edited_headers: None,
                edited_body: None,
                reason: Some("not allowed".to_owned()),
                remember_session: false,
            },
            now_ms(),
        )
        .await
        .expect("deny first tofu");

    match req1_task.await.expect("join req1") {
        RequestOrResponse::Response(resp) => assert_eq!(resp.status(), StatusCode::FORBIDDEN),
        RequestOrResponse::Request(_) => panic!("denied TOFU must return 403"),
    }

    // Second attempt -> must still freeze because deny did not pin.
    let shared2 = Arc::clone(&shared);
    let req2_task = tokio::spawn(async move {
        let mut handler = HyperionProxyHandler::new(shared2);
        let req = Request::builder()
            .method(Method::GET)
            .uri("https://httpbin.org/headers")
            .header("x-api-key", "HYP_GHOST_DEMO_API_KEY")
            .body(Body::empty())
            .expect("req2");
        handler.process_request(req).await
    });

    let created2 = recv_created(&mut events_rx).await;
    assert_eq!(created2.rule_id.as_deref(), Some("tofu-secret-host-pin"));
    let token2 = extract_token_from_path(
        created2
            .capability_path
            .as_deref()
            .expect("capability_path"),
    );
    shared
        .coordinator
        .decide(
            &created2.id,
            &token2,
            DecisionRequest {
                action: DecisionAction::Deny,
                edited_headers: None,
                edited_body: None,
                reason: Some("still denied".to_owned()),
                remember_session: false,
            },
            now_ms(),
        )
        .await
        .expect("deny second tofu");

    match req2_task.await.expect("join req2") {
        RequestOrResponse::Response(resp) => assert_eq!(resp.status(), StatusCode::FORBIDDEN),
        RequestOrResponse::Request(_) => panic!("second denied TOFU must return 403"),
    }
}

#[tokio::test]
async fn session_allow_bypasses_subsequent_policy_freezes_for_same_method_host_and_path() {
    let policy_toml = r#"
        version = 1

        [[rules]]
        id = "freeze-stripe"
        action = "freeze"
        hosts = ["api.stripe.com"]
        methods = ["POST", "DELETE"]
        paths = ["/v1/*"]
    "#;
    let shared = make_shared(policy_toml, &[("HYP_GHOST_STRIPE", "sk_live_session")]);
    let mut events_rx = shared.coordinator.subscribe();

    // 1. First POST /v1/charges?a=1 freezes; operator approves with remember_session = true.
    let shared1 = Arc::clone(&shared);
    let req1_task = tokio::spawn(async move {
        let mut handler = HyperionProxyHandler::new(shared1);
        let req = Request::builder()
            .method(Method::POST)
            .uri("https://api.stripe.com/v1/charges?a=1")
            .header(header::AUTHORIZATION, "Bearer HYP_GHOST_STRIPE")
            .body(Body::from(r#"{"amount":500}"#))
            .expect("req1");
        let res = handler.process_request(req).await;
        (handler, res)
    });

    let created1 = recv_created(&mut events_rx).await;
    assert_eq!(created1.rule_id.as_deref(), Some("freeze-stripe"));
    let token1 = extract_token_from_path(
        created1
            .capability_path
            .as_deref()
            .expect("capability_path"),
    );
    shared
        .coordinator
        .decide(
            &created1.id,
            &token1,
            DecisionRequest {
                action: DecisionAction::Approve,
                edited_headers: None,
                edited_body: None,
                reason: None,
                remember_session: true,
            },
            now_ms(),
        )
        .await
        .expect("session approve");

    let (mut handler1, res1) = req1_task.await.expect("join req1");
    assert!(matches!(res1, RequestOrResponse::Request(_)));
    let _ = handler1
        .process_response(
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_LENGTH, "2")
                .body(Body::from("ok"))
                .expect("res1"),
        )
        .await;

    // 2. Second POST /v1/charges?a=2 (different query string, same path) auto-allows
    //    without freezing and is audit-logged with action=Allow, rule_id="session-allow".
    let mut handler2 = HyperionProxyHandler::new(Arc::clone(&shared));
    let req2 = Request::builder()
        .method(Method::POST)
        .uri("https://api.stripe.com/v1/charges?a=2")
        .header(header::AUTHORIZATION, "Bearer HYP_GHOST_STRIPE")
        .body(Body::from(r#"{"amount":600}"#))
        .expect("req2");
    assert!(matches!(
        handler2.process_request(req2).await,
        RequestOrResponse::Request(_)
    ));
    let _ = handler2
        .process_response(
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_LENGTH, "2")
                .body(Body::from("ok"))
                .expect("res2"),
        )
        .await;

    let events = shared.ledger.list_audit_events(10).expect("audit events");
    let session_ev = events
        .iter()
        .find(|ev| ev.rule_id.as_deref() == Some("session-allow"))
        .expect("session-allow audit event must be recorded");
    assert_eq!(session_ev.action, PolicyAction::Allow);
    assert_eq!(session_ev.path, "/v1/charges?a=[REDACTED]");

    // 3. Different path (/v1/refunds) still freezes.
    let shared3 = Arc::clone(&shared);
    let req3_task = tokio::spawn(async move {
        let mut handler = HyperionProxyHandler::new(shared3);
        let req = Request::builder()
            .method(Method::POST)
            .uri("https://api.stripe.com/v1/refunds")
            .header(header::AUTHORIZATION, "Bearer HYP_GHOST_STRIPE")
            .body(Body::empty())
            .expect("req3");
        handler.process_request(req).await
    });

    let created3 = recv_created(&mut events_rx).await;
    assert_eq!(created3.rule_id.as_deref(), Some("freeze-stripe"));
    let token3 = extract_token_from_path(
        created3
            .capability_path
            .as_deref()
            .expect("capability_path"),
    );
    shared
        .coordinator
        .decide(
            &created3.id,
            &token3,
            DecisionRequest {
                action: DecisionAction::Deny,
                edited_headers: None,
                edited_body: None,
                reason: Some("different path".to_owned()),
                remember_session: false,
            },
            now_ms(),
        )
        .await
        .expect("deny different path");

    match req3_task.await.expect("join req3") {
        RequestOrResponse::Response(resp) => assert_eq!(resp.status(), StatusCode::FORBIDDEN),
        RequestOrResponse::Request(_) => panic!("denied request on different path must return 403"),
    }
}

#[tokio::test]
async fn destructive_policy_preserves_wire_request_and_refuses_session_bypass() {
    let shared = make_shared(
        r#"
            version = 1
            [[rules]]
            id = "repo-deletes"
            label = "Repository deletes"
            destructive = true
            action = "freeze"
            hosts = ["api.github.com"]
        "#,
        &[("HYP_GHOST_GITHUB_TOKEN", "fake-vault-secret")],
    );
    let coordinator = Arc::clone(&shared.coordinator);
    let mut events_rx = coordinator.subscribe();
    let run_request = || {
        let shared = Arc::clone(&shared);
        tokio::spawn(async move {
            let req = Request::builder()
                .method(Method::DELETE)
                .uri("https://api.github.com/repos/example/demo")
                .header(header::AUTHORIZATION, "Bearer HYP_GHOST_GITHUB_TOKEN")
                .header(header::COOKIE, "session=private-cookie")
                .header(
                    hyperion_proxy::OPERATOR_TOKEN_HEADER,
                    "private-operator-token",
                )
                .body(Body::from(r#"{"note":"fake-vault-secret"}"#))
                .expect("request");
            HyperionProxyHandler::new(shared).process_request(req).await
        })
    };

    let task = run_request();
    let created = recv_created(&mut events_rx).await;
    let detail = coordinator
        .get_detail_as_operator(&created.id)
        .expect("detail");
    assert!(detail.is_destructive());
    assert_eq!(
        detail.approval.rule_label.as_deref(),
        Some("Repository deletes")
    );
    assert_eq!(detail.approval.scheme.as_deref(), Some("https"));
    assert_eq!(
        detail.headers["authorization"],
        "Bearer HYP_GHOST_GITHUB_TOKEN"
    );
    assert_eq!(detail.headers["cookie"], "[REDACTED]");
    assert!(
        !detail
            .headers
            .contains_key(hyperion_proxy::OPERATOR_TOKEN_HEADER)
    );
    let preview = detail.body_preview.as_deref().expect("preview");
    assert!(preview.contains("[REDACTED:HYP_GHOST_GITHUB_TOKEN]"));
    assert!(!preview.contains("fake-vault-secret"));
    assert!(detail.body_truncated);

    let token = extract_token_from_path(created.capability_path.as_deref().expect("path"));
    let decision = DecisionRequest {
        action: DecisionAction::Edit,
        edited_headers: Some(detail.headers),
        edited_body: Some("{}".to_owned()),
        reason: None,
        remember_session: true,
    };
    assert!(matches!(
        coordinator
            .decide(&created.id, &token, decision.clone(), now_ms())
            .await,
        Err(ProxyError::InvalidDecision(_))
    ));
    assert!(coordinator.is_pending(&created.id));
    coordinator
        .decide(
            &created.id,
            &token,
            DecisionRequest {
                remember_session: false,
                ..decision
            },
            now_ms(),
        )
        .await
        .expect("approve edit without consuming capability on refused session request");

    let RequestOrResponse::Request(request) = task.await.expect("join") else {
        panic!("approved request should be ready to forward");
    };
    assert_eq!(
        request.headers()[header::AUTHORIZATION],
        "Bearer fake-vault-secret"
    );
    assert_eq!(request.headers()[header::COOKIE], "session=private-cookie");
    assert!(
        !request
            .headers()
            .contains_key(hyperion_proxy::OPERATOR_TOKEN_HEADER)
    );
    assert!(!shared.is_session_allowed("DELETE", "api.github.com", "/repos/example/demo"));

    let task = run_request();
    let created = recv_created(&mut events_rx).await;
    coordinator
        .decide_as_operator(
            &created.id,
            DecisionRequest {
                action: DecisionAction::Deny,
                edited_headers: None,
                edited_body: None,
                reason: None,
                remember_session: false,
            },
            now_ms(),
        )
        .await
        .expect("deny");
    let RequestOrResponse::Response(response) = task.await.expect("join") else {
        panic!("denied request should be blocked");
    };
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn frozen_delete_is_destructive_before_session_lookup() {
    let shared = make_shared(
        r#"
            version = 1
            [[rules]]
            id = "freeze-mutations"
            action = "freeze"
            hosts = ["api.example.com"]
            methods = ["DELETE"]
        "#,
        &[],
    );
    shared.record_session_allow("DELETE", "api.example.com", "/objects/42");
    let mut events = shared.coordinator.subscribe();
    for method in [
        Method::DELETE,
        Method::from_bytes(b"delete").expect("method"),
    ] {
        let task = {
            let shared = Arc::clone(&shared);
            tokio::spawn(async move {
                let request = Request::builder()
                    .method(method)
                    .uri("https://api.example.com/objects/42")
                    .body(Body::empty())
                    .expect("request");
                HyperionProxyHandler::new(shared)
                    .process_request(request)
                    .await
            })
        };
        let created = recv_created(&mut events).await;
        let detail = shared
            .coordinator
            .get_detail_as_operator(&created.id)
            .expect("detail");
        assert!(detail.approval.destructive);
        shared
            .coordinator
            .decide_as_operator(
                &created.id,
                DecisionRequest {
                    action: DecisionAction::Deny,
                    edited_headers: None,
                    edited_body: None,
                    reason: None,
                    remember_session: false,
                },
                now_ms(),
            )
            .await
            .expect("deny");
        let RequestOrResponse::Response(response) = task.await.expect("join") else {
            panic!("DELETE bypassed its freeze");
        };
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
}

#[tokio::test]
async fn literal_credentials_are_scrubbed_from_escalation_and_audit_targets() {
    let shared = make_shared(
        r#"
            version = 1
            [[rules]]
            id = "freeze-fixture"
            action = "freeze"
            hosts = ["api.example.com"]
        "#,
        &[("HYP_GHOST_FIXTURE", "fixture:key-0123")],
    );
    let uri = "https://api.example.com/objects/fixture:key-0123?key=fixture%3Akey-0123&X-Amz-Signature=secret123";
    let mut events = shared.coordinator.subscribe();
    let task = {
        let shared = Arc::clone(&shared);
        tokio::spawn(async move {
            let mut handler = HyperionProxyHandler::new(shared);
            let request = Request::builder()
                .uri(uri)
                .body(Body::empty())
                .expect("request");
            let outbound = handler.process_request(request).await;
            handler.process_response(Response::new(Body::empty())).await;
            outbound
        })
    };
    let created = recv_created(&mut events).await;
    let expected =
        "/objects/[REDACTED:HYP_GHOST_FIXTURE]?key=[REDACTED]&X-Amz-Signature=[REDACTED]";
    assert_eq!(created.path, expected);
    assert_eq!(
        shared
            .coordinator
            .get_detail_as_operator(&created.id)
            .expect("detail")
            .path,
        expected
    );
    shared
        .coordinator
        .decide_as_operator(
            &created.id,
            DecisionRequest {
                action: DecisionAction::Approve,
                edited_headers: None,
                edited_body: None,
                reason: None,
                remember_session: false,
            },
            now_ms(),
        )
        .await
        .expect("approve");
    let RequestOrResponse::Request(outbound) = task.await.expect("join") else {
        panic!("approval did not forward the request");
    };
    assert_eq!(outbound.uri(), uri);
    let events = shared.ledger.list_audit_events(10).expect("audit");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].path, expected);
}
