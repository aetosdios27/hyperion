//! v0.4 AWS credential broker, end to end through a real proxy listener: a client signs with
//! the GHOST credentials, the proxy verifies and re-signs, and an in-test fake AWS endpoint
//! verifies the REAL signature. Real credentials must never come back to the client.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Bytes as AxumBytes;
use axum::extract::State;
use axum::http::{HeaderMap as AxumHeaderMap, Method as AxumMethod, Uri as AxumUri};
use axum::routing::any;
use bytes::Bytes;
use http::header::{self, HeaderValue};
use http::{HeaderMap, Method, Request, StatusCode, Uri};
use http_body_util::{BodyExt, Full};
use hudsucker::hyper_util::rt::TokioIo;
use hyperion_core::aws_sigv4::{
    CanonicalInput, CredentialScope, UriEncodingMode, build_authorization, canonical_request,
    compute_signature, format_amz_date, parse_sigv4_authorization, sha256_hex,
};
use hyperion_core::{
    AuditLedger, AwsConfig, CapabilityTokenService, DecisionAction, DecisionRequest, InMemoryVault,
    PolicyAction, PolicyEngine, SecretValue, SecretVault, WsServerEvent,
};
use hyperion_proxy::{
    AwsBroker, DEFAULT_CA_CACHE_SIZE, EscalationCoordinator, HyperionProxyHandler, LocalCa,
    ProxyShared, start_proxy,
};
use tempfile::tempdir;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

const REAL_AKID: &str = "AKIAREALE2E000000001";
const REAL_SECRET: &str = "realE2eSecretKey/abcdefghijklmnopqrstuvwx";
const REAL_TOKEN: &str = "realE2eSessionToken0123456789==";

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

fn now_ms() -> u64 {
    now_secs() * 1000
}

#[derive(Default)]
struct Seen {
    authorizations: Vec<String>,
}

fn header_pairs(h: &AxumHeaderMap) -> Vec<(String, String)> {
    h.iter()
        .filter_map(|(k, v)| Some((k.as_str().to_owned(), v.to_str().ok()?.to_owned())))
        .collect()
}

/// Fake AWS: verifies the SigV4 signature with the REAL secret, then echoes the key id and
/// token in the response (like `GetCallerIdentity`-style reflections would).
async fn fake_aws(
    State(seen): State<Arc<Mutex<Seen>>>,
    method: AxumMethod,
    uri: AxumUri,
    headers: AxumHeaderMap,
    body: AxumBytes,
) -> (StatusCode, AxumHeaderMap, String) {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    seen.lock().expect("seen").authorizations.push(auth.clone());
    let mut out_headers = AxumHeaderMap::new();
    out_headers.insert("x-echo-akid", HeaderValue::from_static(REAL_AKID));
    let Ok(parsed) = parse_sigv4_authorization(&auth) else {
        return (StatusCode::FORBIDDEN, out_headers, "bad auth".to_owned());
    };
    if parsed.scope.access_key_id != REAL_AKID
        || headers
            .get("x-amz-security-token")
            .and_then(|v| v.to_str().ok())
            != Some(REAL_TOKEN)
        || !parsed
            .signed_headers
            .iter()
            .any(|h| h == "x-amz-security-token")
    {
        return (StatusCode::FORBIDDEN, out_headers, "wrong key".to_owned());
    }
    let pairs = header_pairs(&headers);
    let payload = headers
        .get("x-amz-content-sha256")
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| sha256_hex(&body));
    let Ok(canonical) = canonical_request(&CanonicalInput {
        method: method.as_str(),
        path: uri.path(),
        query: uri.query(),
        headers: &pairs,
        signed_headers: &parsed.signed_headers,
        payload_hash: &payload,
        uri_mode: UriEncodingMode::for_service(&parsed.scope.service),
    }) else {
        return (StatusCode::FORBIDDEN, out_headers, "canonical".to_owned());
    };
    let amz_date = headers
        .get("x-amz-date")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let expected = compute_signature(REAL_SECRET, amz_date, &parsed.scope, &canonical);
    if expected != parsed.signature {
        return (
            StatusCode::FORBIDDEN,
            out_headers,
            "SignatureDoesNotMatch".to_owned(),
        );
    }
    (
        StatusCode::OK,
        out_headers,
        format!(r#"{{"ok":true,"akid":"{REAL_AKID}","token":"{REAL_TOKEN}"}}"#),
    )
}

struct Harness {
    proxy: SocketAddr,
    upstream: SocketAddr,
    seen: Arc<Mutex<Seen>>,
    shared: Arc<ProxyShared>,
    ghost_akid: String,
    ghost_secret: String,
    _stop: oneshot::Sender<()>,
    _ca_dir: tempfile::TempDir,
}

async fn harness() -> Harness {
    harness_with_policy("version = 1\n").await
}

async fn harness_with_policy(policy_toml: &str) -> Harness {
    let seen: Arc<Mutex<Seen>> = Arc::default();
    let upstream_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let upstream = upstream_listener.local_addr().expect("addr");
    let app = Router::new()
        .fallback(any(fake_aws))
        .with_state(Arc::clone(&seen));
    tokio::spawn(async move {
        let _ = axum::serve(upstream_listener, app).await;
    });

    let policy = Arc::new(PolicyEngine::from_toml(policy_toml).expect("policy"));
    let vault = Arc::new(InMemoryVault::new());
    vault
        .set(
            "HYP_GHOST_AWS",
            SecretValue::new(format!("{REAL_AKID}:{REAL_SECRET}:{REAL_TOKEN}")),
        )
        .expect("set");
    let config = AwsConfig {
        enabled: true,
        extra_hosts: vec!["127.0.0.1".to_owned()],
        ..AwsConfig::default()
    };
    let broker = Arc::new(AwsBroker::new(config, vault.as_ref()).expect("broker"));
    let ghost = broker.ghost_credentials();
    let ledger = Arc::new(AuditLedger::open_in_memory().expect("ledger"));
    let coordinator = Arc::new(EscalationCoordinator::new(
        Arc::clone(&ledger),
        Arc::new(CapabilityTokenService::generate()),
    ));
    let shared =
        Arc::new(ProxyShared::new(policy, vault, coordinator, ledger).with_aws_broker(broker));

    let ca_dir = tempdir().expect("ca dir");
    let ca = LocalCa::load_or_generate(ca_dir.path()).expect("ca");
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
    let proxy = proxy_listener.local_addr().expect("proxy addr");
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let handler = HyperionProxyHandler::new(Arc::clone(&shared));
    tokio::spawn(async move {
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

    Harness {
        proxy,
        upstream,
        seen,
        shared,
        ghost_akid: ghost.access_key_id,
        ghost_secret: ghost.secret_access_key.expose().to_owned(),
        _stop: stop_tx,
        _ca_dir: ca_dir,
    }
}

/// Signs like an AWS SDK with `akid`/`secret` and sends through the proxy.
async fn send_signed(
    h: &Harness,
    method: Method,
    path_and_query: &str,
    service: &str,
    extra: &[(&str, &str)],
    body: &'static [u8],
    secret: &str,
) -> (StatusCode, HeaderMap, String) {
    let host = h.upstream.to_string();
    let url = format!("http://{host}{path_and_query}");
    let uri: Uri = url.parse().expect("uri");
    let amz_date = format_amz_date(now_secs());
    let mut headers: Vec<(String, String)> = vec![
        ("host".to_owned(), host.clone()),
        ("x-amz-date".to_owned(), amz_date.clone()),
    ];
    for (k, v) in extra {
        headers.push(((*k).to_owned(), (*v).to_owned()));
    }
    let mut signed: Vec<String> = headers.iter().map(|(k, _)| k.clone()).collect();
    signed.sort();
    let payload = extra
        .iter()
        .find(|(k, _)| *k == "x-amz-content-sha256")
        .map(|(_, v)| (*v).to_owned())
        .unwrap_or_else(|| sha256_hex(body));
    let canonical = canonical_request(&CanonicalInput {
        method: method.as_str(),
        path: uri.path(),
        query: uri.query(),
        headers: &headers,
        signed_headers: &signed,
        payload_hash: &payload,
        uri_mode: UriEncodingMode::for_service(service),
    })
    .expect("canonical");
    let scope = CredentialScope {
        access_key_id: h.ghost_akid.clone(),
        date: amz_date[..8].to_owned(),
        region: "us-east-1".to_owned(),
        service: service.to_owned(),
    };
    let sig = compute_signature(secret, &amz_date, &scope, &canonical);

    let tcp = TcpStream::connect(h.proxy).await.expect("connect proxy");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .expect("handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut builder = Request::builder().method(method).uri(url);
    for (k, v) in &headers {
        builder = builder.header(k.as_str(), v.as_str());
    }
    builder = builder.header(
        header::AUTHORIZATION,
        build_authorization(&scope, &signed, &sig),
    );
    let req = builder
        .body(Full::new(Bytes::from_static(body)))
        .expect("req");
    let res = tokio::time::timeout(Duration::from_secs(15), sender.send_request(req))
        .await
        .expect("in time")
        .expect("send");
    let status = res.status();
    let headers = res.headers().clone();
    let body = res.into_body().collect().await.expect("body").to_bytes();
    (status, headers, String::from_utf8_lossy(&body).into_owned())
}

fn assert_no_real_creds(headers: &HeaderMap, body: &str) {
    for real in [REAL_AKID, REAL_SECRET, REAL_TOKEN] {
        assert!(
            !body.contains(real),
            "real credential leaked in body: {body}"
        );
        for v in headers.values() {
            assert!(
                !String::from_utf8_lossy(v.as_bytes()).contains(real),
                "real credential leaked in response header"
            );
        }
    }
}

#[tokio::test]
async fn ghost_signed_request_is_resigned_and_real_signature_verifies_upstream() {
    let h = harness().await;
    let secret = h.ghost_secret.clone();
    let (status, headers, body) = send_signed(
        &h,
        Method::GET,
        "/?Action=DescribeRegions&Version=2016-11-15",
        "ec2",
        &[],
        b"",
        &secret,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("[REDACTED:HYP_GHOST_AWS]"), "{body}");
    assert_no_real_creds(&headers, &body);
    let seen = h.seen.lock().expect("seen");
    assert_eq!(seen.authorizations.len(), 1);
    assert!(seen.authorizations[0].contains(REAL_AKID));
    assert!(!seen.authorizations[0].contains(&h.ghost_akid));

    // Audit rows never carry real values.
    let events = h.shared.ledger.list_audit_events(10).expect("events");
    let dump = format!("{events:?}");
    for real in [REAL_AKID, REAL_SECRET, REAL_TOKEN] {
        assert!(!dump.contains(real));
    }
    assert_eq!(events[0].ghost_placeholders, vec!["HYP_GHOST_AWS"]);
}

#[tokio::test]
async fn wrong_ghost_secret_never_reaches_upstream() {
    let h = harness().await;
    let (status, _, body) = send_signed(
        &h,
        Method::GET,
        "/?Action=DescribeRegions",
        "ec2",
        &[],
        b"",
        "attacker-guess-of-the-ghost-secret-0000",
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(h.seen.lock().expect("seen").authorizations.is_empty());
    let events = h.shared.ledger.list_audit_events(10).expect("events");
    assert_eq!(events[0].action, PolicyAction::Deny);
    assert_eq!(
        events[0].rule_id.as_deref(),
        Some("aws-ghost-signature-mismatch")
    );
}

#[tokio::test]
async fn sts_credential_actions_are_denied_before_upstream() {
    let h = harness().await;
    let secret = h.ghost_secret.clone();
    let (status, _, body) = send_signed(
        &h,
        Method::POST,
        "/",
        "sts",
        &[(
            "content-type",
            "application/x-www-form-urlencoded; charset=utf-8",
        )],
        b"Action=AssumeRole&Version=2011-06-15&RoleArn=arn%3Aaws%3Aiam%3A%3A1%3Arole%2Fx&RoleSessionName=s",
        &secret,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.contains("returns credentials"), "{body}");
    assert!(h.seen.lock().expect("seen").authorizations.is_empty());
}

#[tokio::test]
async fn signed_streaming_payload_is_denied_before_upstream() {
    let h = harness().await;
    let secret = h.ghost_secret.clone();
    let (status, _, body) = send_signed(
        &h,
        Method::PUT,
        "/bucket/key",
        "s3",
        &[
            ("content-encoding", "aws-chunked"),
            ("x-amz-content-sha256", "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"),
            ("x-amz-decoded-content-length", "5"),
        ],
        b"0;chunk-signature=00\r\n\r\n",
        &secret,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.contains("streaming"), "{body}");
    assert!(h.seen.lock().expect("seen").authorizations.is_empty());
}

#[tokio::test]
async fn iam_action_freezes_and_is_resigned_after_approval() {
    let h = harness().await;
    let mut rx = h.shared.coordinator.subscribe();
    let coordinator = Arc::clone(&h.shared.coordinator);
    let approver = tokio::spawn(async move {
        loop {
            if let Ok(WsServerEvent::EscalationCreated { escalation }) = rx.recv().await {
                let path = escalation.capability_path.clone().expect("capability path");
                let token = path.split_once("token=").expect("token").1.to_owned();
                assert_eq!(escalation.rule_id.as_deref(), Some("aws:iam:CreateUser"));
                // Brokered AWS escalations are not editable (E3).
                let edit = coordinator
                    .decide(
                        &escalation.id,
                        &token,
                        DecisionRequest {
                            action: DecisionAction::Edit,
                            edited_headers: None,
                            edited_body: Some("Action=CreateAccessKey".to_owned()),
                            reason: None,
                            remember_session: false,
                        },
                        now_ms(),
                    )
                    .await;
                assert!(edit.is_err(), "edit must be refused");
                coordinator
                    .decide(
                        &escalation.id,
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
                    .expect("approve");
                return;
            }
        }
    });
    let secret = h.ghost_secret.clone();
    let (status, headers, body) = send_signed(
        &h,
        Method::GET,
        "/?Action=CreateUser&UserName=bob&Version=2010-05-08",
        "iam",
        &[],
        b"",
        &secret,
    )
    .await;
    approver.await.expect("approver");
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_no_real_creds(&headers, &body);
    assert!(
        !h.shared
            .is_session_allowed("GET", &h.upstream.to_string(), "/")
    );
}

#[tokio::test]
async fn approver_edit_cannot_expand_the_reserved_aws_placeholder() {
    let h = harness_with_policy(
        r#"
        version = 1

        [[rules]]
        id = "freeze-local"
        action = "freeze"
        hosts = ["127.0.0.1"]
        methods = ["POST"]
        timeout_secs = 30
    "#,
    )
    .await;
    let mut rx = h.shared.coordinator.subscribe();
    let coordinator = Arc::clone(&h.shared.coordinator);
    let approver = tokio::spawn(async move {
        loop {
            if let Ok(WsServerEvent::EscalationCreated { escalation }) = rx.recv().await {
                let path = escalation.capability_path.clone().expect("capability path");
                let token = path.split_once("token=").expect("token").1.to_owned();
                coordinator
                    .decide(
                        &escalation.id,
                        &token,
                        DecisionRequest {
                            action: DecisionAction::Edit,
                            edited_headers: None,
                            edited_body: Some("creds=HYP_GHOST_AWS".to_owned()),
                            reason: None,
                            remember_session: false,
                        },
                        now_ms(),
                    )
                    .await
                    .expect("edit");
                return;
            }
        }
    });

    let tcp = TcpStream::connect(h.proxy).await.expect("connect proxy");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .expect("handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{}/plain", h.upstream))
        .header(header::HOST, h.upstream.to_string())
        .body(Full::new(Bytes::from_static(b"hello")))
        .expect("req");
    let res = tokio::time::timeout(Duration::from_secs(15), sender.send_request(req))
        .await
        .expect("in time")
        .expect("send");
    approver.await.expect("approver");
    let status = res.status();
    let body = res.into_body().collect().await.expect("body").to_bytes();
    let body = String::from_utf8_lossy(&body).into_owned();
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_no_real_creds(&HeaderMap::new(), &body);
    assert!(
        h.seen.lock().expect("seen").authorizations.is_empty(),
        "nothing may reach upstream"
    );
}
