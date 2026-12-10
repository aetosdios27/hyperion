//! Split-plane gateway data plane over real sockets: lease-authenticated proxy credentials on
//! `CONNECT` and absolute-form requests, the lease bound to each tunnel and re-checked on every
//! inner request, and a data plane that serves proxy traffic only.
//!
//! Upstreams answer as `api.github.com` on loopback ports. The gateway's upstream connector
//! resolves every name to `127.0.0.1`, so requests use real provider hosts (and built-in lease
//! scopes) while the gateway's loopback-target guard stays unconditionally on.

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use http::header::{self};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hudsucker::hyper_util::client::legacy::connect::HttpConnector;
use hudsucker::hyper_util::client::legacy::connect::dns::Name;
use hudsucker::hyper_util::rt::TokioIo;
use hudsucker::rustls::crypto::aws_lc_rs;
use hudsucker::rustls::pki_types::pem::PemObject;
use hudsucker::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use hudsucker::rustls::{ClientConfig, RootCertStore, ServerConfig};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyperion_core::{
    AuditEvent, AuditLedger, CapabilityScope, CapabilityTokenService, InMemoryVault, PolicyAction,
    PolicyEngine, SecretValue, SecretVault, mint_lease,
};
use hyperion_proxy::{
    DEFAULT_CA_CACHE_SIZE, EscalationCoordinator, FORBIDDEN_TARGET_ERROR, GATEWAY_AUDIT_RULE_ID,
    HyperionProxyHandler, LEASE_AUDIT_RULE_ID, LEASE_DENIED_ERROR, LEASE_HEADER, LocalCa,
    NOT_A_PROXY_REQUEST_ERROR, PROXY_AUTH_REQUIRED_ERROR, ProxyShared, start_proxy_with_connector,
};
use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, KeyPair,
    KeyUsagePurpose, SanType, string::Ia5String,
};
use tempfile::TempDir;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::{TlsAcceptor, TlsConnector};

const GITHUB_SECRET: &str = "ghp_real_github_secret_never_leak_gw01";
const UPSTREAM_HOST: &str = "api.github.com";
const IO_TIMEOUT: Duration = Duration::from_secs(10);

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock")
        .as_millis() as u64
}

fn basic_lease(token: &str) -> String {
    format!("Basic {}", STANDARD.encode(format!("lease:{token}")))
}

// ---------------------------------------------------------------------------------------
// Recording upstreams
// ---------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Seen {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
}

#[derive(Default)]
struct Recorder {
    connections: AtomicUsize,
    requests: Mutex<Vec<Seen>>,
}

impl Recorder {
    fn requests(&self) -> Vec<Seen> {
        self.requests.lock().expect("recorder lock").clone()
    }

    fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }
}

async fn record_request(
    recorder: Arc<Recorder>,
    req: Request<Incoming>,
) -> Result<Response<Full<Bytes>>, io::Error> {
    let headers = req
        .headers()
        .iter()
        .map(|(k, v)| {
            (
                k.as_str().to_owned(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect();
    recorder.requests.lock().expect("recorder lock").push(Seen {
        method: req.method().as_str().to_owned(),
        path: req.uri().path().to_owned(),
        headers,
    });
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_LENGTH, "2")
        .body(Full::new(Bytes::from_static(b"ok")))
        .expect("response"))
}

/// Self-signed TLS identity for `api.github.com`; returns the server config and a client
/// config (for the gateway's upstream connector) that trusts only it.
fn upstream_tls() -> (Arc<ServerConfig>, ClientConfig) {
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, UPSTREAM_HOST);
    params.distinguished_name = dn;
    params.subject_alt_names = vec![SanType::DnsName(
        Ia5String::try_from(UPSTREAM_HOST).expect("dns name"),
    )];
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let key = KeyPair::generate().expect("keypair");
    let cert = params.self_signed(&key).expect("self-sign");
    let cert_der: CertificateDer<'static> = cert.into();
    let key_der = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key.serialize_der()));

    let mut server = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .expect("server config");
    server.alpn_protocols = vec![b"http/1.1".to_vec()];

    let mut roots = RootCertStore::empty();
    roots.add(cert_der).expect("root");
    let client = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    (Arc::new(server), client)
}

/// Serves HTTP/1.1 on `listener`, over TLS when `tls` is given, recording everything.
fn serve_upstream(listener: TcpListener, tls: Option<Arc<ServerConfig>>, recorder: Arc<Recorder>) {
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            recorder.connections.fetch_add(1, Ordering::SeqCst);
            let recorder = Arc::clone(&recorder);
            let tls = tls.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req| record_request(Arc::clone(&recorder), req));
                let builder = hyper::server::conn::http1::Builder::new();
                match tls {
                    Some(cfg) => {
                        if let Ok(tls) = TlsAcceptor::from(cfg).accept(stream).await {
                            let _ = builder.serve_connection(TokioIo::new(tls), svc).await;
                        }
                    }
                    None => {
                        let _ = builder.serve_connection(TokioIo::new(stream), svc).await;
                    }
                }
            });
        }
    });
}

// ---------------------------------------------------------------------------------------
// Gateway under test
// ---------------------------------------------------------------------------------------

struct Gateway {
    addr: SocketAddr,
    ca_pem: std::path::PathBuf,
    ledger: Arc<AuditLedger>,
    https_port: u16,
    http_port: u16,
    https_upstream: Arc<Recorder>,
    http_upstream: Arc<Recorder>,
    /// Stand-in for the host's loopback control plane: counts every connection.
    control_plane: Arc<Recorder>,
    control_port: u16,
    shutdown: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
    _ca_dir: TempDir,
}

impl Gateway {
    async fn start() -> Self {
        Self::start_with_policy(|_, _| "version = 1".to_owned()).await
    }

    async fn start_with_policy(build_policy_toml: impl FnOnce(u16, u16) -> String) -> Self {
        let (server_tls, upstream_client_tls) = upstream_tls();

        let https_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let https_port = https_listener.local_addr().expect("addr").port();
        let https_upstream = Arc::new(Recorder::default());
        serve_upstream(
            https_listener,
            Some(server_tls),
            Arc::clone(&https_upstream),
        );

        let http_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let http_port = http_listener.local_addr().expect("addr").port();
        let http_upstream = Arc::new(Recorder::default());
        serve_upstream(http_listener, None, Arc::clone(&http_upstream));

        let control_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let control_port = control_listener.local_addr().expect("addr").port();
        let control_plane = Arc::new(Recorder::default());
        serve_upstream(control_listener, None, Arc::clone(&control_plane));

        let ca_dir = tempfile::tempdir().expect("tempdir");
        let ca = LocalCa::load_or_generate(ca_dir.path()).expect("ca");
        let ca_pem = ca.cert_pem_path().to_path_buf();

        let policy_toml = build_policy_toml(https_port, http_port);
        let policy = Arc::new(PolicyEngine::from_toml(&policy_toml).expect("policy"));
        let vault = Arc::new(InMemoryVault::new());
        vault
            .set("HYP_GHOST_GITHUB", SecretValue::new(GITHUB_SECRET))
            .expect("secret");
        let ledger = Arc::new(AuditLedger::open_in_memory().expect("ledger"));
        let coordinator = Arc::new(EscalationCoordinator::new(
            Arc::clone(&ledger),
            Arc::new(CapabilityTokenService::generate()),
        ));
        let shared = Arc::new(
            ProxyShared::new(policy, vault, coordinator, Arc::clone(&ledger)).with_gateway_mode(),
        );

        // Every upstream name resolves to loopback; the port comes from the request URI.
        let resolver = tower::service_fn(|_name: Name| async {
            Ok::<_, io::Error>(std::iter::once(SocketAddr::from(([127, 0, 0, 1], 0))))
        });
        let mut http = HttpConnector::new_with_resolver(resolver);
        http.enforce_http(false);
        let connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(upstream_client_tls)
            .https_or_http()
            .enable_http1()
            .wrap_connector(http);

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind gateway");
        let addr = listener.local_addr().expect("gateway addr");
        let (tx, rx) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let res = start_proxy_with_connector(
                listener,
                &ca,
                DEFAULT_CA_CACHE_SIZE,
                HyperionProxyHandler::new(shared),
                connector,
                async move {
                    let _ = rx.await;
                },
            )
            .await;
            res.expect("gateway exited with error");
        });

        Self {
            addr,
            ca_pem,
            ledger,
            https_port,
            http_port,
            https_upstream,
            http_upstream,
            control_plane,
            control_port,
            shutdown: Some(tx),
            task,
            _ca_dir: ca_dir,
        }
    }

    fn mint(&self, scopes: Vec<CapabilityScope>) -> (String, String) {
        let minted = mint_lease("gateway-test", scopes, 60_000, now_ms()).expect("mint");
        self.ledger.insert_lease(&minted.lease).expect("insert");
        (minted.lease.id, minted.token.expose().to_owned())
    }

    fn https_target(&self) -> String {
        format!("{UPSTREAM_HOST}:{}", self.https_port)
    }

    fn audit(&self) -> Vec<AuditEvent> {
        self.ledger.list_audit_events(500).expect("audit events")
    }

    fn latest(&self) -> AuditEvent {
        self.audit().into_iter().next().expect("an audit event")
    }

    /// Nothing the gateway ever recorded may contain a lease token or the real secret.
    fn assert_audit_clean(&self, tokens: &[&str]) {
        for event in self.audit() {
            let json = serde_json::to_string(&event).expect("json");
            assert!(!json.contains(GITHUB_SECRET), "secret in audit: {json}");
            assert!(!json.contains("hyp_lease_"), "lease token in audit: {json}");
            for token in tokens {
                assert!(!json.contains(token), "token in audit: {json}");
            }
        }
    }

    async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        let _ = tokio::time::timeout(Duration::from_secs(5), self.task).await;
    }
}

// ---------------------------------------------------------------------------------------
// Raw HTTP helpers
// ---------------------------------------------------------------------------------------

struct RawResponse {
    status: u16,
    head: String,
    body: Vec<u8>,
}

impl RawResponse {
    fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).unwrap_or_else(|_| {
            panic!(
                "expected JSON body, got {:?}",
                String::from_utf8_lossy(&self.body)
            )
        })
    }

    fn header(&self, name: &str) -> Option<String> {
        self.head.lines().find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case(name)
                .then(|| v.trim().to_owned())
        })
    }
}

/// Reads one HTTP/1.1 response head plus its `Content-Length` body from `stream`.
async fn read_response<S: AsyncRead + Unpin>(stream: &mut S) -> RawResponse {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        let n = tokio::time::timeout(IO_TIMEOUT, stream.read(&mut byte))
            .await
            .expect("response head timed out")
            .expect("read response head");
        assert!(n > 0, "EOF before end of response head: {head:?}");
        head.push(byte[0]);
        assert!(head.len() < 16 * 1024, "response head too large");
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .expect("status code");
    let len: usize = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse().ok())?
        })
        .unwrap_or(0);
    let mut body = vec![0u8; len];
    tokio::time::timeout(IO_TIMEOUT, stream.read_exact(&mut body))
        .await
        .expect("response body timed out")
        .expect("read response body");
    RawResponse { status, head, body }
}

async fn send_raw<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, raw: &str) -> RawResponse {
    stream.write_all(raw.as_bytes()).await.expect("write");
    stream.flush().await.expect("flush");
    read_response(stream).await
}

/// Sends `CONNECT target` with an optional `Proxy-Authorization` value.
async fn connect(gw: &Gateway, target: &str, auth: Option<&str>) -> (TcpStream, RawResponse) {
    let mut tcp = TcpStream::connect(gw.addr).await.expect("connect gateway");
    let auth_line = auth
        .map(|a| format!("Proxy-Authorization: {a}\r\n"))
        .unwrap_or_default();
    let res = send_raw(
        &mut tcp,
        &format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{auth_line}\r\n"),
    )
    .await;
    (tcp, res)
}

type Sender = hyper::client::conn::http1::SendRequest<Full<Bytes>>;

/// Opens an authorized TLS tunnel to the `api.github.com` upstream, trusting only the
/// gateway's CA, and returns an HTTP/1.1 sender on it (one connection, keep-alive).
async fn open_tunnel(gw: &Gateway, token: &str) -> Sender {
    let (tcp, res) = connect(gw, &gw.https_target(), Some(&basic_lease(token))).await;
    assert_eq!(res.status, 200, "CONNECT must be accepted: {}", res.head);

    let cert = CertificateDer::from_pem_file(&gw.ca_pem).expect("CA PEM");
    let mut roots = RootCertStore::empty();
    roots.add(cert).expect("root");
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tls = TlsConnector::from(Arc::new(cfg))
        .connect(
            ServerName::try_from(UPSTREAM_HOST.to_owned()).expect("sni"),
            tcp,
        )
        .await
        .expect("TLS through the gateway, trusting only its CA");
    let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .expect("http1 handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    sender
}

async fn send_inner(
    sender: &mut Sender,
    method: Method,
    path: &str,
    extra: &[(&str, &str)],
) -> (StatusCode, Vec<u8>) {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, UPSTREAM_HOST)
        .header(header::AUTHORIZATION, "Bearer HYP_GHOST_GITHUB");
    for (k, v) in extra {
        builder = builder.header(*k, *v);
    }
    let req = builder.body(Full::new(Bytes::new())).expect("request");
    let res = tokio::time::timeout(IO_TIMEOUT, sender.send_request(req))
        .await
        .expect("inner request timed out")
        .expect("inner request");
    let status = res.status();
    let body = res.into_body().collect().await.expect("body").to_bytes();
    (status, body.to_vec())
}

fn assert_lease_denial(body: &[u8], reason: &str) -> serde_json::Value {
    let text = String::from_utf8_lossy(body);
    assert!(!text.contains("hyp_lease_"), "token echoed: {text}");
    let json: serde_json::Value = serde_json::from_slice(body).expect("JSON denial");
    assert_eq!(json["error"], LEASE_DENIED_ERROR, "{json}");
    assert_eq!(json["reason"], reason, "{json}");
    json
}

// ---------------------------------------------------------------------------------------
// Failure paths
// ---------------------------------------------------------------------------------------

#[tokio::test]
async fn connect_without_credentials_gets_407_and_upstream_sees_nothing() {
    let gw = Gateway::start().await;

    let (_tcp, res) = connect(&gw, &gw.https_target(), None).await;
    assert_eq!(res.status, 407, "{}", res.head);
    assert_eq!(
        res.header("proxy-authenticate").as_deref(),
        Some(r#"Basic realm="hyperion""#)
    );
    assert_eq!(res.json()["error"], PROXY_AUTH_REQUIRED_ERROR);

    // Absolute-form plain HTTP without credentials is refused the same way.
    let mut tcp = TcpStream::connect(gw.addr).await.expect("connect");
    let target = format!("{UPSTREAM_HOST}:{}", gw.http_port);
    let res = send_raw(
        &mut tcp,
        &format!("GET http://{target}/repos/a/b HTTP/1.1\r\nHost: {target}\r\n\r\n"),
    )
    .await;
    assert_eq!(res.status, 407, "{}", res.head);

    assert_eq!(
        gw.https_upstream.connections(),
        0,
        "upstream must see nothing"
    );
    assert_eq!(
        gw.http_upstream.connections(),
        0,
        "upstream must see nothing"
    );

    let events = gw.audit();
    assert_eq!(events.len(), 2, "{events:?}");
    for event in &events {
        assert_eq!(event.action, PolicyAction::Deny);
        assert_eq!(event.status_code, Some(407));
        assert_eq!(event.rule_id.as_deref(), Some(GATEWAY_AUDIT_RULE_ID));
        assert!(event.lease_id.is_none());
    }
    assert_eq!(events[1].method, "CONNECT");
    gw.shutdown().await;
}

#[tokio::test]
async fn unusable_or_failing_credentials_fail_closed_with_407_or_403() {
    let gw = Gateway::start().await;
    let (valid_id, valid) = gw.mint(vec![CapabilityScope::GithubRead]);
    let (revoked_id, revoked) = gw.mint(vec![CapabilityScope::GithubRead]);
    gw.ledger
        .revoke_lease(&revoked_id, now_ms())
        .expect("revoke");
    let expired = mint_lease(
        "gateway-test",
        vec![CapabilityScope::GithubRead],
        1,
        now_ms() - 10_000,
    )
    .expect("mint expired");
    gw.ledger.insert_lease(&expired.lease).expect("insert");
    let expired_token = expired.token.expose().to_owned();

    // Credentials Hyperion cannot read at all: re-challenge with 407.
    for auth in [
        format!("Bearer {valid}"),
        "Basic !!!not-base64!!!".to_owned(),
        format!("Basic {}", STANDARD.encode(format!("user:{valid}"))),
        format!("Basic {}", STANDARD.encode(&valid)),
        format!("Digest username=\"lease\", response=\"{valid}\""),
    ] {
        let (_tcp, res) = connect(&gw, &gw.https_target(), Some(&auth)).await;
        assert_eq!(res.status, 407, "{auth:?}: {}", res.head);
        assert!(res.header("proxy-authenticate").is_some());
        assert_eq!(gw.latest().rule_id.as_deref(), Some(GATEWAY_AUDIT_RULE_ID));
    }

    // A presented lease that fails: 403 with the lease rejection JSON.
    for (token, reason, lease_id) in [
        ("not-a-token".to_owned(), "malformed", None),
        (format!("hyp_lease_{}", "0".repeat(64)), "unknown", None),
        (revoked.clone(), "revoked", Some(revoked_id.as_str())),
        (
            expired_token.clone(),
            "expired",
            Some(expired.lease.id.as_str()),
        ),
    ] {
        let (_tcp, res) = connect(&gw, &gw.https_target(), Some(&basic_lease(&token))).await;
        assert_eq!(res.status, 403, "{reason}: {}", res.head);
        let json = assert_lease_denial(&res.body, reason);
        assert_eq!(json["lease_id"].as_str(), lease_id, "{json}");
        let event = gw.latest();
        assert_eq!(event.method, "CONNECT");
        assert_eq!(event.action, PolicyAction::Deny);
        assert_eq!(event.status_code, Some(403));
        assert_eq!(event.rule_id.as_deref(), Some(LEASE_AUDIT_RULE_ID));
        assert_eq!(event.lease_id.as_deref(), lease_id);
    }

    assert_eq!(
        gw.https_upstream.connections(),
        0,
        "upstream must see nothing"
    );
    gw.assert_audit_clean(&[&valid, &revoked, &expired_token]);
    assert!(
        gw.audit()
            .iter()
            .all(|e| e.lease_id.as_deref() != Some(&valid_id))
    );
    gw.shutdown().await;
}

#[tokio::test]
async fn scope_mismatch_inside_an_authorized_tunnel_gets_403_and_upstream_sees_nothing() {
    let gw = Gateway::start().await;
    let (lease_id, token) = gw.mint(vec![CapabilityScope::GithubRead]);
    let mut tunnel = open_tunnel(&gw, &token).await;

    let (status, body) = send_inner(
        &mut tunnel,
        Method::POST,
        "/repos/org/repo/issues",
        &[(header::CONTENT_LENGTH.as_str(), "0")],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let json = assert_lease_denial(&body, "scope_mismatch");
    assert_eq!(json["lease_id"], lease_id.as_str());

    let event = gw.latest();
    assert_eq!(event.method, "POST");
    assert_eq!(event.action, PolicyAction::Deny);
    assert_eq!(event.rule_id.as_deref(), Some(LEASE_AUDIT_RULE_ID));
    assert_eq!(event.lease_id.as_deref(), Some(lease_id.as_str()));
    assert!(
        gw.https_upstream.requests().is_empty(),
        "denied request must never reach upstream"
    );
    gw.assert_audit_clean(&[&token]);
    gw.shutdown().await;
}

#[tokio::test]
async fn revoking_mid_tunnel_blocks_the_next_inner_request() {
    let gw = Gateway::start().await;
    let scope = CapabilityScope::parse("custom:api.github.com:GET,HEAD,OPTIONS").expect("scope");
    let (lease_id, token) = gw.mint(vec![scope]);
    let mut tunnel = open_tunnel(&gw, &token).await;

    let (status, _) = send_inner(&mut tunnel, Method::GET, "/repos/org/repo", &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(gw.https_upstream.requests().len(), 1);

    gw.ledger.revoke_lease(&lease_id, now_ms()).expect("revoke");

    // Same TLS connection, same tunnel: the very next request is denied.
    let (status, body) = send_inner(&mut tunnel, Method::GET, "/repos/org/repo", &[]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let json = assert_lease_denial(&body, "revoked");
    assert_eq!(json["lease_id"], lease_id.as_str());
    assert_eq!(
        gw.https_upstream.requests().len(),
        1,
        "nothing after the revocation may reach upstream"
    );

    // And a new tunnel with the revoked lease is refused at CONNECT.
    let (_tcp, res) = connect(&gw, &gw.https_target(), Some(&basic_lease(&token))).await;
    assert_eq!(res.status, 403);
    assert_lease_denial(&res.body, "revoked");
    gw.assert_audit_clean(&[&token]);
    gw.shutdown().await;
}

#[tokio::test]
async fn data_plane_serves_proxy_traffic_only_and_never_reaches_the_host() {
    let gw = Gateway::start().await;
    // Even a lease that explicitly names loopback hosts cannot reach them.
    let (lease_id, token) = gw.mint(vec![
        CapabilityScope::GithubRead,
        CapabilityScope::parse("custom:127.0.0.1:GET,POST").expect("scope"),
        CapabilityScope::parse("custom:localhost:GET,POST").expect("scope"),
    ]);
    let auth = basic_lease(&token);

    // Origin-form requests are for the data plane itself: 404, with or without credentials.
    for (path, extra) in [
        ("/api/audit", String::new()),
        (
            "/api/events",
            "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                .to_owned(),
        ),
        ("/api/health", String::new()),
        ("/", String::new()),
        ("/escalate/esc_123", String::new()),
    ] {
        for auth_line in [String::new(), format!("Proxy-Authorization: {auth}\r\n")] {
            let mut tcp = TcpStream::connect(gw.addr).await.expect("connect");
            let res = send_raw(
                &mut tcp,
                &format!(
                    "GET {path} HTTP/1.1\r\nHost: {}\r\n{extra}{auth_line}\r\n",
                    gw.addr
                ),
            )
            .await;
            assert_eq!(res.status, 404, "{path}: {}", res.head);
            assert_eq!(res.json()["error"], NOT_A_PROXY_REQUEST_ERROR);
        }
    }

    // Proxying to the host's loopback (where the control plane lives) is refused, through
    // absolute-form requests and CONNECT alike.
    for target in [
        format!("127.0.0.1:{}", gw.control_port),
        format!("localhost:{}", gw.control_port),
        format!("[::1]:{}", gw.control_port),
        format!("127.1:{}", gw.control_port),
    ] {
        let mut tcp = TcpStream::connect(gw.addr).await.expect("connect");
        let res = send_raw(
            &mut tcp,
            &format!(
                "GET http://{target}/api/audit HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: {auth}\r\n\r\n"
            ),
        )
        .await;
        assert_eq!(res.status, 403, "{target}: {}", res.head);
        assert_eq!(res.json()["error"], FORBIDDEN_TARGET_ERROR);
        let event = gw.latest();
        assert_eq!(event.rule_id.as_deref(), Some(GATEWAY_AUDIT_RULE_ID));
        assert_eq!(event.lease_id.as_deref(), Some(lease_id.as_str()));

        let (_tcp, res) = connect(&gw, &target, Some(&auth)).await;
        assert_eq!(res.status, 403, "CONNECT {target}: {}", res.head);
        assert_eq!(res.json()["error"], FORBIDDEN_TARGET_ERROR);
    }

    assert_eq!(
        gw.control_plane.connections(),
        0,
        "the loopback control plane must never be reached through the gateway"
    );
    gw.assert_audit_clean(&[&token]);
    gw.shutdown().await;
}

// ---------------------------------------------------------------------------------------
// Happy paths
// ---------------------------------------------------------------------------------------

#[tokio::test]
async fn valid_lease_tunnel_substitutes_ghosts_and_strips_every_credential() {
    let gw = Gateway::start().await;
    let scope = CapabilityScope::parse("custom:api.github.com:GET,HEAD,OPTIONS").expect("scope");
    let (lease_id, token) = gw.mint(vec![scope]);
    let mut tunnel = open_tunnel(&gw, &token).await;

    // Credentials sent inside the tunnel are ignored for authorization and stripped.
    let inner_auth = basic_lease(&token);
    let (status, body) = send_inner(
        &mut tunnel,
        Method::GET,
        "/repos/org/repo",
        &[
            (header::PROXY_AUTHORIZATION.as_str(), inner_auth.as_str()),
            (LEASE_HEADER.as_str(), token.as_str()),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert_eq!(body, b"ok");

    let seen = gw.https_upstream.requests();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0].method, "GET");
    assert_eq!(seen[0].path, "/repos/org/repo");
    let header = |name: &str| {
        seen[0]
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
    };
    assert_eq!(
        header("authorization").as_deref(),
        Some(format!("Bearer {GITHUB_SECRET}").as_str()),
        "Ghost Credential must be substituted after the lease allows"
    );
    assert!(header("proxy-authorization").is_none());
    assert!(header(LEASE_HEADER.as_str()).is_none());
    for (name, value) in &seen[0].headers {
        assert!(!value.contains(&token), "token leaked upstream in {name}");
    }

    let events = gw.audit();
    let request_row = &events[0];
    assert_eq!(request_row.method, "GET");
    assert_eq!(request_row.action, PolicyAction::Allow);
    assert_eq!(request_row.status_code, Some(200));
    assert_eq!(request_row.lease_id.as_deref(), Some(lease_id.as_str()));
    assert_eq!(request_row.ghost_placeholders, vec!["HYP_GHOST_GITHUB"]);
    let connect_row = &events[1];
    assert_eq!(connect_row.method, "CONNECT");
    assert_eq!(connect_row.action, PolicyAction::Allow);
    assert_eq!(connect_row.lease_id.as_deref(), Some(lease_id.as_str()));
    gw.assert_audit_clean(&[&token]);
    gw.shutdown().await;
}

#[tokio::test]
async fn absolute_form_plain_http_is_authenticated_and_never_forwards_proxy_authorization() {
    let gw = Gateway::start().await;
    let scope = CapabilityScope::parse("custom:api.github.com:GET,HEAD,OPTIONS").expect("scope");
    let (lease_id, token) = gw.mint(vec![scope]);
    let target = format!("{UPSTREAM_HOST}:{}", gw.http_port);

    let mut tcp = TcpStream::connect(gw.addr).await.expect("connect");
    let res = send_raw(
        &mut tcp,
        &format!(
            "GET http://{target}/repos/a/b HTTP/1.1\r\nHost: {target}\r\n\
             Authorization: Bearer HYP_GHOST_GITHUB\r\nProxy-Authorization: {}\r\n\r\n",
            basic_lease(&token)
        ),
    )
    .await;
    assert_eq!(res.status, 200, "{}", res.head);

    // Out of scope on the same keep-alive connection: credentials are per request.
    let res = send_raw(
        &mut tcp,
        &format!(
            "DELETE http://{target}/repos/a/b HTTP/1.1\r\nHost: {target}\r\n\
             Proxy-Authorization: {}\r\n\r\n",
            basic_lease(&token)
        ),
    )
    .await;
    assert_eq!(res.status, 403, "{}", res.head);
    assert_lease_denial(&res.body, "scope_mismatch");

    // No credentials on the next request of that connection: 407, not inherited.
    let res = send_raw(
        &mut tcp,
        &format!("GET http://{target}/repos/a/b HTTP/1.1\r\nHost: {target}\r\n\r\n"),
    )
    .await;
    assert_eq!(res.status, 407, "{}", res.head);

    let seen = gw.http_upstream.requests();
    assert_eq!(seen.len(), 1, "{seen:?}");
    for (name, value) in &seen[0].headers {
        assert!(
            !name.eq_ignore_ascii_case("proxy-authorization"),
            "Proxy-Authorization reached upstream"
        );
        assert!(!value.contains(&token), "token leaked upstream in {name}");
        assert!(
            !value.contains(GITHUB_SECRET),
            "Ghost Credential leaked over HTTP in {name}"
        );
    }
    assert!(
        seen[0]
            .headers
            .iter()
            .any(|(k, v)| k == "authorization" && v == "Bearer HYP_GHOST_GITHUB"),
        "cleartext upstream must receive the literal placeholder"
    );
    let allowed = gw
        .audit()
        .into_iter()
        .find(|e| e.action == PolicyAction::Allow)
        .expect("allowed row");
    assert_eq!(allowed.lease_id.as_deref(), Some(lease_id.as_str()));
    gw.assert_audit_clean(&[&token]);
    gw.shutdown().await;
}

#[tokio::test]
async fn declarative_policy_scope_and_builtin_https_443_enforced_at_gateway_upstream_boundary() {
    let gw = Gateway::start_with_policy(|https_port, _http_port| {
        format!(
            r#"
version = 1

[leases.scopes.gw_https_read]
hosts = ["{UPSTREAM_HOST}"]
methods = ["GET"]
paths = ["/repos"]
schemes = ["https"]
ports = [{https_port}]
"#
        )
    })
    .await;

    // 1. Built-in `github:read` strictly enforces HTTPS/443: both plain HTTP and non-443 HTTPS
    //    must be denied with 403 `scope_mismatch` before reaching upstream.
    let (_gh_id, gh_token) = gw.mint(vec![CapabilityScope::GithubRead]);
    let http_target = format!("{UPSTREAM_HOST}:{}", gw.http_port);
    let mut tcp = TcpStream::connect(gw.addr).await.expect("connect");
    let res = send_raw(
        &mut tcp,
        &format!(
            "GET http://{http_target}/repos/a/b HTTP/1.1\r\nHost: {http_target}\r\n\
             Proxy-Authorization: {}\r\n\r\n",
            basic_lease(&gh_token)
        ),
    )
    .await;
    assert_eq!(res.status, 403, "{}", res.head);
    assert_lease_denial(&res.body, "scope_mismatch");

    let mut gh_sender = open_tunnel(&gw, &gh_token).await;
    let (status, body) = send_inner(&mut gh_sender, Method::GET, "/repos/a/b", &[]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_lease_denial(&body, "scope_mismatch");

    assert_eq!(gw.http_upstream.requests().len(), 0);
    assert_eq!(gw.https_upstream.requests().len(), 0);

    // 2. Declarative `policy:gw_https_read` allows HTTPS on `gw.https_port` under `/repos`,
    //    and rejects plain HTTP, non-GET, and ambiguous traversal paths at the upstream boundary.
    let scope = CapabilityScope::parse("policy:gw_https_read").expect("parse");
    let (_pol_id, pol_token) = gw.mint(vec![scope]);

    let mut pol_sender = open_tunnel(&gw, &pol_token).await;

    let (status, _) = send_inner(&mut pol_sender, Method::GET, "/repos/a/b", &[]).await;
    assert_eq!(status, StatusCode::OK);

    let (status, body) = send_inner(&mut pol_sender, Method::POST, "/repos/a/b", &[]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_lease_denial(&body, "scope_mismatch");

    let (status, body) = send_inner(&mut pol_sender, Method::GET, "/repos/..;/admin", &[]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_lease_denial(&body, "scope_mismatch");

    // Plain HTTP against the same host is also rejected by the HTTPS-only declarative scope.
    let mut tcp = TcpStream::connect(gw.addr).await.expect("connect");
    let res = send_raw(
        &mut tcp,
        &format!(
            "GET http://{http_target}/repos/a/b HTTP/1.1\r\nHost: {http_target}\r\n\
             Proxy-Authorization: {}\r\n\r\n",
            basic_lease(&pol_token)
        ),
    )
    .await;
    assert_eq!(res.status, 403, "{}", res.head);
    assert_lease_denial(&res.body, "scope_mismatch");

    // Upstream saw ONLY the single authorized HTTPS GET /repos/a/b request.
    assert_eq!(gw.http_upstream.requests().len(), 0);
    let seen = gw.https_upstream.requests();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0].method, "GET");
    assert_eq!(seen[0].path, "/repos/a/b");

    gw.assert_audit_clean(&[&gh_token, &pol_token]);
    gw.shutdown().await;
}

#[test]
fn ca_pem_path_helper_is_only_the_certificate() {
    // The gateway hands containers `ca.pem` only; the key lives in a separate file.
    let dir = tempfile::tempdir().expect("tempdir");
    let ca = LocalCa::load_or_generate(dir.path()).expect("ca");
    let pem = std::fs::read_to_string(ca.cert_pem_path()).expect("read cert");
    assert!(pem.contains("BEGIN CERTIFICATE"));
    assert!(!pem.contains("PRIVATE KEY"));
    assert_ne!(ca.cert_pem_path(), ca.key_pem_path());
}
