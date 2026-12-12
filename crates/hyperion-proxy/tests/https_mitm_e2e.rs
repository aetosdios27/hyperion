use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use futures_util::stream;
use http::header::{self, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use http_body::Frame;
use http_body_util::{BodyExt, Full, StreamBody};
use hudsucker::hyper_util::rt::TokioIo;
use hudsucker::rustls::crypto::aws_lc_rs;
use hudsucker::rustls::pki_types::pem::PemObject;
use hudsucker::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use hudsucker::rustls::{ClientConfig, RootCertStore, ServerConfig};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyperion_core::protocol::PUSH_UNPINNED_SECRET_RULE_ID;
use hyperion_core::{
    AuditLedger, CapabilityTokenService, DecisionAction, DecisionRequest, DecisionResponse,
    EscalationStatus, InMemoryVault, PolicyAction, PolicyEngine, SecretValue, SecretVault,
    WsServerEvent,
};
use hyperion_proxy::{
    DEFAULT_CA_CACHE_SIZE, DaemonConfig, EscalationCoordinator, HyperionDaemon, LocalCa,
    ProxyShared,
};
use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, KeyPair,
    KeyUsagePurpose, SanType, string::Ia5String,
};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const DEMO_PLACEHOLDER: &str = "HYP_GHOST_HTTPS_DEMO";
const DEMO_SECRET: &str = "sk-live-https-secret-split-42";
const PUSH_HEADER_GHOST: &str = "HYP_GHOST_GEMINI_API_KEY";
const PUSH_HEADER_SECRET: &str = "fake-deploy-auth-246";
const PUSH_BODY_GHOST: &str = "HYP_GHOST_DEPLOY_PAYLOAD";
const PUSH_BODY_SECRET: &str = "fake-deploy-\"yaml\\path\nvalue\"";

struct ObservedPush {
    auth: String,
    uri: String,
    body: Bytes,
}

type BoxedBody = http_body_util::combinators::BoxBody<Bytes, io::Error>;

struct UpstreamServer {
    port: u16,
    client_tls_config: Arc<ClientConfig>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
    pushes: mpsc::Receiver<ObservedPush>,
}

impl UpstreamServer {
    async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = tokio::time::timeout(Duration::from_secs(2), self.task).await;
    }
}

fn generate_localhost_tls_configs() -> (Arc<ServerConfig>, Arc<ClientConfig>) {
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "localhost");
    params.distinguished_name = dn;
    params.subject_alt_names = vec![SanType::DnsName(
        Ia5String::try_from("localhost").expect("valid DNS name"),
    )];
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

    let key_pair = KeyPair::generate().expect("generate upstream keypair");
    let cert = params
        .self_signed(&key_pair)
        .expect("self-sign upstream cert");

    let cert_der: CertificateDer<'static> = cert.into();
    let key_der = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));

    let mut server_config =
        ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .expect("upstream server config");
    server_config.alpn_protocols = vec![b"http/1.1".to_vec()];

    let mut roots = RootCertStore::empty();
    roots.add(cert_der).expect("add upstream cert to roots");

    let client_config =
        ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth();

    (Arc::new(server_config), Arc::new(client_config))
}

fn client_tls_config_trusting_only_pem(ca_cert_pem_path: &Path) -> Arc<ClientConfig> {
    let cert_der = CertificateDer::from_pem_file(ca_cert_pem_path).expect("load LocalCa PEM cert");
    let mut roots = RootCertStore::empty();
    roots.add(cert_der).expect("add LocalCa cert to root store");

    let mut cfg = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(cfg)
}

async fn handle_upstream_request(
    req: Request<Incoming>,
    pushes: mpsc::Sender<ObservedPush>,
) -> Result<Response<BoxedBody>, io::Error> {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let auth = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);
    let accept_encoding = req
        .headers()
        .get(header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);

    match (method, path.as_str()) {
        (Method::POST, "/deploy") => {
            let auth = auth.expect("deploy auth");
            let uri = req.uri().to_string();
            let body = req
                .into_body()
                .collect()
                .await
                .map_err(io::Error::other)?
                .to_bytes();
            pushes
                .try_send(ObservedPush {
                    auth: auth.clone(),
                    uri,
                    body: body.clone(),
                })
                .expect("observe deploy request");
            Ok(Response::builder()
                .header("x-echo-authorization", auth)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Full::new(body).map_err(|never| match never {}).boxed())
                .expect("echo deploy request"))
        }
        (Method::GET, "/sse-echo") => {
            assert_eq!(
                auth.as_deref(),
                Some("Bearer sk-live-https-secret-split-42"),
                "upstream /sse-echo must receive substituted real secret"
            );
            assert_eq!(
                accept_encoding.as_deref(),
                Some("identity"),
                "upstream /sse-echo must receive Accept-Encoding: identity"
            );

            let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, io::Error>>(8);
            tokio::spawn(async move {
                // Split the real secret right across chunk 1 and chunk 2 boundaries.
                let _ = tx
                    .send(Ok(Frame::data(Bytes::from_static(
                        b"data: {\"tok\":\"sk-live-https-",
                    ))))
                    .await;
                tokio::time::sleep(Duration::from_millis(25)).await;
                let _ = tx
                    .send(Ok(Frame::data(Bytes::from_static(
                        b"secret-split-42\"}\n\n",
                    ))))
                    .await;
                tokio::time::sleep(Duration::from_millis(25)).await;
                let _ = tx
                    .send(Ok(Frame::data(Bytes::from_static(b"data: [DONE]\n\n"))))
                    .await;
            });

            let stream = stream::unfold(rx, |mut rx| async move {
                rx.recv().await.map(|item| (item, rx))
            });
            let body = StreamBody::new(stream).boxed();
            let res = Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/event-stream; charset=utf-8")
                .header(header::CACHE_CONTROL, "no-cache")
                .body(body)
                .expect("build sse response");
            Ok(res)
        }
        (Method::POST, "/v1/charges") => {
            assert_eq!(
                auth.as_deref(),
                Some("Bearer sk-live-https-secret-split-42"),
                "upstream /v1/charges must receive substituted real secret"
            );
            assert_eq!(
                accept_encoding.as_deref(),
                Some("identity"),
                "upstream /v1/charges must receive Accept-Encoding: identity"
            );

            let body_bytes = req
                .into_body()
                .collect()
                .await
                .map_err(io::Error::other)?
                .to_bytes();
            let body_str = String::from_utf8_lossy(&body_bytes);
            assert!(
                body_str.contains(DEMO_SECRET),
                "upstream /v1/charges body must contain real secret, got: {body_str}"
            );
            assert!(
                !body_str.contains(DEMO_PLACEHOLDER),
                "upstream /v1/charges body must not contain ghost placeholder"
            );

            let payload = format!(r#"{{"charged":true,"echo_secret":"{DEMO_SECRET}"}}"#);
            let res = Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::CONTENT_LENGTH, payload.len().to_string())
                .body(
                    Full::new(Bytes::from(payload))
                        .map_err(|never| match never {})
                        .boxed(),
                )
                .expect("build charges response");
            Ok(res)
        }
        (Method::GET, "/gzip-echo") => {
            assert_eq!(
                auth.as_deref(),
                Some("Bearer sk-live-https-secret-split-42"),
                "upstream /gzip-echo must receive substituted real secret"
            );
            assert_eq!(
                accept_encoding.as_deref(),
                Some("identity"),
                "upstream /gzip-echo must receive Accept-Encoding: identity"
            );

            let compressed_payload = b"\x1f\x8b\x08\x00fake-gzip-sk-live-https-secret-split-42";
            let res = Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_ENCODING, "gzip")
                .header(header::CONTENT_LENGTH, compressed_payload.len().to_string())
                .body(
                    Full::new(Bytes::from_static(compressed_payload))
                        .map_err(|never| match never {})
                        .boxed(),
                )
                .expect("build gzip response");
            Ok(res)
        }
        _ => {
            let payload = Bytes::from_static(b"not found");
            let res = Response::builder()
                .status(StatusCode::NOT_FOUND)
                .header(header::CONTENT_LENGTH, payload.len().to_string())
                .body(Full::new(payload).map_err(|never| match never {}).boxed())
                .expect("build 404 response");
            Ok(res)
        }
    }
}

async fn start_https_upstream() -> UpstreamServer {
    let (server_config, client_tls_config) = generate_localhost_tls_configs();
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream listener");
    let port = listener.local_addr().expect("upstream local addr").port();
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
    let (pushes_tx, pushes) = mpsc::channel(4);

    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else {
                        break;
                    };
                    let _ = stream.set_nodelay(true);
                    let cfg = Arc::clone(&server_config);
                    let pushes = pushes_tx.clone();
                    tokio::spawn(async move {
                        let Ok(tls) = TlsAcceptor::from(cfg).accept(stream).await else {
                            return;
                        };
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(TokioIo::new(tls), service_fn(move |req| {
                                handle_upstream_request(req, pushes.clone())
                            }))
                            .await;
                    });
                }
            }
        }
    });

    UpstreamServer {
        port,
        client_tls_config,
        shutdown_tx: Some(shutdown_tx),
        task,
        pushes,
    }
}

struct RunningDaemon {
    proxy_addr: SocketAddr,
    control_addr: SocketAddr,
    relay_addr: SocketAddr,
    ca_cert_pem_path: std::path::PathBuf,
    shared: Arc<ProxyShared>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<Result<(), hyperion_proxy::ProxyError>>,
    _ca_dir: tempfile::TempDir,
}

impl RunningDaemon {
    async fn start(policy_toml: &str, upstream_tls_config: Arc<ClientConfig>) -> Self {
        Self::start_with_push(policy_toml, upstream_tls_config, false).await
    }

    async fn start_with_push(
        policy_toml: &str,
        upstream_tls_config: Arc<ClientConfig>,
        allow_push: bool,
    ) -> Self {
        let ca_dir = tempdir().expect("tempdir for LocalCa");
        let ca = LocalCa::load_or_generate(ca_dir.path()).expect("generate LocalCa");
        let ca_cert_pem_path = ca.cert_pem_path().to_path_buf();

        let policy = Arc::new(PolicyEngine::from_toml(policy_toml).expect("valid policy"));
        let vault = Arc::new(InMemoryVault::new());
        vault
            .set(DEMO_PLACEHOLDER, SecretValue::new(DEMO_SECRET))
            .expect("store demo secret");
        for (name, value) in [
            (PUSH_HEADER_GHOST, PUSH_HEADER_SECRET),
            (PUSH_BODY_GHOST, PUSH_BODY_SECRET),
        ] {
            vault
                .set(name, SecretValue::new(value))
                .expect("store push secret");
        }
        let ledger = Arc::new(AuditLedger::open_in_memory().expect("open ledger"));
        let tokens = Arc::new(CapabilityTokenService::generate());
        let coordinator = Arc::new(EscalationCoordinator::new(Arc::clone(&ledger), tokens));
        let shared = Arc::new(
            ProxyShared::new(policy, vault, coordinator, ledger).with_allow_push(allow_push),
        );

        let proxy_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind proxy listener");
        let control_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind control listener");
        let relay_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind relay listener");

        let proxy_addr = proxy_listener.local_addr().expect("proxy addr");
        let control_addr = control_listener.local_addr().expect("control addr");
        let relay_addr = relay_listener.local_addr().expect("relay addr");

        let daemon = HyperionDaemon::new(
            ca,
            Arc::clone(&shared),
            DaemonConfig {
                proxy_addr,
                control_addr,
                relay_addr: Some(relay_addr),
                ca_cache_size: DEFAULT_CA_CACHE_SIZE,
            },
            None,
        )
        .with_upstream_tls_config(upstream_tls_config);

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            daemon
                .run_with_listeners(
                    proxy_listener,
                    control_listener,
                    Some(relay_listener),
                    async move {
                        let _ = shutdown_rx.await;
                    },
                )
                .await
        });

        Self {
            proxy_addr,
            control_addr,
            relay_addr,
            ca_cert_pem_path,
            shared,
            shutdown_tx: Some(shutdown_tx),
            task,
            _ca_dir: ca_dir,
        }
    }

    async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let res = tokio::time::timeout(Duration::from_secs(5), self.task)
            .await
            .expect("daemon shutdown timed out")
            .expect("daemon task panicked");
        res.expect("daemon exited with error");
    }
}

#[tokio::test]
async fn proxy_never_forwards_to_own_listeners() {
    let (_, tls) = generate_localhost_tls_configs();
    let daemon =
        RunningDaemon::start("version = 1\n[defaults]\nunmatched_action = 'allow'", tls).await;
    let port = daemon.control_addr.port();
    let mut targets = Vec::new();
    targets.extend(
        [
            "127.0.0.1",
            "localhost",
            "127.1",
            "2130706433",
            "[::ffff:127.0.0.1]",
            "0.0.0.0",
            "[::]",
        ]
        .map(|host| format!("{host}:{port}")),
    );
    targets.extend([daemon.proxy_addr.to_string(), daemon.relay_addr.to_string()]);
    let send = |req| {
        tokio::time::timeout(
            Duration::from_secs(5),
            send_plain_http_request(daemon.proxy_addr, req),
        )
    };
    for target in &targets {
        for method in [Method::GET, Method::CONNECT] {
            let uri = if method == Method::CONNECT {
                target.clone()
            } else {
                format!("http://{target}/api/health?token=sentinel")
            };
            let req = Request::builder()
                .method(&method)
                .uri(uri)
                .header(header::HOST, target)
                .body(Full::new(Bytes::new()))
                .expect("request");
            let (status, body) = send(req).await.expect("bounded denial");
            assert_eq!(status, StatusCode::FORBIDDEN, "{method} {target}");
            assert!(String::from_utf8_lossy(&body).contains("self-target"));
        }
    }
    let events = daemon.shared.ledger.list_audit_events(100).expect("audit");
    assert_eq!(events.len(), 2 * targets.len());
    for event in events {
        assert_eq!(event.action, PolicyAction::Deny);
        assert_eq!(event.status_code, Some(403));
        assert_eq!(event.rule_id.as_deref(), Some("self-target"));
        assert!(
            !serde_json::to_string(&event)
                .expect("serialize")
                .contains("sentinel")
        );
    }

    let upstream = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let addr = upstream.local_addr().expect("upstream address");
    let task = tokio::spawn(async move {
        let app = axum::Router::new().route("/", axum::routing::get(|| async { "local dev" }));
        axum::serve(upstream, app).await.expect("serve");
    });
    let req = Request::get(format!("http://{addr}/"))
        .header(header::HOST, addr.to_string())
        .body(Full::new(Bytes::new()))
        .expect("request");
    let (status, body) = send(req).await.expect("bounded upstream");
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "local dev");
    task.abort();
    daemon.shutdown().await;
}

/// Sends `CONNECT <target>` to the proxy and returns the raw tunnel stream once the proxy
/// has answered `200`.
async fn open_connect_tunnel(proxy_addr: SocketAddr, target: &str) -> TcpStream {
    let mut tcp = TcpStream::connect(proxy_addr)
        .await
        .expect("connect to proxy");
    let _ = tcp.set_nodelay(true);

    let connect_req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
    tcp.write_all(connect_req.as_bytes())
        .await
        .expect("write CONNECT");
    tcp.flush().await.expect("flush CONNECT");

    // Read until end of HTTP CONNECT response headers (\r\n\r\n).
    let mut response_buf = Vec::new();
    let mut byte = [0u8; 1];
    while !response_buf.ends_with(b"\r\n\r\n") {
        let n = tcp.read(&mut byte).await.expect("read CONNECT response");
        assert!(n > 0, "unexpected EOF reading CONNECT response");
        response_buf.push(byte[0]);
        assert!(response_buf.len() < 8192, "CONNECT response too large");
    }
    let response_head = String::from_utf8_lossy(&response_buf);
    assert!(
        response_head.starts_with("HTTP/1.1 200"),
        "expected 200 Connection Established, got: {response_head:?}"
    );
    tcp
}

/// Opens a real HTTP/1.1 `CONNECT localhost:<upstream_port>` tunnel through the MITM proxy,
/// performs a TLS handshake trusting ONLY `ca_cert_pem_path`, and returns a `hyper` HTTP/1.1
/// client sender over the MITM-intercepted TLS connection.
async fn connect_https_via_mitm_proxy(
    proxy_addr: SocketAddr,
    upstream_port: u16,
    ca_cert_pem_path: &Path,
) -> (
    hyper::client::conn::http1::SendRequest<Full<Bytes>>,
    tokio::task::JoinHandle<()>,
) {
    let tcp = open_connect_tunnel(proxy_addr, &format!("localhost:{upstream_port}")).await;

    // Upgrade the CONNECT tunnel to TLS, trusting ONLY Hyperion's LocalCa certificate.
    let client_tls_cfg = client_tls_config_trusting_only_pem(ca_cert_pem_path);
    let server_name = ServerName::try_from("localhost".to_owned()).expect("valid SNI");
    let tls = TlsConnector::from(client_tls_cfg)
        .connect(server_name, tcp)
        .await
        .expect("TLS handshake with MITM proxy trusting ONLY LocalCa must succeed");

    let (sender, conn_driver) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .expect("HTTP/1.1 handshake over MITM TLS");
    let driver_task = tokio::spawn(async move {
        let _ = conn_driver.await;
    });

    (sender, driver_task)
}

async fn send_plain_http_request(
    addr: SocketAddr,
    req: Request<Full<Bytes>>,
) -> (StatusCode, Bytes) {
    let tcp = TcpStream::connect(addr)
        .await
        .expect("connect to relay server");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .expect("http1 handshake with relay");
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let res = sender.send_request(req).await.expect("send relay request");
    let status = res.status();
    let body = res
        .into_body()
        .collect()
        .await
        .expect("collect relay body")
        .to_bytes();
    (status, body)
}

fn extract_token_from_path(capability_path: &str) -> String {
    capability_path
        .split_once("token=")
        .expect("capability_path must contain token=")
        .1
        .to_owned()
}

async fn send_push(
    daemon: &RunningDaemon,
    upstream: &UpstreamServer,
) -> tokio::task::JoinHandle<(StatusCode, http::HeaderMap, Bytes)> {
    send_push_body(
        daemon,
        upstream,
        Bytes::from(format!(r#"{{"value":"{PUSH_BODY_GHOST}"}}"#)),
    )
    .await
}

async fn send_push_body(
    daemon: &RunningDaemon,
    upstream: &UpstreamServer,
    body: Bytes,
) -> tokio::task::JoinHandle<(StatusCode, http::HeaderMap, Bytes)> {
    let (mut sender, driver) =
        connect_https_via_mitm_proxy(daemon.proxy_addr, upstream.port, &daemon.ca_cert_pem_path)
            .await;
    tokio::spawn(async move {
        let request = Request::post(format!("/deploy?key={PUSH_HEADER_GHOST}"))
            .header(header::AUTHORIZATION, format!("Bearer {PUSH_HEADER_GHOST}"))
            .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
            .body(Full::new(body))
            .expect("deploy request");
        let res = tokio::time::timeout(Duration::from_secs(10), sender.send_request(request))
            .await
            .expect("deploy response timed out")
            .expect("deploy response");
        let (parts, body) = res.into_parts();
        let body = body
            .collect()
            .await
            .expect("collect deploy response")
            .to_bytes();
        driver.abort();
        (parts.status, parts.headers, body)
    })
}

async fn receive_push_escalation(
    events: &mut tokio::sync::broadcast::Receiver<WsServerEvent>,
) -> hyperion_core::EscalationSummary {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let WsServerEvent::EscalationCreated { escalation } =
                events.recv().await.expect("event channel")
            {
                return escalation;
            }
        }
    })
    .await
    .expect("push escalation")
}

fn push_decision(action: DecisionAction) -> DecisionRequest {
    DecisionRequest {
        action,
        edited_headers: None,
        edited_body: None,
        reason: None,
        remember_session: false,
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock")
        .as_millis() as u64
}

#[tokio::test]
async fn push_approval_is_request_bound_and_scrubs_https_reflections() {
    let mut upstream = start_https_upstream().await;
    let daemon = RunningDaemon::start_with_push(
        "version = 1",
        Arc::clone(&upstream.client_tls_config),
        true,
    )
    .await;
    let shared = &daemon.shared;
    let mut events = shared.coordinator.subscribe();

    let first = send_push(&daemon, &upstream).await;
    let created = receive_push_escalation(&mut events).await;
    let detail = shared
        .coordinator
        .get_detail_as_operator(&created.id)
        .expect("push detail");
    assert!(detail.is_destructive());
    assert_eq!(
        detail.rule_id.as_deref(),
        Some(PUSH_UNPINNED_SECRET_RULE_ID)
    );
    assert_eq!(detail.approval.scheme.as_deref(), Some("https"));
    assert_eq!(detail.host, format!("localhost:{}", upstream.port));
    assert_eq!(detail.path, "/deploy?key=[REDACTED]");
    assert_eq!(
        detail.ghost_placeholders,
        [PUSH_BODY_GHOST, PUSH_HEADER_GHOST]
    );
    let detail_json = serde_json::to_string(&detail).expect("serialize detail");
    assert!(!detail_json.contains("fake-deploy-"));
    assert!(!first.is_finished());
    assert!(upstream.pushes.try_recv().is_err());

    for invalid in [
        DecisionRequest {
            remember_session: true,
            ..push_decision(DecisionAction::Approve)
        },
        DecisionRequest {
            edited_body: Some("{}".to_owned()),
            ..push_decision(DecisionAction::Edit)
        },
    ] {
        assert!(matches!(
            shared
                .coordinator
                .decide_as_operator(&created.id, invalid, now_ms())
                .await,
            Err(hyperion_proxy::ProxyError::InvalidDecision(_))
        ));
    }
    shared
        .coordinator
        .decide_as_operator(
            &created.id,
            push_decision(DecisionAction::Approve),
            now_ms(),
        )
        .await
        .expect("explicit approval");

    let (status, headers, body) = first.await.expect("first response");
    let observed = upstream
        .pushes
        .try_recv()
        .expect("upstream received approved request");
    assert_eq!(observed.auth, format!("Bearer {PUSH_HEADER_SECRET}"));
    assert_eq!(observed.uri, format!("/deploy?key={PUSH_HEADER_SECRET}"));
    let upstream_body: serde_json::Value =
        serde_json::from_slice(&observed.body).expect("valid upstream JSON");
    assert_eq!(upstream_body["value"], PUSH_BODY_SECRET);
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers["x-echo-authorization"],
        format!("Bearer [REDACTED:{PUSH_HEADER_GHOST}]")
    );
    let client_body: serde_json::Value =
        serde_json::from_slice(&body).expect("valid redacted JSON");
    assert_eq!(
        client_body["value"],
        format!("[REDACTED:{PUSH_BODY_GHOST}]")
    );
    assert!(!shared.is_tofu_pinned(PUSH_BODY_GHOST, &detail.host));
    assert!(!shared.policy.secret_scopes().contains_key(PUSH_BODY_GHOST));
    let row = shared
        .ledger
        .list_audit_events(10)
        .expect("audit rows")
        .into_iter()
        .find(|event| event.escalation_id.as_deref() == Some(created.id.as_str()))
        .expect("approved audit row");
    assert_eq!(row.escalation_status, Some(EscalationStatus::Approved));
    assert_eq!(row.ghost_placeholders, detail.ghost_placeholders);
    assert!(
        !serde_json::to_string(&row)
            .expect("serialize audit row")
            .contains("fake-deploy-")
    );

    let second = send_push(&daemon, &upstream).await;
    let next = receive_push_escalation(&mut events).await;
    assert_ne!(next.id, created.id);
    assert_eq!(next.rule_id, created.rule_id);
    assert_eq!(next.ghost_placeholders, created.ghost_placeholders);
    assert!(!second.is_finished());
    assert!(upstream.pushes.try_recv().is_err());
    shared
        .coordinator
        .decide_as_operator(&next.id, push_decision(DecisionAction::Deny), now_ms())
        .await
        .expect("deny second request");
    assert_eq!(
        second.await.expect("second response").0,
        StatusCode::FORBIDDEN
    );
    assert!(upstream.pushes.try_recv().is_err());
    daemon.shutdown().await;
    upstream.shutdown().await;
}

#[tokio::test]
async fn push_denial_and_timeout_return_403_without_forwarding() {
    let mut upstream = start_https_upstream().await;
    let daemon = RunningDaemon::start_with_push(
        "version = 1\n[defaults]\nescalation_timeout_secs = 2",
        Arc::clone(&upstream.client_tls_config),
        true,
    )
    .await;
    let shared = &daemon.shared;
    let mut events = shared.coordinator.subscribe();

    for decision in [EscalationStatus::Denied, EscalationStatus::TimedOut] {
        let request = send_push(&daemon, &upstream).await;
        let created = receive_push_escalation(&mut events).await;
        assert_eq!(
            created.rule_id.as_deref(),
            Some(PUSH_UNPINNED_SECRET_RULE_ID)
        );
        if decision == EscalationStatus::Denied {
            shared
                .coordinator
                .decide_as_operator(&created.id, push_decision(DecisionAction::Deny), now_ms())
                .await
                .expect("deny push");
        }
        assert_eq!(
            request.await.expect("push response").0,
            StatusCode::FORBIDDEN
        );
        assert!(upstream.pushes.try_recv().is_err());
        let row = shared
            .ledger
            .list_audit_events(10)
            .expect("audit rows")
            .into_iter()
            .find(|event| event.escalation_id.as_deref() == Some(created.id.as_str()))
            .expect("push audit row");
        assert_eq!(row.escalation_status, Some(decision));
        assert_eq!(row.ghost_placeholders, [PUSH_BODY_GHOST, PUSH_HEADER_GHOST]);
    }
    daemon.shutdown().await;
    upstream.shutdown().await;
}

#[tokio::test]
async fn push_approval_cannot_forward_missing_secrets_or_ambiguous_binary_bodies() {
    let mut upstream = start_https_upstream().await;
    let daemon = RunningDaemon::start_with_push(
        "version = 1",
        Arc::clone(&upstream.client_tls_config),
        true,
    )
    .await;
    let coordinator = &daemon.shared.coordinator;
    let mut events = coordinator.subscribe();

    for (body, error) in [
        (
            br#"{"value":"HYP_GHOST_MISSING"}"#.as_slice(),
            "missing secret for ghost placeholder 'HYP_GHOST_MISSING'",
        ),
        (
            b"\xffHYP_GHOST_DEPLOY_PAYLOAD".as_slice(),
            "non-UTF-8 request body contains ghost credential marker",
        ),
    ] {
        let request = send_push_body(&daemon, &upstream, Bytes::from_static(body)).await;
        let created = receive_push_escalation(&mut events).await;
        coordinator
            .decide_as_operator(
                &created.id,
                push_decision(DecisionAction::Approve),
                now_ms(),
            )
            .await
            .expect("approve push");
        let (status, _, body) = request.await.expect("push response");
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(String::from_utf8_lossy(&body).contains(error));
        assert!(upstream.pushes.try_recv().is_err());
    }
    daemon.shutdown().await;
    upstream.shutdown().await;
}

#[tokio::test]
async fn push_off_leaves_credentials_literal_on_unpinned_https_host() {
    let mut upstream = start_https_upstream().await;
    let daemon = RunningDaemon::start(
        "version = 1\n[secrets.DEPLOY_PAYLOAD]\nhosts = ['other.example']\nallow_body = true",
        Arc::clone(&upstream.client_tls_config),
    )
    .await;
    let (status, _, body) = send_push(&daemon, &upstream)
        .await
        .await
        .expect("deploy response");
    assert_eq!(status, StatusCode::OK);
    let observed = upstream
        .pushes
        .try_recv()
        .expect("literal request reached upstream");
    assert_eq!(observed.auth, format!("Bearer {PUSH_HEADER_GHOST}"));
    assert_eq!(observed.uri, format!("/deploy?key={PUSH_HEADER_GHOST}"));
    assert_eq!(observed.body, body);
    let value: serde_json::Value = serde_json::from_slice(&body).expect("echoed JSON");
    assert_eq!(value["value"], PUSH_BODY_GHOST);
    assert!(
        daemon
            .shared
            .ledger
            .list_pending_escalations()
            .expect("pending rows")
            .is_empty()
    );
    daemon.shutdown().await;
    upstream.shutdown().await;
}

#[tokio::test]
async fn https_mitm_streaming_sse_freeze_relay_and_fail_closed_gzip_e2e() {
    let policy_toml = r#"
        version = 1

        [defaults]
        tofu_pin_unscoped_secrets = false

        [secrets.HYP_GHOST_HTTPS_DEMO]
        hosts = ["localhost"]
        allow_body = true

        [[rules]]
        id = "freeze-https-charge"
        description = "Require operator approval for HTTPS charges"
        action = "freeze"
        hosts = ["localhost"]
        methods = ["POST"]
        paths = ["/v1/charges"]
        timeout_secs = 30
    "#;

    let upstream = start_https_upstream().await;
    let daemon = RunningDaemon::start(policy_toml, Arc::clone(&upstream.client_tls_config)).await;

    // -------------------------------------------------------------------------
    // 1. GET /sse-echo: Streaming SSE over real HTTPS MITM with secret split
    //    across delayed chunk boundaries.
    // -------------------------------------------------------------------------
    {
        let (mut sender, driver) = connect_https_via_mitm_proxy(
            daemon.proxy_addr,
            upstream.port,
            &daemon.ca_cert_pem_path,
        )
        .await;

        let req = Request::builder()
            .method(Method::GET)
            .uri("/sse-echo")
            .header(header::HOST, format!("localhost:{}", upstream.port))
            .header(header::AUTHORIZATION, format!("Bearer {DEMO_PLACEHOLDER}"))
            .header(header::ACCEPT_ENCODING, "gzip, deflate, br")
            .body(Full::new(Bytes::new()))
            .expect("build /sse-echo req");

        let mut res = tokio::time::timeout(Duration::from_secs(5), sender.send_request(req))
            .await
            .expect("send /sse-echo timed out")
            .expect("send /sse-echo failed");

        assert_eq!(res.status(), StatusCode::OK);
        let content_type = res
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        assert!(
            content_type.starts_with("text/event-stream"),
            "expected text/event-stream, got {content_type:?}"
        );

        let mut collected = Vec::new();
        while let Some(frame_res) =
            tokio::time::timeout(Duration::from_secs(5), res.body_mut().frame())
                .await
                .expect("SSE frame timed out")
        {
            let frame = frame_res.expect("SSE frame error");
            if let Ok(data) = frame.into_data() {
                let chunk_text = String::from_utf8_lossy(&data);
                assert!(
                    !chunk_text.contains(DEMO_SECRET)
                        && !chunk_text.contains("sk-live-https-")
                        && !chunk_text.contains("secret-split-42"),
                    "raw or partial secret leaked in SSE chunk: {chunk_text:?}"
                );
                collected.extend_from_slice(&data);
            }
        }

        let full_sse = String::from_utf8(collected).expect("valid utf8 SSE body");
        assert_eq!(
            full_sse,
            format!("data: {{\"tok\":\"[REDACTED:{DEMO_PLACEHOLDER}]\"}}\n\ndata: [DONE]\n\n")
        );
        assert!(!full_sse.contains(DEMO_SECRET));

        drop(sender);
        let _ = driver.await;
    }

    // -------------------------------------------------------------------------
    // 2. POST /v1/charges: Freeze-and-Escalate over real HTTPS + Relay approval
    //    with single-use capability token, then Ghost substitution + redaction.
    // -------------------------------------------------------------------------
    {
        let mut events_rx = daemon.shared.coordinator.subscribe();
        let (mut sender, driver) = connect_https_via_mitm_proxy(
            daemon.proxy_addr,
            upstream.port,
            &daemon.ca_cert_pem_path,
        )
        .await;

        let req_body = format!(r#"{{"amount":4200,"token":"{DEMO_PLACEHOLDER}"}}"#);
        let req = Request::builder()
            .method(Method::POST)
            .uri("/v1/charges")
            .header(header::HOST, format!("localhost:{}", upstream.port))
            .header(header::AUTHORIZATION, format!("Bearer {DEMO_PLACEHOLDER}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(req_body)))
            .expect("build /v1/charges req");

        let response_task = tokio::spawn(async move {
            let res = sender
                .send_request(req)
                .await
                .expect("send /v1/charges failed");
            let status = res.status();
            let body = res
                .into_body()
                .collect()
                .await
                .expect("collect /v1/charges body")
                .to_bytes();
            drop(sender);
            let _ = driver.await;
            (status, body)
        });

        // Wait for the EscalationCreated broadcast event from the frozen HTTPS request.
        let created = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match events_rx.recv().await {
                    Ok(WsServerEvent::EscalationCreated { escalation }) => return escalation,
                    Ok(_) => continue,
                    Err(err) => panic!("event channel error waiting for escalation: {err}"),
                }
            }
        })
        .await
        .expect("timed out waiting for EscalationCreated");

        assert_eq!(created.rule_id.as_deref(), Some("freeze-https-charge"));
        assert_eq!(created.status, EscalationStatus::Pending);
        assert_eq!(daemon.shared.coordinator.pending_count(), 1);

        let token =
            extract_token_from_path(created.capability_path.as_deref().expect("capability_path"));

        // Approve the frozen escalation via the live relay_router HTTP server.
        let decide_payload = serde_json::to_vec(&DecisionRequest {
            action: DecisionAction::Approve,
            edited_headers: None,
            edited_body: None,
            reason: Some("approved over relay".to_owned()),
            remember_session: false,
        })
        .expect("serialize decision");

        let relay_req = Request::builder()
            .method(Method::POST)
            .uri(format!("/api/escalations/{}/decide", created.id))
            .header(header::HOST, daemon.relay_addr.to_string())
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(decide_payload)))
            .expect("build relay decide req");

        let (relay_status, relay_body) =
            send_plain_http_request(daemon.relay_addr, relay_req).await;
        assert_eq!(relay_status, StatusCode::OK);
        let decision: DecisionResponse =
            serde_json::from_slice(&relay_body).expect("parse relay decision response");
        assert_eq!(decision.status, EscalationStatus::Approved);

        let (charge_status, charge_body) =
            tokio::time::timeout(Duration::from_secs(5), response_task)
                .await
                .expect("resumed /v1/charges timed out")
                .expect("response task panicked");

        assert_eq!(charge_status, StatusCode::OK);
        let charge_text = String::from_utf8(charge_body.to_vec()).expect("utf8 charge body");
        assert_eq!(
            charge_text,
            format!(r#"{{"charged":true,"echo_secret":"[REDACTED:{DEMO_PLACEHOLDER}]"}}"#)
        );
        assert!(!charge_text.contains(DEMO_SECRET));
    }

    // -------------------------------------------------------------------------
    // 3. GET /gzip-echo: Fail-closed 502 Bad Gateway when upstream returns
    //    Content-Encoding: gzip to a secret-injected HTTPS request.
    // -------------------------------------------------------------------------
    {
        let (mut sender, driver) = connect_https_via_mitm_proxy(
            daemon.proxy_addr,
            upstream.port,
            &daemon.ca_cert_pem_path,
        )
        .await;

        let req = Request::builder()
            .method(Method::GET)
            .uri("/gzip-echo")
            .header(header::HOST, format!("localhost:{}", upstream.port))
            .header(header::AUTHORIZATION, format!("Bearer {DEMO_PLACEHOLDER}"))
            .header(header::ACCEPT_ENCODING, "gzip")
            .body(Full::new(Bytes::new()))
            .expect("build /gzip-echo req");

        let res = tokio::time::timeout(Duration::from_secs(5), sender.send_request(req))
            .await
            .expect("send /gzip-echo timed out")
            .expect("send /gzip-echo failed");

        assert_eq!(res.status(), StatusCode::BAD_GATEWAY);
        assert_ne!(
            res.headers().get(header::CONTENT_ENCODING),
            Some(&HeaderValue::from_static("gzip"))
        );
        let body = res
            .into_body()
            .collect()
            .await
            .expect("collect 502 body")
            .to_bytes();
        let body_text = String::from_utf8_lossy(&body);
        assert!(!body_text.contains("fake-gzip"));
        assert!(!body_text.contains(DEMO_SECRET));

        drop(sender);
        let _ = driver.await;
    }

    // Verify audit ledger recorded the CONNECT tunnel plus all three HTTPS requests and
    // never stored the real secret.
    let events = daemon
        .shared
        .ledger
        .list_audit_events(20)
        .expect("list audit events");
    let (connects, events): (Vec<_>, Vec<_>) =
        events.into_iter().partition(|e| e.method == "CONNECT");
    assert_eq!(connects.len(), 3, "each of the three tunnels is audited");
    for connect in &connects {
        assert_eq!(connect.action, PolicyAction::Allow);
        assert_eq!(connect.host, format!("localhost:{}", upstream.port));
    }
    assert_eq!(events.len(), 3);
    for event in &events {
        let serialized = serde_json::to_string(event).expect("serialize audit event");
        assert!(
            !serialized.contains(DEMO_SECRET),
            "audit event leaked real secret: {serialized}"
        );
        assert_eq!(event.ghost_placeholders, vec![DEMO_PLACEHOLDER.to_owned()]);
    }

    daemon.shutdown().await;
    upstream.shutdown().await;
}

#[tokio::test]
async fn https_mitm_connect_passes_through_under_default_deny_policy() {
    let policy_toml = r#"
        version = 1

        [defaults]
        unmatched_action = "deny"
        tofu_pin_unscoped_secrets = false

        [[rules]]
        id = "allow-sse-only"
        action = "allow"
        hosts = ["localhost"]
        methods = ["GET"]
        paths = ["/sse-echo"]
    "#;

    let upstream = start_https_upstream().await;
    let daemon = RunningDaemon::start(policy_toml, Arc::clone(&upstream.client_tls_config)).await;

    let (mut sender, driver) =
        connect_https_via_mitm_proxy(daemon.proxy_addr, upstream.port, &daemon.ca_cert_pem_path)
            .await;

    // Allowed inner HTTPS path succeeds even though unmatched_action = "deny".
    let allowed_req = Request::builder()
        .method(Method::GET)
        .uri("/sse-echo")
        .header(header::HOST, format!("localhost:{}", upstream.port))
        .header(header::AUTHORIZATION, format!("Bearer {DEMO_PLACEHOLDER}"))
        .body(Full::new(Bytes::new()))
        .expect("build allowed req");
    let allowed_res = sender
        .send_request(allowed_req)
        .await
        .expect("send allowed req");
    assert_eq!(allowed_res.status(), StatusCode::OK);
    let _ = allowed_res.into_body().collect().await.expect("drain body");

    // Non-allowed inner HTTPS path is denied with 403 Forbidden.
    let denied_req = Request::builder()
        .method(Method::GET)
        .uri("/forbidden")
        .header(header::HOST, format!("localhost:{}", upstream.port))
        .body(Full::new(Bytes::new()))
        .expect("build denied req");
    let denied_res = sender
        .send_request(denied_req)
        .await
        .expect("send denied req");
    assert_eq!(denied_res.status(), StatusCode::FORBIDDEN);
    let _ = denied_res.into_body().collect().await.expect("drain body");

    drop(sender);
    let _ = driver.await;

    daemon.shutdown().await;
    upstream.shutdown().await;
}

const DEFAULT_DENY_POLICY: &str = r#"
    version = 1

    [defaults]
    unmatched_action = "deny"
"#;

/// A raw TCP "upstream" that counts accepted connections, so tests can prove the proxy
/// never opened a blind tunnel to it.
struct CountingUpstream {
    addr: SocketAddr,
    accepted: Arc<std::sync::atomic::AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl CountingUpstream {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind counting upstream");
        let addr = listener.local_addr().expect("counting upstream addr");
        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = Arc::clone(&accepted);
        let task = tokio::spawn(async move {
            while let Ok((_stream, _)) = listener.accept().await {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        });
        Self {
            addr,
            accepted,
            task,
        }
    }

    fn accepted(&self) -> usize {
        self.accepted.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl Drop for CountingUpstream {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Reads until the proxy closes the tunnel (EOF or reset, bounded), returning everything
/// it sent back. A reset is expected when the proxy closes with client bytes unread.
async fn read_to_eof(tcp: &mut TcpStream) -> Vec<u8> {
    let mut out = Vec::new();
    match tokio::time::timeout(Duration::from_secs(15), tcp.read_to_end(&mut out))
        .await
        .expect("proxy must close the tunnel, not hang")
    {
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::ConnectionReset => {}
        Err(err) => panic!("unexpected tunnel read error: {err}"),
    }
    out
}

#[tokio::test]
async fn connect_tunnel_with_unknown_protocol_is_closed_and_audited() {
    let upstream = CountingUpstream::start().await;
    let (_, client_tls) = generate_localhost_tls_configs();
    let daemon = RunningDaemon::start(DEFAULT_DENY_POLICY, client_tls).await;

    let target = upstream.addr.to_string();
    let mut tcp = open_connect_tunnel(daemon.proxy_addr, &target).await;
    tcp.write_all(b"SSH-2.0-OpenSSH_9.9\r\nexfiltrated-payload")
        .await
        .expect("write non-HTTP payload");

    let echoed = read_to_eof(&mut tcp).await;
    assert!(
        echoed.is_empty(),
        "nothing may come back through a refused tunnel"
    );
    assert_eq!(upstream.accepted(), 0, "proxy must not open a blind tunnel");

    let events = daemon
        .shared
        .ledger
        .list_audit_events(20)
        .expect("list audit events");
    let denied: Vec<_> = events
        .iter()
        .filter(|e| e.method == "CONNECT" && e.action == PolicyAction::Deny)
        .collect();
    assert_eq!(
        denied.len(),
        1,
        "refused tunnel must be audited: {events:?}"
    );
    assert_eq!(denied[0].host, target);
    for event in &events {
        let serialized = serde_json::to_string(event).expect("serialize audit event");
        assert!(
            !serialized.contains("exfiltrated-payload"),
            "tunnel payload must never be logged: {serialized}"
        );
    }

    daemon.shutdown().await;
}

#[tokio::test]
async fn connect_tunnel_plaintext_post_split_across_reads_is_policy_evaluated() {
    let upstream = CountingUpstream::start().await;
    let (_, client_tls) = generate_localhost_tls_configs();
    let daemon = RunningDaemon::start(DEFAULT_DENY_POLICY, client_tls).await;

    let target = upstream.addr.to_string();
    let mut tcp = open_connect_tunnel(daemon.proxy_addr, &target).await;

    // Split the method token so the proxy's first read sees only "PO". Upstream hudsucker
    // would classify that as an unknown protocol and blindly tunnel it.
    tcp.write_all(b"PO").await.expect("write split prefix");
    tcp.flush().await.expect("flush split prefix");
    tokio::time::sleep(Duration::from_millis(100)).await;
    let rest = format!(
        "ST /exfil HTTP/1.1\r\nHost: {target}\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndata"
    );
    tcp.write_all(rest.as_bytes()).await.expect("write rest");

    let response = read_to_eof(&mut tcp).await;
    let response = String::from_utf8_lossy(&response);
    assert!(
        response.starts_with("HTTP/1.1 403"),
        "plaintext POST in a tunnel must hit policy (default deny), got: {response:?}"
    );
    assert_eq!(
        upstream.accepted(),
        0,
        "denied request must not reach upstream"
    );

    let events = daemon
        .shared
        .ledger
        .list_audit_events(20)
        .expect("list audit events");
    assert!(
        events
            .iter()
            .any(|e| e.method == "POST" && e.path == "/exfil" && e.action == PolicyAction::Deny),
        "inner POST must be audited as denied: {events:?}"
    );

    daemon.shutdown().await;
}

#[tokio::test]
async fn connect_tunnel_closed_by_client_before_sending_bytes_is_handled() {
    let upstream = CountingUpstream::start().await;
    let (_, client_tls) = generate_localhost_tls_configs();
    let daemon = RunningDaemon::start(DEFAULT_DENY_POLICY, client_tls).await;

    let tcp = open_connect_tunnel(daemon.proxy_addr, &upstream.addr.to_string()).await;
    drop(tcp);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(upstream.accepted(), 0, "empty tunnel must not be forwarded");

    daemon.shutdown().await;
}

#[tokio::test]
async fn https_client_disconnect_while_frozen_cancels_and_audits_escalation() {
    let policy_toml = r#"
        version = 1

        [[rules]]
        id = "freeze-post"
        action = "freeze"
        hosts = ["localhost"]
        methods = ["POST"]
        timeout_secs = 300
    "#;

    let upstream = start_https_upstream().await;
    let daemon = RunningDaemon::start(policy_toml, Arc::clone(&upstream.client_tls_config)).await;
    let mut events_rx = daemon.shared.coordinator.subscribe();

    let (mut sender, driver) =
        connect_https_via_mitm_proxy(daemon.proxy_addr, upstream.port, &daemon.ca_cert_pem_path)
            .await;
    let req = Request::builder()
        .method(Method::POST)
        .uri("/charge")
        .header(header::HOST, format!("localhost:{}", upstream.port))
        .header(header::AUTHORIZATION, format!("Bearer {DEMO_PLACEHOLDER}"))
        .body(Full::new(Bytes::from_static(b"amount=1")))
        .expect("build frozen req");
    let in_flight = tokio::spawn(async move { sender.send_request(req).await });

    let created = loop {
        match tokio::time::timeout(Duration::from_secs(5), events_rx.recv())
            .await
            .expect("escalation created timeout")
            .expect("event")
        {
            WsServerEvent::EscalationCreated { escalation } => break escalation,
            _ => continue,
        }
    };

    // The agent goes away (Ctrl+C, crash, its own HTTP timeout): the TLS connection closes.
    in_flight.abort();
    driver.abort();
    let _ = in_flight.await;
    let _ = driver.await;

    let row = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let events = daemon
                .shared
                .ledger
                .list_audit_events(20)
                .expect("list audit events");
            if let Some(row) = events
                .into_iter()
                .find(|e| e.escalation_id.as_deref() == Some(created.id.as_str()))
            {
                return row;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("client disconnect while frozen must be audited");
    assert_eq!(row.action, PolicyAction::Freeze);
    assert_eq!(row.escalation_status, Some(EscalationStatus::Cancelled));

    let detail = daemon
        .shared
        .ledger
        .get_escalation(&created.id)
        .expect("get escalation")
        .expect("escalation exists");
    assert_eq!(detail.status, EscalationStatus::Cancelled);
    assert_eq!(daemon.shared.coordinator.pending_count(), 0);

    daemon.shutdown().await;
    upstream.shutdown().await;
}
