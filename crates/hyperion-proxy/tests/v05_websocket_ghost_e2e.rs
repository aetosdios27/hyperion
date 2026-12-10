//! Real WebSocket upgrade and message forwarding through Hyperion's data plane.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::{SinkExt, StreamExt};
use http::header::{self, HeaderValue};
use http::{Request, StatusCode};
use hudsucker::rustls::crypto::aws_lc_rs;
use hudsucker::rustls::pki_types::pem::PemObject;
use hudsucker::rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName};
use hudsucker::rustls::{ClientConfig, RootCertStore, ServerConfig};
use hudsucker::tokio_tungstenite::{
    WebSocketStream, accept_hdr_async, client_async,
    tungstenite::{
        Error, Message,
        client::IntoClientRequest,
        handshake::server::{Request as UpgradeRequest, Response as UpgradeResponse},
        protocol::frame::{
            Frame,
            coding::{CloseCode, Data, OpCode},
        },
    },
};
use hyperion_core::{
    AuditEvent, AuditLedger, CapabilityTokenService, DecisionAction, DecisionRequest,
    EscalationStatus, InMemoryVault, PolicyAction, PolicyEngine, SecretValue, SecretVault,
    WsServerEvent,
};
use hyperion_proxy::{
    DEFAULT_CA_CACHE_SIZE, EscalationCoordinator, HyperionProxyHandler, LocalCa, ProxyError,
    ProxyShared, start_proxy_with_tls_config,
};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector, client::TlsStream};

const GHOST: &str = "HYP_GHOST_OPENAI_API_KEY";
const SECRET: &str = "sk-test-websocket-secret-91";
const REDACTED: &str = "[REDACTED:HYP_GHOST_OPENAI_API_KEY]";
const PROTOCOL: &str = "hyperion-test";
const TIMEOUT: Duration = Duration::from_secs(5);
const POLICY: &str = r#"
    version = 1

    [secrets.HYP_GHOST_OPENAI_API_KEY]
    hosts = ["localhost"]

    [[rules]]
    id = "deny-ws"
    action = "deny"
    hosts = ["localhost"]
    methods = ["GET"]
    paths = ["/deny"]

    [[rules]]
    id = "freeze-ws"
    action = "freeze"
    hosts = ["localhost"]
    methods = ["GET"]
    paths = ["/freeze"]
    timeout_secs = 15
"#;

type UpgradeResult<S> = Result<
    (
        WebSocketStream<S>,
        hudsucker::tokio_tungstenite::tungstenite::handshake::client::Response,
    ),
    Error,
>;

struct TestProxy {
    addr: SocketAddr,
    tls: Arc<ClientConfig>,
    ledger: Arc<AuditLedger>,
    coordinator: Arc<EscalationCoordinator>,
    shutdown: oneshot::Sender<()>,
    task: JoinHandle<Result<(), ProxyError>>,
}

impl TestProxy {
    async fn start(policy: &str, upstream_tls: Option<Arc<ClientConfig>>) -> Self {
        let dir = tempfile::tempdir().expect("CA tempdir");
        let ca = LocalCa::load_or_generate(dir.path()).expect("proxy CA");
        let cert = CertificateDer::from_pem_file(ca.cert_pem_path()).expect("proxy certificate");
        let tls = client_tls(cert);
        let policy = Arc::new(PolicyEngine::from_toml(policy).expect("policy"));
        let vault = Arc::new(InMemoryVault::new());
        vault
            .set(GHOST, SecretValue::new(SECRET))
            .expect("store secret");
        let ledger = Arc::new(AuditLedger::open_in_memory().expect("SQLite ledger"));
        let coordinator = Arc::new(EscalationCoordinator::new(
            Arc::clone(&ledger),
            Arc::new(CapabilityTokenService::generate()),
        ));
        let shared = Arc::new(ProxyShared::new(
            policy,
            vault,
            Arc::clone(&coordinator),
            Arc::clone(&ledger),
        ));
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("proxy listener");
        let addr = listener.local_addr().expect("proxy address");
        let (shutdown, stopped) = oneshot::channel();
        let task = tokio::spawn(async move {
            start_proxy_with_tls_config(
                listener,
                &ca,
                DEFAULT_CA_CACHE_SIZE,
                HyperionProxyHandler::new(shared),
                upstream_tls,
                async move {
                    let _ = stopped.await;
                },
            )
            .await
        });
        Self {
            addr,
            tls,
            ledger,
            coordinator,
            shutdown,
            task,
        }
    }

    async fn open_tunnel(&self, authority: &str) -> TcpStream {
        let mut tcp = TcpStream::connect(self.addr)
            .await
            .expect("connect to proxy");
        let connect = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
        tcp.write_all(connect.as_bytes())
            .await
            .expect("write CONNECT");
        let mut response = Vec::new();
        while !response.ends_with(b"\r\n\r\n") {
            assert!(response.len() < 8192, "CONNECT response too large");
            response.push(tcp.read_u8().await.expect("read CONNECT response"));
        }
        assert!(response.starts_with(b"HTTP/1.1 200 "));
        tcp
    }

    async fn wss(&self, host: &str, port: u16, path: &str) -> UpgradeResult<TlsStream<TcpStream>> {
        timeout(TIMEOUT, async {
            let authority = format!("{host}:{port}");
            let tcp = self.open_tunnel(&authority).await;
            let name = ServerName::try_from(host.to_owned()).expect("TLS name");
            let tls = TlsConnector::from(Arc::clone(&self.tls))
                .connect(name, tcp)
                .await
                .expect("TLS to Hyperion");
            client_async(upgrade_request(&format!("wss://{authority}{path}")), tls).await
        })
        .await
        .expect("wss handshake timed out")
    }

    async fn raw_upgrade_status(&self, authority: &str, path: &str, headers: &str) -> String {
        timeout(TIMEOUT, async {
            let mut tcp = self.open_tunnel(authority).await;
            let request = format!(
                "GET {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n{headers}\r\n"
            );
            tcp.write_all(request.as_bytes())
                .await
                .expect("write handshake");
            let mut status = String::new();
            BufReader::new(tcp)
                .read_line(&mut status)
                .await
                .expect("read status");
            status
        })
        .await
        .expect("handshake timed out")
    }

    fn upgrade_event(&self, path: &str) -> AuditEvent {
        let events = self.ledger.list_audit_events(20).expect("audit events");
        let json = serde_json::to_string(&events).expect("serialize audit");
        assert!(!json.contains(SECRET), "audit contains real credential");
        let mut upgrades = events
            .into_iter()
            .filter(|e| e.method == "GET" && e.path == path);
        let event = upgrades.next().expect("WebSocket audit event");
        assert!(upgrades.next().is_none(), "duplicate WebSocket audit");
        event
    }

    async fn stop(self) {
        self.shutdown.send(()).expect("send shutdown");
        timeout(TIMEOUT, self.task)
            .await
            .expect("proxy shutdown timed out")
            .expect("proxy task panicked")
            .expect("proxy exited with error");
    }
}

fn provider() -> Arc<hudsucker::rustls::crypto::CryptoProvider> {
    Arc::new(aws_lc_rs::default_provider())
}

fn client_tls(cert: CertificateDer<'static>) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(cert).expect("trust certificate");
    Arc::new(
        ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

async fn tls_upstream() -> (TcpListener, TlsAcceptor, Arc<ClientConfig>) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])
        .expect("upstream TLS certificate");
    let der = cert.cert.der().clone();
    let server = ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![der.clone()],
            PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
        )
        .expect("upstream TLS configuration");
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("upstream listener");
    (
        listener,
        TlsAcceptor::from(Arc::new(server)),
        client_tls(der),
    )
}

fn upgrade_request(uri: &str) -> Request<()> {
    let mut req = uri.into_client_request().expect("upgrade request");
    let headers = req.headers_mut();
    headers.insert(
        header::AUTHORIZATION,
        format!("Bearer {GHOST}").parse().expect("Bearer header"),
    );
    headers.insert("api-key", HeaderValue::from_static(GHOST));
    headers.insert("x-api-key", HeaderValue::from_static(GHOST));
    headers.insert(
        "sec-websocket-protocol",
        HeaderValue::from_static("hyperion-test, HYP_GHOST_OPENAI_API_KEY"),
    );
    headers.insert(
        "sec-websocket-key",
        HeaderValue::from_static("dGhlIHNhbXBsZSBub25jZQ=="),
    );
    headers.insert(
        "sec-websocket-extensions",
        HeaderValue::from_static("permessage-deflate"),
    );
    headers.insert(
        header::CONNECTION,
        HeaderValue::from_static("keep-alive, Upgrade"),
    );
    req
}

#[allow(
    clippy::result_large_err,
    reason = "Tungstenite specifies the callback error type"
)]
async fn accept_upgrade<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    expected: &'static str,
) -> WebSocketStream<S> {
    accept_hdr_async(
        stream,
        move |req: &UpgradeRequest, mut res: UpgradeResponse| {
            assert_eq!(
                req.headers()[header::AUTHORIZATION],
                format!("Bearer {expected}")
            );
            assert_eq!(req.headers()["api-key"], expected);
            assert_eq!(req.headers()["x-api-key"], expected);
            assert_eq!(req.uri().query().expect("query"), format!("key={expected}"));
            assert_eq!(req.headers()[header::UPGRADE], "websocket");
            assert_eq!(req.headers()[header::CONNECTION], "Upgrade");
            assert_eq!(req.headers()["sec-websocket-version"], "13");
            assert!(!req.headers().contains_key("sec-websocket-extensions"));
            assert_eq!(
                req.headers()["sec-websocket-key"],
                "dGhlIHNhbXBsZSBub25jZQ=="
            );
            assert_eq!(
                req.headers()["sec-websocket-protocol"],
                "hyperion-test, HYP_GHOST_OPENAI_API_KEY"
            );
            res.headers_mut()
                .insert("sec-websocket-protocol", HeaderValue::from_static(PROTOCOL));
            Ok(res)
        },
    )
    .await
    .expect("upstream WebSocket handshake")
}

async fn next_message<S: AsyncRead + AsyncWrite + Unpin>(
    socket: &mut WebSocketStream<S>,
) -> Message {
    timeout(TIMEOUT, socket.next())
        .await
        .expect("message timed out")
        .expect("socket ended")
        .expect("WebSocket message")
}

#[tokio::test]
async fn wss_swaps_pinned_headers_and_query_and_scrubs_downstream_messages() {
    let (upstream, acceptor, tls) = tls_upstream().await;
    let port = upstream.local_addr().expect("upstream address").port();
    let proxy = TestProxy::start(POLICY, Some(tls)).await;

    let upstream_task = tokio::spawn(async move {
        let (tcp, _) = upstream.accept().await.expect("accept upstream");
        let tls = acceptor.accept(tcp).await.expect("upstream TLS");
        let mut ws = accept_upgrade(tls, SECRET).await;
        assert_eq!(next_message(&mut ws).await, Message::text("hello upstream"));
        assert_eq!(
            next_message(&mut ws).await,
            Message::binary(&[1u8, 2, 3][..])
        );
        let (first, rest) = SECRET.split_at(SECRET.len() / 2);
        let first_frame = Frame::message(format!("echo {first}"), OpCode::Data(Data::Text), false);
        let final_frame = Frame::message(rest, OpCode::Data(Data::Continue), true);
        ws.send(Message::Frame(first_frame))
            .await
            .expect("start fragmented echo");
        ws.send(Message::Frame(final_frame))
            .await
            .expect("finish fragmented echo");
        let binary = [b"\xff".as_slice(), SECRET.as_bytes(), b"\x00"].concat();
        ws.send(Message::binary(binary)).await.expect("binary echo");
        ws.send(Message::text("hello downstream"))
            .await
            .expect("server greeting");
        assert_eq!(next_message(&mut ws).await, Message::text("received"));
    });
    let path = format!("/realtime?key={GHOST}");
    let (mut ws, response) = proxy.wss("localhost", port, &path).await.expect("wss");

    assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
    assert_eq!(response.headers()["sec-websocket-protocol"], PROTOCOL);
    ws.send(Message::text("hello upstream"))
        .await
        .expect("client text");
    ws.send(Message::binary(&[1u8, 2, 3][..]))
        .await
        .expect("client binary");
    assert_eq!(
        next_message(&mut ws).await,
        Message::text(format!("echo {REDACTED}"))
    );
    let binary = [b"\xff".as_slice(), REDACTED.as_bytes(), b"\x00"].concat();
    assert_eq!(next_message(&mut ws).await, Message::binary(binary));
    assert_eq!(
        next_message(&mut ws).await,
        Message::text("hello downstream")
    );
    ws.send(Message::text("received"))
        .await
        .expect("ack upstream");

    let event = proxy.upgrade_event("/realtime?key=[REDACTED]");
    assert_eq!(event.status_code, Some(101));
    assert_eq!(event.action, PolicyAction::Allow);
    assert_eq!(event.ghost_placeholders, [GHOST]);
    assert_eq!(event.error, None);
    timeout(TIMEOUT, upstream_task)
        .await
        .expect("upstream timed out")
        .expect("upstream task");
    drop(ws);
    proxy.stop().await;
}

#[tokio::test]
async fn wss_at_unpinned_host_forwards_only_literals() {
    let (upstream, acceptor, tls) = tls_upstream().await;
    let port = upstream.local_addr().expect("upstream address").port();
    let policy = r#"
        version = 1

        [secrets.HYP_GHOST_OPENAI_API_KEY]
        hosts = ["api.openai.com"]
    "#;
    let proxy = TestProxy::start(policy, Some(tls)).await;
    let upstream_task = tokio::spawn(async move {
        let (tcp, _) = upstream.accept().await.expect("accept upstream");
        let tls = acceptor.accept(tcp).await.expect("upstream TLS");
        let mut ws = accept_upgrade(tls, GHOST).await;
        ws.send(Message::text(GHOST)).await.expect("echo literal");
        assert_eq!(next_message(&mut ws).await, Message::text("received"));
    });

    let path = format!("/realtime?key={GHOST}");
    let (mut ws, _) = proxy.wss("localhost", port, &path).await.expect("wss");
    assert_eq!(next_message(&mut ws).await, Message::text(GHOST));
    ws.send(Message::text("received"))
        .await
        .expect("ack upstream");
    let event = proxy.upgrade_event("/realtime?key=[REDACTED]");
    assert_eq!(event.status_code, Some(101));
    assert!(event.ghost_placeholders.is_empty());
    timeout(TIMEOUT, upstream_task)
        .await
        .expect("upstream timed out")
        .expect("upstream task");
    drop(ws);
    proxy.stop().await;
}

#[tokio::test]
async fn ws_over_plain_http_connect_uses_ghost_substitution() {
    let upstream = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("upstream listener");
    let port = upstream.local_addr().expect("upstream address").port();
    let proxy = TestProxy::start(POLICY, None).await;
    let upstream_task = tokio::spawn(async move {
        let (tcp, _) = upstream.accept().await.expect("accept upstream");
        let mut ws = accept_upgrade(tcp, SECRET).await;
        ws.send(Message::text(SECRET)).await.expect("echo secret");
        assert_eq!(next_message(&mut ws).await, Message::text("received"));
    });

    let path = format!("/realtime?key={GHOST}");
    let authority = format!("localhost:{port}");
    let (mut ws, _) = timeout(TIMEOUT, async {
        let tcp = proxy.open_tunnel(&authority).await;
        client_async(upgrade_request(&format!("ws://{authority}{path}")), tcp).await
    })
    .await
    .expect("ws timed out")
    .expect("ws handshake");
    assert_eq!(next_message(&mut ws).await, Message::text(REDACTED));
    ws.send(Message::text("received"))
        .await
        .expect("ack upstream");
    assert_eq!(
        proxy
            .upgrade_event("/realtime?key=[REDACTED]")
            .ghost_placeholders,
        [GHOST]
    );
    timeout(TIMEOUT, upstream_task)
        .await
        .expect("upstream timed out")
        .expect("upstream task");
    drop(ws);
    proxy.stop().await;
}

#[tokio::test]
#[allow(
    clippy::result_large_err,
    reason = "Tungstenite specifies the callback error type"
)]
async fn websocket_strips_hop_headers_before_ghost_substitution_and_forwarding() {
    let policy = format!("{POLICY}\n[secrets.HYP_GHOST_LOCAL_ONLY]\nhosts = [\"localhost\"]\n");
    let proxy = TestProxy::start(&policy, None).await;
    let upstream = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("upstream listener");
    let authority = format!("localhost:{}", upstream.local_addr().unwrap().port());
    let upstream_task = tokio::spawn(async move {
        let (tcp, _) = upstream.accept().await.expect("accept upstream");
        accept_hdr_async(tcp, |req: &UpgradeRequest, res: UpgradeResponse| {
            for name in [
                "x-local-hop",
                "x-second-hop",
                "proxy-connection",
                "keep-alive",
                "te",
                "trailer",
                "transfer-encoding",
                "proxy-authorization",
            ] {
                assert!(!req.headers().contains_key(name), "forwarded {name}");
            }
            assert_eq!(req.headers().get_all(header::CONNECTION).iter().count(), 1);
            assert_eq!(req.headers()[header::CONNECTION], "Upgrade");
            assert_eq!(req.headers()[header::UPGRADE], "websocket");
            assert_eq!(req.headers()["sec-websocket-version"], "13");
            assert_eq!(
                req.headers()[header::AUTHORIZATION],
                format!("Bearer {SECRET}")
            );
            Ok(res)
        })
        .await
        .expect("upstream WebSocket handshake")
    });

    let mut headers = format!(
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nAuthorization: Bearer {GHOST}\r\n\
         Connection: Upgrade, X-Local-Hop\r\nConnection: x-SECOND-hop , Sec-WebSocket-Version\r\n"
    );
    for name in [
        "x-local-hop",
        "x-second-hop",
        "proxy-connection",
        "keep-alive",
        "te",
        "trailer",
        "proxy-authorization",
    ] {
        // This host-pinned placeholder has no vault entry and would fail substitution.
        headers.push_str(&format!("{name}: HYP_GHOST_LOCAL_ONLY\r\n"));
    }
    let status = proxy
        .raw_upgrade_status(&authority, "/hop-headers", &headers)
        .await;
    assert!(
        status.starts_with("HTTP/1.1 101 "),
        "unexpected response {status:?}"
    );
    timeout(TIMEOUT, upstream_task)
        .await
        .expect("upstream timed out")
        .expect("upstream task");
    assert_eq!(
        proxy.upgrade_event("/hop-headers").ghost_placeholders,
        [GHOST]
    );
    proxy.stop().await;
}

async fn assert_size_close(socket: &mut WebSocketStream<TcpStream>) {
    match next_message(socket).await {
        Message::Close(Some(frame)) => assert_eq!(frame.code, CloseCode::Size),
        message => panic!("expected close code 1009, received {message:?}"),
    }
    timeout(TIMEOUT, socket.flush())
        .await
        .expect("close reply timed out")
        .expect("flush close reply");
}

#[tokio::test]
async fn websocket_size_limits_close_both_legs() {
    let policy = format!(
        "{POLICY}\n[defaults]\nmax_request_body_bytes = 16\nmax_response_body_bytes = 32\n"
    );
    let proxy = TestProxy::start(&policy, None).await;
    let upstream = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("upstream listener");
    let authority = format!("localhost:{}", upstream.local_addr().unwrap().port());
    let cases = [
        (true, vec![Message::text("x".repeat(17))]),
        (
            true,
            vec![
                Message::Frame(Frame::message(
                    "x".repeat(9),
                    OpCode::Data(Data::Text),
                    false,
                )),
                Message::Frame(Frame::message(
                    "x".repeat(8),
                    OpCode::Data(Data::Continue),
                    true,
                )),
            ],
        ),
        (false, vec![Message::binary(vec![0; 33])]),
        (false, vec![Message::text(SECRET)]),
    ];
    for (from_client, messages) in cases {
        let (mut client, mut server) = timeout(TIMEOUT, async {
            let (client, server) = tokio::join!(
                async {
                    let tcp = proxy.open_tunnel(&authority).await;
                    let req = upgrade_request(&format!("ws://{authority}/limits?key={GHOST}"));
                    client_async(req, tcp).await.expect("client handshake").0
                },
                async {
                    let (tcp, _) = upstream.accept().await.expect("accept upstream");
                    accept_upgrade(tcp, SECRET).await
                }
            );
            (client, server)
        })
        .await
        .expect("handshake timed out");

        // Each direction can send its full configured allowance.
        let request = Message::text("x".repeat(16));
        client
            .send(request.clone())
            .await
            .expect("send request at limit");
        assert_eq!(next_message(&mut server).await, request);
        let response = Message::text("x".repeat(32));
        server
            .send(response.clone())
            .await
            .expect("send response at limit");
        assert_eq!(next_message(&mut client).await, response);

        let sender = if from_client {
            &mut client
        } else {
            &mut server
        };
        for message in messages {
            sender
                .send(message)
                .await
                .expect("send overflow test message");
        }
        tokio::join!(
            assert_size_close(&mut client),
            assert_size_close(&mut server)
        );
    }
    proxy.stop().await;
}

async fn assert_no_upstream_connection(listener: &TcpListener) {
    assert!(
        timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err(),
        "proxy attempted to connect upstream"
    );
}

#[tokio::test]
async fn websocket_rejects_invalid_keys_before_connecting_upstream() {
    let upstream = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("upstream listener");
    let authority = format!("localhost:{}", upstream.local_addr().unwrap().port());
    let proxy = TestProxy::start(POLICY, None).await;
    for key_headers in [
        "",
        "Sec-WebSocket-Key: not-base64!!!!!!!!!!!!!!\r\n",
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZSEh\r\n",
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
    ] {
        let status = proxy
            .raw_upgrade_status(&authority, "/invalid-key", key_headers)
            .await;
        assert!(
            status.starts_with("HTTP/1.1 400 "),
            "unexpected response {status:?}"
        );
        assert_no_upstream_connection(&upstream).await;
    }
    proxy.stop().await;
}

fn assert_upgrade_error<S>(result: UpgradeResult<S>, status: StatusCode) {
    match result {
        Err(Error::Http(res)) => {
            assert_eq!(res.status(), status);
            assert!(
                !String::from_utf8_lossy(res.body().as_deref().unwrap_or_default())
                    .contains(SECRET)
            );
        }
        Err(error) => panic!("expected HTTP {status} from handshake, got {error}"),
        Ok(_) => panic!("expected HTTP {status} from handshake, received 101"),
    }
}

#[tokio::test]
async fn policy_denies_or_freezes_wss_before_connecting_to_upstream() {
    let (upstream, _acceptor, tls) = tls_upstream().await;
    let port = upstream.local_addr().expect("upstream address").port();
    let proxy = Arc::new(TestProxy::start(POLICY, Some(tls)).await);

    assert_upgrade_error(
        proxy.wss("localhost", port, "/deny").await,
        StatusCode::FORBIDDEN,
    );
    assert_no_upstream_connection(&upstream).await;
    let event = proxy.upgrade_event("/deny");
    assert_eq!(event.action, PolicyAction::Deny);
    assert_eq!(event.rule_id.as_deref(), Some("deny-ws"));
    assert_eq!(event.ghost_placeholders, [GHOST]);

    let mut events = proxy.coordinator.subscribe();
    let client = Arc::clone(&proxy);
    let pending = tokio::spawn(async move { client.wss("localhost", port, "/freeze").await });
    let escalation = timeout(TIMEOUT, async {
        loop {
            if let WsServerEvent::EscalationCreated { escalation } =
                events.recv().await.expect("event")
            {
                break escalation;
            }
        }
    })
    .await
    .expect("escalation timed out");
    assert!(!pending.is_finished(), "frozen handshake already completed");
    assert_no_upstream_connection(&upstream).await;

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time");
    proxy
        .coordinator
        .decide_as_operator(
            &escalation.id,
            DecisionRequest {
                action: DecisionAction::Deny,
                edited_headers: None,
                edited_body: None,
                reason: None,
                remember_session: false,
            },
            now.as_millis() as u64,
        )
        .await
        .expect("deny escalation");
    assert_upgrade_error(
        pending.await.expect("frozen client task"),
        StatusCode::FORBIDDEN,
    );
    assert_no_upstream_connection(&upstream).await;
    let event = proxy.upgrade_event("/freeze");
    assert_eq!(event.action, PolicyAction::Freeze);
    assert_eq!(event.rule_id.as_deref(), Some("freeze-ws"));
    assert_eq!(event.escalation_id.as_deref(), Some(escalation.id.as_str()));
    assert_eq!(event.escalation_status, Some(EscalationStatus::Denied));
    assert_eq!(event.ghost_placeholders, [GHOST]);
    Arc::into_inner(proxy)
        .expect("client released proxy")
        .stop()
        .await;
}

async fn read_handshake_head<S: AsyncRead + Unpin>(reader: &mut BufReader<S>) -> String {
    let mut head = String::new();
    loop {
        assert!(
            reader
                .read_line(&mut head)
                .await
                .expect("read handshake head")
                > 0
        );
        if head.ends_with("\r\n\r\n") {
            return head;
        }
    }
}

async fn rejected_websocket_response(proxy: &TestProxy, port: u16, path: &str) -> (String, String) {
    timeout(TIMEOUT, async {
        let authority = format!("localhost:{port}");
        let tcp = proxy.open_tunnel(&authority).await;
        let name = ServerName::try_from("localhost").expect("TLS name");
        let mut tls = TlsConnector::from(Arc::clone(&proxy.tls))
            .connect(name, tcp)
            .await
            .expect("TLS to Hyperion");
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: Upgrade, close\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nAuthorization: Bearer {GHOST}\r\n\r\n"
        );
        tls.write_all(request.as_bytes()).await.expect("write handshake");
        let mut reader = BufReader::new(tls);
        let head = read_handshake_head(&mut reader).await;
        let length = head.lines().find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().expect("length"))
        }).expect("content-length");
        let mut body = vec![0; length];
        reader.read_exact(&mut body).await.expect("complete rejection body");
        (head, String::from_utf8(body).expect("text rejection body"))
    }).await.expect("rejection response timed out")
}

#[tokio::test]
async fn upstream_websocket_rejection_forwards_status_and_scrubs_the_complete_chunked_body() {
    let (upstream, acceptor, tls) = tls_upstream().await;
    let port = upstream.local_addr().expect("upstream address").port();
    let proxy = TestProxy::start(POLICY, Some(tls)).await;
    let upstream_task = tokio::spawn(async move {
        let (tcp, _) = upstream.accept().await.expect("accept upstream");
        let tls = acceptor.accept(tcp).await.expect("upstream TLS");
        let mut io = BufReader::new(tls);
        let request = read_handshake_head(&mut io).await.to_ascii_lowercase();
        assert!(request.contains(&format!("authorization: bearer {SECRET}")));
        assert!(request.contains("accept-encoding: identity"));
        let head = format!(
            "HTTP/1.1 401 Unauthorized\r\nTransfer-Encoding: chunked\r\nContent-Type: text/event-stream\r\nx-echo: {SECRET}\r\n\r\n"
        );
        io.write_all(head.as_bytes()).await.expect("write headers");
        for part in [
            "Incorrect API key: sk-",
            "test-websocket-secret-91; masked: sk-test-****91",
        ] {
            tokio::time::sleep(Duration::from_millis(25)).await;
            let chunk = format!("{:x}\r\n{part}\r\n", part.len());
            io.write_all(chunk.as_bytes()).await.expect("write chunk");
        }
        io.write_all(b"0\r\nx-trailer: sk-test-websocket-secret-91\r\n\r\n")
            .await
            .expect("write trailer");
    });

    let (head, body) = rejected_websocket_response(&proxy, port, "/unauthorized").await;
    assert!(head.starts_with("HTTP/1.1 401 "), "{head}");
    assert!(
        head.to_ascii_lowercase()
            .contains(&format!("x-echo: {}", REDACTED.to_ascii_lowercase()))
    );
    assert!(!head.contains(SECRET));
    assert_eq!(
        body,
        format!("Incorrect API key: {REDACTED}; masked: {REDACTED}")
    );
    let event = proxy.upgrade_event("/unauthorized");
    assert_eq!(event.status_code, Some(401));
    assert_eq!(event.ghost_placeholders, [GHOST]);
    timeout(TIMEOUT, upstream_task)
        .await
        .expect("upstream timed out")
        .expect("upstream task");
    proxy.stop().await;
}

#[tokio::test]
async fn upstream_websocket_rejection_fails_closed_on_overflow_truncation_and_encoding_errors() {
    let (upstream, acceptor, tls) = tls_upstream().await;
    let port = upstream.local_addr().expect("upstream address").port();
    let policy = format!("{POLICY}\n[defaults]\nmax_response_body_bytes = 64");
    let proxy = TestProxy::start(&policy, Some(tls)).await;

    let cases = [
        ("/oversize", "Content-Length: 65", SECRET.repeat(5)),
        ("/truncated", "Content-Length: 63", SECRET.to_owned()),
        (
            "/encoded",
            "Content-Encoding: br\r\nContent-Length: 27",
            SECRET.to_owned(),
        ),
        (
            "/corrupt-gzip",
            "Content-Encoding: gzip\r\nContent-Length: 27",
            SECRET.to_owned(),
        ),
        (
            "/transfer-encoded",
            "Transfer-Encoding: gzip, chunked",
            format!("1b\r\n{SECRET}\r\n0\r\n\r\n"),
        ),
        ("/expanded", "Content-Length: 54", SECRET.repeat(2)),
    ];
    for (path, headers, body) in cases {
        let server = async {
            let (tcp, _) = upstream.accept().await.expect("accept upstream");
            let tls = acceptor.accept(tcp).await.expect("upstream TLS");
            let mut io = BufReader::new(tls);
            read_handshake_head(&mut io).await;
            let response = format!(
                "HTTP/1.1 401 Unauthorized\r\n{headers}\r\nConnection: close\r\n\r\n{body}"
            );
            let _ = io.write_all(response.as_bytes()).await;
            let _ = io.shutdown().await;
        };

        let ((), (head, body)) =
            tokio::join!(server, rejected_websocket_response(&proxy, port, path));
        assert!(head.starts_with("HTTP/1.1 502 "), "{path}: {head}");
        assert!(!body.contains(SECRET), "{path} leaked the secret");
        let event = proxy.upgrade_event(path);
        assert_eq!(event.status_code, Some(502));
        assert_eq!(event.ghost_placeholders, [GHOST]);
    }
    proxy.stop().await;
}
