use std::future::poll_fn;
use std::io::{self, Read as _, Write as _};
use std::net::SocketAddr;
use std::ops::DerefMut;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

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
use hudsucker::rustls::{
    ClientConfig, ClientConnection, ConnectionCommon, RootCertStore, ServerConfig,
    ServerConnection, SideData,
};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyperion_core::{
    AuditLedger, CapabilityTokenService, DecisionAction, DecisionRequest, DecisionResponse,
    EscalationStatus, InMemoryVault, PolicyEngine, SecretValue, SecretVault, WsServerEvent,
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
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};

const DEMO_PLACEHOLDER: &str = "HYP_GHOST_HTTPS_DEMO";
const DEMO_SECRET: &str = "sk-live-https-secret-split-42";

struct SyncAdapter<'a, 'b, T> {
    io: &'a mut T,
    cx: &'a mut Context<'b>,
}

impl<T: AsyncRead + Unpin> io::Read for SyncAdapter<'_, '_, T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut read_buf = ReadBuf::new(buf);
        match Pin::new(&mut *self.io).poll_read(self.cx, &mut read_buf) {
            Poll::Ready(Ok(())) => Ok(read_buf.filled().len()),
            Poll::Ready(Err(err)) => Err(err),
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
}

impl<T: AsyncWrite + Unpin> io::Write for SyncAdapter<'_, '_, T> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match Pin::new(&mut *self.io).poll_write(self.cx, buf) {
            Poll::Ready(res) => res,
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match Pin::new(&mut *self.io).poll_flush(self.cx) {
            Poll::Ready(res) => res,
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
}

struct TestTlsStream<T, C> {
    io: T,
    conn: C,
    shutdown_sent: bool,
}

impl<T, C, S> TestTlsStream<T, C>
where
    T: AsyncRead + AsyncWrite + Unpin,
    C: DerefMut<Target = ConnectionCommon<S>> + Unpin,
    S: SideData,
{
    fn new(io: T, conn: C) -> Self {
        Self {
            io,
            conn,
            shutdown_sent: false,
        }
    }

    async fn handshake(&mut self) -> io::Result<()> {
        poll_fn(|cx| self.poll_handshake(cx)).await
    }

    fn poll_handshake(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.conn.is_handshaking() {
            let mut progressed = false;
            while self.conn.wants_write() {
                let mut adapter = SyncAdapter {
                    io: &mut self.io,
                    cx,
                };
                match self.conn.write_tls(&mut adapter) {
                    Ok(0) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "tls write zero during handshake",
                        )));
                    }
                    Ok(_) => progressed = true,
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                    Err(err) => return Poll::Ready(Err(err)),
                }
            }

            if !self.conn.is_handshaking() {
                break;
            }

            if self.conn.wants_read() {
                let mut adapter = SyncAdapter {
                    io: &mut self.io,
                    cx,
                };
                match self.conn.read_tls(&mut adapter) {
                    Ok(0) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "unexpected EOF during tls handshake",
                        )));
                    }
                    Ok(_) => {
                        if let Err(err) = self.conn.process_new_packets() {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                err,
                            )));
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        if !progressed {
                            return Poll::Pending;
                        }
                    }
                    Err(err) => return Poll::Ready(Err(err)),
                }
            } else if !progressed {
                return Poll::Pending;
            }
        }

        while self.conn.wants_write() {
            let mut adapter = SyncAdapter {
                io: &mut self.io,
                cx,
            };
            match self.conn.write_tls(&mut adapter) {
                Ok(0) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "tls write zero flushing handshake",
                    )));
                }
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Poll::Pending,
                Err(err) => return Poll::Ready(Err(err)),
            }
        }

        Pin::new(&mut self.io).poll_flush(cx)
    }
}

impl<T, C, S> AsyncRead for TestTlsStream<T, C>
where
    T: AsyncRead + AsyncWrite + Unpin,
    C: DerefMut<Target = ConnectionCommon<S>> + Unpin,
    S: SideData,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        let this = self.get_mut();
        loop {
            match this.conn.reader().read(buf.initialize_unfilled()) {
                Ok(0) => return Poll::Ready(Ok(())),
                Ok(n) => {
                    buf.advance(n);
                    return Poll::Ready(Ok(()));
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                Err(err) => return Poll::Ready(Err(err)),
            }

            while this.conn.wants_write() {
                let mut adapter = SyncAdapter {
                    io: &mut this.io,
                    cx,
                };
                match this.conn.write_tls(&mut adapter) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                    Err(err) => return Poll::Ready(Err(err)),
                }
            }

            let mut adapter = SyncAdapter {
                io: &mut this.io,
                cx,
            };
            match this.conn.read_tls(&mut adapter) {
                Ok(0) => return Poll::Ready(Ok(())),
                Ok(_) => {
                    if let Err(err) = this.conn.process_new_packets() {
                        return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, err)));
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Poll::Pending,
                Err(err) => return Poll::Ready(Err(err)),
            }
        }
    }
}

impl<T, C, S> AsyncWrite for TestTlsStream<T, C>
where
    T: AsyncRead + AsyncWrite + Unpin,
    C: DerefMut<Target = ConnectionCommon<S>> + Unpin,
    S: SideData,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let this = self.get_mut();
        while this.conn.wants_write() {
            let mut adapter = SyncAdapter {
                io: &mut this.io,
                cx,
            };
            match this.conn.write_tls(&mut adapter) {
                Ok(0) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "tls write zero",
                    )));
                }
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Poll::Pending,
                Err(err) => return Poll::Ready(Err(err)),
            }
        }

        let written = match this.conn.writer().write(buf) {
            Ok(n) => n,
            Err(err) => return Poll::Ready(Err(err)),
        };

        while this.conn.wants_write() {
            let mut adapter = SyncAdapter {
                io: &mut this.io,
                cx,
            };
            match this.conn.write_tls(&mut adapter) {
                Ok(0) => break,
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) => return Poll::Ready(Err(err)),
            }
        }

        Poll::Ready(Ok(written))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while this.conn.wants_write() {
            let mut adapter = SyncAdapter {
                io: &mut this.io,
                cx,
            };
            match this.conn.write_tls(&mut adapter) {
                Ok(0) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "tls write zero during flush",
                    )));
                }
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Poll::Pending,
                Err(err) => return Poll::Ready(Err(err)),
            }
        }

        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.shutdown_sent {
            this.conn.send_close_notify();
            this.shutdown_sent = true;
        }

        while this.conn.wants_write() {
            let mut adapter = SyncAdapter {
                io: &mut this.io,
                cx,
            };
            match this.conn.write_tls(&mut adapter) {
                Ok(0) => break,
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Poll::Pending,
                Err(err) => return Poll::Ready(Err(err)),
            }
        }

        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

type BoxedBody = http_body_util::combinators::BoxBody<Bytes, io::Error>;

struct UpstreamServer {
    port: u16,
    client_tls_config: Arc<ClientConfig>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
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

async fn handle_upstream_request(req: Request<Incoming>) -> Result<Response<BoxedBody>, io::Error> {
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
                    tokio::spawn(async move {
                        let Ok(conn) = ServerConnection::new(cfg) else {
                            return;
                        };
                        let mut tls = TestTlsStream::new(stream, conn);
                        if tls.handshake().await.is_err() {
                            return;
                        }
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(TokioIo::new(tls), service_fn(handle_upstream_request))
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
    }
}

struct RunningDaemon {
    proxy_addr: SocketAddr,
    relay_addr: SocketAddr,
    ca_cert_pem_path: std::path::PathBuf,
    shared: Arc<ProxyShared>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<Result<(), hyperion_proxy::ProxyError>>,
    _ca_dir: tempfile::TempDir,
}

impl RunningDaemon {
    async fn start(policy_toml: &str, upstream_tls_config: Arc<ClientConfig>) -> Self {
        let ca_dir = tempdir().expect("tempdir for LocalCa");
        let ca = LocalCa::load_or_generate(ca_dir.path()).expect("generate LocalCa");
        let ca_cert_pem_path = ca.cert_pem_path().to_path_buf();

        let policy = Arc::new(PolicyEngine::from_toml(policy_toml).expect("valid policy"));
        let vault = Arc::new(InMemoryVault::new());
        vault
            .set(DEMO_PLACEHOLDER, SecretValue::new(DEMO_SECRET))
            .expect("store demo secret");
        let ledger = Arc::new(AuditLedger::open_in_memory().expect("open ledger"));
        let tokens = Arc::new(CapabilityTokenService::generate());
        let coordinator = Arc::new(EscalationCoordinator::new(Arc::clone(&ledger), tokens));
        let shared = Arc::new(ProxyShared::new(policy, vault, coordinator, ledger));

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
    let mut tcp = TcpStream::connect(proxy_addr)
        .await
        .expect("connect to proxy");
    let _ = tcp.set_nodelay(true);

    let connect_req = format!(
        "CONNECT localhost:{upstream_port} HTTP/1.1\r\nHost: localhost:{upstream_port}\r\n\r\n"
    );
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

    // Upgrade the CONNECT tunnel to TLS, trusting ONLY Hyperion's LocalCa certificate.
    let client_tls_cfg = client_tls_config_trusting_only_pem(ca_cert_pem_path);
    let server_name = ServerName::try_from("localhost".to_owned()).expect("valid SNI");
    let conn = ClientConnection::new(client_tls_cfg, server_name).expect("create client tls conn");
    let mut tls = TestTlsStream::new(tcp, conn);
    tls.handshake()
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

#[tokio::test]
async fn https_mitm_streaming_sse_freeze_relay_and_fail_closed_gzip_e2e() {
    let policy_toml = r#"
        version = 1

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

    // Verify audit ledger recorded all three HTTPS requests and never stored the real secret.
    let events = daemon
        .shared
        .ledger
        .list_audit_events(20)
        .expect("list audit events");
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
