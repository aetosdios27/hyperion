#![forbid(unsafe_code)]

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::Bytes;
use hmac::{Hmac, Mac};
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hudsucker::hyper_util::rt::TokioIo;
use hudsucker::rustls::crypto::aws_lc_rs;
use hudsucker::rustls::pki_types::pem::PemObject;
use hudsucker::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use hudsucker::rustls::{ClientConfig, RootCertStore, ServerConfig};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyperion_core::pg_sql::{
    PgFrontendFrame, PgStartupPacket, build_ready_for_query, build_startup_message,
    parse_frontend_frame, parse_startup_packet,
};
use hyperion_core::{
    AuditLedger, CapabilityTokenService, DecisionAction, DecisionRequest, InMemoryVault,
    PolicyEngine, SecretValue, SecretVault, WsServerEvent,
};
use hyperion_proxy::{
    DEFAULT_CA_CACHE_SIZE, DaemonConfig, EscalationCoordinator, HyperionDaemon, LocalCa,
    PgProxyConfig, ProxyShared, start_pg_proxy,
};
use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, KeyPair,
    KeyUsagePurpose, SanType, string::Ia5String,
};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch};
use tokio_rustls::{TlsAcceptor, TlsConnector};

type BoxedBody = http_body_util::combinators::BoxBody<Bytes, io::Error>;
type HmacSha256 = Hmac<Sha256>;

// ---------------------------------------------------------------------------
// Test 1: SNI-selective splice vs MITM
// ---------------------------------------------------------------------------

struct TlsUpstream {
    port: u16,
    client_tls_config: Arc<ClientConfig>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

impl TlsUpstream {
    async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = tokio::time::timeout(Duration::from_secs(2), self.task).await;
    }
}

fn generate_sni_test_tls_configs() -> (Arc<ServerConfig>, Arc<ClientConfig>) {
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "pinned.example.test");
    params.distinguished_name = dn;
    params.subject_alt_names = vec![
        SanType::DnsName(Ia5String::try_from("pinned.example.test").expect("valid DNS name")),
        SanType::DnsName(Ia5String::try_from("localhost").expect("valid DNS name")),
        SanType::DnsName(Ia5String::try_from("api.stripe.com").expect("valid DNS name")),
        SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    ];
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

async fn handle_sni_upstream_req(req: Request<Incoming>) -> Result<Response<BoxedBody>, io::Error> {
    let payload = match (req.method(), req.uri().path()) {
        (&Method::GET, "/ping") => Bytes::from_static(b"pong-from-pinned-upstream"),
        _ => Bytes::from_static(b"ok"),
    };
    let res = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/plain")
        .header(header::CONTENT_LENGTH, payload.len().to_string())
        .body(Full::new(payload).map_err(|never| match never {}).boxed())
        .expect("build upstream response");
    Ok(res)
}

async fn start_tls_upstream() -> TlsUpstream {
    let (server_config, client_tls_config) = generate_sni_test_tls_configs();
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
                        let Ok(tls) = TlsAcceptor::from(cfg).accept(stream).await else {
                            return;
                        };
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(TokioIo::new(tls), service_fn(handle_sni_upstream_req))
                            .await;
                    });
                }
            }
        }
    });

    TlsUpstream {
        port,
        client_tls_config,
        shutdown_tx: Some(shutdown_tx),
        task,
    }
}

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

#[tokio::test]
async fn sni_selective_splice_bypasses_mitm_for_unmatched_cert_pinned_host_and_mitms_matched_host()
{
    let upstream = start_tls_upstream().await;
    let ca_dir = tempdir().expect("tempdir for LocalCa");
    let ca = LocalCa::load_or_generate(ca_dir.path()).expect("generate LocalCa");
    let ca_cert_pem_path = ca.cert_pem_path().to_path_buf();

    let policy_toml = r#"
version = 1

[defaults]
unmatched_action = "allow"
splice_unmatched_tls = true
"#;
    let policy = Arc::new(PolicyEngine::from_toml(policy_toml).expect("valid policy"));
    let vault = Arc::new(InMemoryVault::new());
    vault
        .set(
            "HYP_GHOST_STRIPE_API_KEY",
            SecretValue::new("sk_live_v03_sni_test_secret"),
        )
        .expect("store stripe secret");
    let ledger = Arc::new(AuditLedger::open_in_memory().expect("open ledger"));
    let audit_ledger = Arc::clone(&ledger);
    let tokens = Arc::new(CapabilityTokenService::generate());
    let coordinator = Arc::new(EscalationCoordinator::new(Arc::clone(&ledger), tokens));
    let shared = Arc::new(ProxyShared::new(policy, vault, coordinator, ledger));

    let proxy_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind proxy listener");
    let control_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind control listener");
    let proxy_addr = proxy_listener.local_addr().expect("proxy addr");
    let control_addr = control_listener.local_addr().expect("control addr");

    let daemon = HyperionDaemon::new(
        ca,
        Arc::clone(&shared),
        DaemonConfig {
            proxy_addr,
            control_addr,
            relay_addr: None,
            ca_cache_size: DEFAULT_CA_CACHE_SIZE,
        },
        None,
    )
    .with_upstream_tls_config(Arc::clone(&upstream.client_tls_config));

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let daemon_task = tokio::spawn(async move {
        daemon
            .run_with_listeners(proxy_listener, control_listener, None, async move {
                let _ = shutdown_rx.await;
            })
            .await
    });

    let connect_target = format!("127.0.0.1:{}", upstream.port);

    // Case A0 (SNI disagrees with the CONNECT authority -> closed, neither MITM nor splice):
    // the dial goes to the CONNECT authority, so honouring an unrelated SNI would let a client
    // reach one host while every host-based check looked at another. Even a client that trusts
    // Hyperion's LocalCa must fail, and the refusal is audited.
    for trust in [
        Arc::clone(&upstream.client_tls_config),
        client_tls_config_trusting_only_pem(&ca_cert_pem_path),
    ] {
        let tcp = open_connect_tunnel(proxy_addr, &connect_target).await;
        let server_name =
            ServerName::try_from("pinned.example.test".to_owned()).expect("valid SNI");
        let res = TlsConnector::from(trust).connect(server_name, tcp).await;
        assert!(
            res.is_err(),
            "authority/SNI mismatch must be closed, never intercepted or spliced"
        );
    }
    let mismatch_rows = audit_ledger
        .list_audit_events(100)
        .expect("list audit")
        .into_iter()
        .filter(|e| {
            e.rule_id.as_deref() == Some(hyperion_proxy::proxy::SNI_MISMATCH_RULE_ID)
                && e.action == hyperion_core::PolicyAction::Deny
                && e.host == "127.0.0.1"
        })
        .count();
    assert_eq!(mismatch_rows, 2, "each refused mismatch is audited");

    // Case A (Unmatched SNI that agrees with the CONNECT authority -> Raw Splice):
    // Client trusts ONLY the upstream server's self-signed cert (NOT Hyperion's LocalCa).
    // If Hyperion attempted MITM, this TLS handshake would fail certificate verification.
    {
        let tcp = open_connect_tunnel(proxy_addr, &format!("localhost:{}", upstream.port)).await;
        let server_name = ServerName::try_from("localhost".to_owned()).expect("valid SNI");
        let tls = TlsConnector::from(Arc::clone(&upstream.client_tls_config))
            .connect(server_name, tcp)
            .await
            .expect("unmatched SNI must be spliced raw and verify against upstream cert");

        let (mut sender, conn_driver) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .expect("HTTP/1.1 handshake over spliced TLS");
        let driver_task = tokio::spawn(async move {
            let _ = conn_driver.await;
        });

        let req = Request::builder()
            .method(Method::GET)
            .uri("/ping")
            .header(header::HOST, "pinned.example.test")
            .body(Full::new(Bytes::new()))
            .expect("build GET /ping");
        let res = sender
            .send_request(req)
            .await
            .expect("send GET /ping over spliced tunnel");
        assert_eq!(res.status(), StatusCode::OK);
        let body = res
            .into_body()
            .collect()
            .await
            .expect("collect body")
            .to_bytes();
        assert_eq!(body.as_ref(), b"pong-from-pinned-upstream");

        drop(sender);
        let _ = tokio::time::timeout(Duration::from_secs(2), driver_task).await;
    }

    // Case B (Matched SNI -> MITM):
    // `HYP_GHOST_STRIPE_API_KEY` binds to `api.stripe.com`, so Hyperion must intercept TLS
    // and present a leaf certificate signed by Hyperion's LocalCa.
    // Client trusts ONLY Hyperion's LocalCa (NOT the upstream self-signed cert).
    {
        let tcp =
            open_connect_tunnel(proxy_addr, &format!("api.stripe.com:{}", upstream.port)).await;
        let local_ca_client_cfg = client_tls_config_trusting_only_pem(&ca_cert_pem_path);
        let server_name = ServerName::try_from("api.stripe.com".to_owned()).expect("valid SNI");
        let tls = TlsConnector::from(local_ca_client_cfg)
            .connect(server_name, tcp)
            .await
            .expect("matched SNI must be MITM-intercepted with Hyperion LocalCa");
        drop(tls);
    }

    // An idle spliced tunnel still open at shutdown is cancelled and joined: the daemon only
    // finishes (and releases its liveness lock) once no upgraded task can forward traffic.
    let mut open_tls = TlsConnector::from(Arc::clone(&upstream.client_tls_config))
        .connect(
            ServerName::try_from("localhost".to_owned()).expect("valid SNI"),
            open_connect_tunnel(proxy_addr, &format!("localhost:{}", upstream.port)).await,
        )
        .await
        .expect("spliced tunnel");

    let _ = shutdown_tx.send(());
    let daemon_res = tokio::time::timeout(Duration::from_secs(5), daemon_task)
        .await
        .expect("daemon shutdown timed out")
        .expect("daemon task panicked");
    daemon_res.expect("daemon exited cleanly");
    let mut buf = [0u8; 16];
    let closed = tokio::time::timeout(Duration::from_secs(2), open_tls.read(&mut buf))
        .await
        .expect("tunnel must be closed by shutdown, not left running");
    assert!(
        matches!(closed, Ok(0) | Err(_)),
        "no bytes after shutdown: {closed:?}"
    );
    upstream.shutdown().await;
}

// ---------------------------------------------------------------------------
// Test 2: Postgres Ghost Proxy (SCRAM-SHA-256 + Freeze-and-Escalate SQL)
// ---------------------------------------------------------------------------

const PG_REAL_USER: &str = "real_pg_user";
const PG_REAL_PASSWORD: &str = "real_pg_super_secret_999";
/// Per-run SCRAM password the listener accepts; public placeholder names are never passwords.
const PG_SESSION_TOKEN: &str = "e2e_session_token_0123456789abcdef0123456789abcdef";
const PG_GHOST_PLACEHOLDER: &str = "HYP_GHOST_DATABASE_URL";
const PG_DATABASE: &str = "appdb";

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC key");
    mac.update(data);
    let digest = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut salt_block = Vec::with_capacity(salt.len() + 4);
    salt_block.extend_from_slice(salt);
    salt_block.extend_from_slice(&1u32.to_be_bytes());

    let mut u = hmac_sha256(password, &salt_block);
    let mut out = u;
    for _ in 1..iterations {
        u = hmac_sha256(password, &u);
        for (dst, src) in out.iter_mut().zip(u.iter()) {
            *dst ^= *src;
        }
    }
    out
}

fn compute_scram_proof_and_server_sig(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    client_first_bare: &str,
    server_first: &str,
    client_final_without_proof: &str,
) -> ([u8; 32], [u8; 32]) {
    let salted_password = pbkdf2_hmac_sha256(password, salt, iterations);
    let client_key = hmac_sha256(&salted_password, b"Client Key");
    let stored_key = sha256(&client_key);

    let auth_message = format!("{client_first_bare},{server_first},{client_final_without_proof}");
    let client_signature = hmac_sha256(&stored_key, auth_message.as_bytes());

    let mut client_proof = [0u8; 32];
    for ((dst, ck), cs) in client_proof
        .iter_mut()
        .zip(client_key.iter())
        .zip(client_signature.iter())
    {
        *dst = *ck ^ *cs;
    }

    let server_key = hmac_sha256(&salted_password, b"Server Key");
    let server_signature = hmac_sha256(&server_key, auth_message.as_bytes());

    (client_proof, server_signature)
}

fn scram_attr<'a>(msg: &'a str, key: &str) -> Option<&'a str> {
    for part in msg.split(',') {
        if let Some((k, v)) = part.split_once('=')
            && k == key
        {
            return Some(v);
        }
    }
    None
}

fn build_auth_frame(auth_type: u32, payload: &[u8]) -> Vec<u8> {
    let len = u32::try_from(8 + payload.len()).expect("frame len");
    let mut out = Vec::with_capacity(9 + payload.len());
    out.push(b'R');
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&auth_type.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn build_password_frame(payload: &[u8]) -> Vec<u8> {
    let len = u32::try_from(4 + payload.len()).expect("frame len");
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(b'p');
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn build_simple_query_frame(sql: &str) -> Vec<u8> {
    let len = u32::try_from(4 + sql.len() + 1).expect("query len");
    let mut out = Vec::with_capacity(6 + sql.len());
    out.push(b'Q');
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(sql.as_bytes());
    out.push(0);
    out
}

fn build_parse_frame(stmt_name: &str, sql: &str) -> Vec<u8> {
    let payload_len = stmt_name.len() + 1 + sql.len() + 1 + 2;
    let len = u32::try_from(4 + payload_len).expect("parse len");
    let mut out = Vec::with_capacity(5 + payload_len);
    out.push(b'P');
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(stmt_name.as_bytes());
    out.push(0);
    out.extend_from_slice(sql.as_bytes());
    out.push(0);
    out.extend_from_slice(&0i16.to_be_bytes()); // 0 parameter types
    out
}

fn build_sync_frame() -> Vec<u8> {
    vec![b'S', 0, 0, 0, 4]
}

fn build_terminate_frame() -> Vec<u8> {
    vec![b'X', 0, 0, 0, 4]
}

fn build_row_description_one_col(col_name: &str) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&1i16.to_be_bytes()); // 1 field
    body.extend_from_slice(col_name.as_bytes());
    body.push(0);
    body.extend_from_slice(&0i32.to_be_bytes()); // table OID
    body.extend_from_slice(&0i16.to_be_bytes()); // col attr
    body.extend_from_slice(&23i32.to_be_bytes()); // INT4 OID
    body.extend_from_slice(&4i16.to_be_bytes()); // type size
    body.extend_from_slice(&(-1i32).to_be_bytes()); // type modifier
    body.extend_from_slice(&0i16.to_be_bytes()); // text format

    let len = u32::try_from(4 + body.len()).expect("row desc len");
    let mut out = Vec::with_capacity(5 + body.len());
    out.push(b'T');
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&body);
    out
}

fn build_data_row(values: &[&str]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&(values.len() as i16).to_be_bytes());
    for val in values {
        body.extend_from_slice(&(val.len() as i32).to_be_bytes());
        body.extend_from_slice(val.as_bytes());
    }
    let len = u32::try_from(4 + body.len()).expect("data row len");
    let mut out = Vec::with_capacity(5 + body.len());
    out.push(b'D');
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&body);
    out
}

fn build_command_complete(tag: &str) -> Vec<u8> {
    let len = u32::try_from(4 + tag.len() + 1).expect("cmd complete len");
    let mut out = Vec::with_capacity(6 + tag.len());
    out.push(b'C');
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(tag.as_bytes());
    out.push(0);
    out
}

fn build_parse_complete() -> Vec<u8> {
    vec![b'1', 0, 0, 0, 4]
}

async fn read_pg_frame(stream: &mut TcpStream) -> io::Result<(u8, Vec<u8>)> {
    let mut header = [0u8; 5];
    stream.read_exact(&mut header).await?;
    let tag = header[0];
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    assert!(len >= 4, "invalid pg frame length {len}");
    let mut payload = vec![0u8; len - 4];
    stream.read_exact(&mut payload).await?;
    Ok((tag, payload))
}

async fn read_frames_until_ready(stream: &mut TcpStream) -> Vec<(u8, Vec<u8>)> {
    let mut frames = Vec::new();
    loop {
        let (tag, payload) = tokio::time::timeout(Duration::from_secs(5), read_pg_frame(stream))
            .await
            .expect("timed out reading pg frame")
            .expect("read pg frame");
        frames.push((tag, payload));
        if tag == b'Z' {
            break;
        }
    }
    frames
}

struct MockPostgresServer {
    addr: SocketAddr,
    recorded_queries: Arc<Mutex<Vec<String>>>,
    connection_count: Arc<AtomicUsize>,
    shutdown_tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl MockPostgresServer {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock postgres");
        let addr = listener.local_addr().expect("mock postgres addr");
        let recorded_queries = Arc::new(Mutex::new(Vec::new()));
        let connection_count = Arc::new(AtomicUsize::new(0));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let queries_for_loop = Arc::clone(&recorded_queries);
        let conns_for_loop = Arc::clone(&connection_count);
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else {
                            break;
                        };
                        conns_for_loop.fetch_add(1, Ordering::SeqCst);
                        let queries = Arc::clone(&queries_for_loop);
                        tokio::spawn(async move {
                            let _ = handle_mock_pg_connection(stream, queries).await;
                        });
                    }
                }
            }
        });

        Self {
            addr,
            recorded_queries,
            connection_count,
            shutdown_tx,
            task,
        }
    }

    async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), self.task).await;
    }
}

async fn handle_mock_pg_connection(
    mut stream: TcpStream,
    recorded_queries: Arc<Mutex<Vec<String>>>,
) -> io::Result<()> {
    // 1. Read StartupMessage.
    let mut startup_buf = Vec::new();
    let mut tmp = [0u8; 512];
    let startup_params = loop {
        if let Ok(Some((packet, consumed))) = parse_startup_packet(&startup_buf) {
            startup_buf.drain(..consumed);
            match packet {
                PgStartupPacket::SslRequest => {
                    stream.write_all(b"N").await?;
                    stream.flush().await?;
                    continue;
                }
                PgStartupPacket::Startup { params } => break params,
                PgStartupPacket::CancelRequest { .. } => return Ok(()),
            }
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        startup_buf.extend_from_slice(&tmp[..n]);
    };

    let user = startup_params
        .iter()
        .find(|(k, _)| k == "user")
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    assert_eq!(user, PG_REAL_USER, "upstream must receive real PG user");

    // 2. Server-side SCRAM-SHA-256 handshake expecting PG_REAL_PASSWORD.
    stream
        .write_all(&build_auth_frame(10, b"SCRAM-SHA-256\0\0"))
        .await?;
    stream.flush().await?;

    let (tag, payload) = read_pg_frame(&mut stream).await?;
    assert_eq!(tag, b'p');
    let mech_end = payload.iter().position(|&b| b == 0).expect("mech nul");
    assert_eq!(&payload[..mech_end], b"SCRAM-SHA-256");
    let rest = &payload[mech_end + 1..];
    let init_len = i32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
    let client_first = std::str::from_utf8(&rest[4..4 + init_len]).expect("utf8 client-first");
    let (_, after_gs2_1) = client_first.split_once(',').expect("gs2");
    let (_, client_first_bare) = after_gs2_1.split_once(',').expect("gs2 bare");
    let client_nonce = scram_attr(client_first_bare, "r").expect("client nonce");

    let salt: [u8; 16] = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x01,
    ];
    let combined_nonce = format!("{client_nonce}MockServerNonce42");
    let server_first = format!(
        "r={combined_nonce},s={},i=4096",
        BASE64_STANDARD.encode(salt)
    );
    stream
        .write_all(&build_auth_frame(11, server_first.as_bytes()))
        .await?;
    stream.flush().await?;

    let (tag, payload) = read_pg_frame(&mut stream).await?;
    assert_eq!(tag, b'p');
    let client_final = std::str::from_utf8(&payload).expect("utf8 client-final");
    let (client_final_without_proof, proof_b64) =
        client_final.rsplit_once(",p=").expect("client proof");
    let presented_proof = BASE64_STANDARD
        .decode(proof_b64)
        .expect("decode client proof");

    let (expected_proof, server_sig) = compute_scram_proof_and_server_sig(
        PG_REAL_PASSWORD.as_bytes(),
        &salt,
        4096,
        client_first_bare,
        &server_first,
        client_final_without_proof,
    );
    assert!(
        bool::from(expected_proof.ct_eq(presented_proof.as_slice())),
        "upstream mock postgres must receive valid SCRAM proof for real password"
    );

    let server_final = format!("v={}", BASE64_STANDARD.encode(server_sig));
    stream
        .write_all(&build_auth_frame(12, server_final.as_bytes()))
        .await?;
    stream.write_all(&build_auth_frame(0, &[])).await?;
    stream.write_all(&build_ready_for_query(b'I')).await?;
    stream.flush().await?;

    // 3. Query loop.
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);

        while let Ok(Some((frame, consumed))) = parse_frontend_frame(&buf) {
            let reply: Option<Vec<u8>> = match frame {
                PgFrontendFrame::SimpleQuery(sql) => {
                    let sql_owned = sql.to_owned();
                    recorded_queries
                        .lock()
                        .expect("queries lock")
                        .push(sql_owned.clone());
                    let mut out = Vec::new();
                    if sql_owned.trim() == "SELECT 1;" {
                        out.extend_from_slice(&build_row_description_one_col("?column?"));
                        out.extend_from_slice(&build_data_row(&["1"]));
                        out.extend_from_slice(&build_command_complete("SELECT 1"));
                        out.extend_from_slice(&build_ready_for_query(b'I'));
                    } else {
                        out.extend_from_slice(&build_command_complete("OK"));
                        out.extend_from_slice(&build_ready_for_query(b'I'));
                    }
                    Some(out)
                }
                PgFrontendFrame::Parse { query, .. } => {
                    recorded_queries
                        .lock()
                        .expect("queries lock")
                        .push(query.to_owned());
                    Some(build_parse_complete())
                }
                PgFrontendFrame::Other { tag: b'S', .. } => {
                    let mut out = Vec::new();
                    out.extend_from_slice(&build_command_complete("OK"));
                    out.extend_from_slice(&build_ready_for_query(b'I'));
                    Some(out)
                }
                PgFrontendFrame::Other { tag: b'X', .. } => {
                    buf.drain(..consumed);
                    return Ok(());
                }
                PgFrontendFrame::Other { tag: b'E', .. } => {
                    recorded_queries
                        .lock()
                        .expect("queries lock")
                        .push("<Execute>".to_owned());
                    None
                }
                PgFrontendFrame::Other { .. } => None,
            };
            buf.drain(..consumed);
            if let Some(bytes) = reply {
                stream.write_all(&bytes).await?;
                stream.flush().await?;
            }
        }
    }

    Ok(())
}

/// Completes client-side SCRAM-SHA-256 authentication against `stream`.
/// Returns `Ok(())` on `AuthenticationOk` + `ReadyForQuery`, or `Err(error_payload)` if the
/// server returned an `'E'` ErrorResponse.
async fn client_scram_authenticate(stream: &mut TcpStream, password: &str) -> Result<(), String> {
    let (tag, payload) = read_pg_frame(stream)
        .await
        .expect("read AuthenticationSASL");
    assert_eq!(tag, b'R');
    assert_eq!(
        u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]),
        10,
        "expected AuthenticationSASL (10)"
    );

    let client_nonce = "TestClientNonce123456";
    let client_first_bare = format!("n=,r={client_nonce}");
    let client_first = format!("n,,{client_first_bare}");

    let mut sasl_init_payload = Vec::new();
    sasl_init_payload.extend_from_slice(b"SCRAM-SHA-256\0");
    sasl_init_payload.extend_from_slice(&(client_first.len() as i32).to_be_bytes());
    sasl_init_payload.extend_from_slice(client_first.as_bytes());
    stream
        .write_all(&build_password_frame(&sasl_init_payload))
        .await
        .expect("write SASLInitialResponse");
    stream.flush().await.expect("flush SASLInitialResponse");

    let (tag, payload) = read_pg_frame(stream)
        .await
        .expect("read AuthenticationSASLContinue");
    assert_eq!(tag, b'R');
    assert_eq!(
        u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]),
        11,
        "expected AuthenticationSASLContinue (11)"
    );
    let server_first = std::str::from_utf8(&payload[4..]).expect("utf8 server-first");
    let combined_nonce = scram_attr(server_first, "r").expect("combined nonce");
    let salt_b64 = scram_attr(server_first, "s").expect("salt");
    let iterations: u32 = scram_attr(server_first, "i")
        .expect("iterations")
        .parse()
        .expect("u32 iterations");
    let salt = BASE64_STANDARD.decode(salt_b64).expect("decode salt");

    let client_final_without_proof = format!("c=biws,r={combined_nonce}");
    let (client_proof, expected_server_sig) = compute_scram_proof_and_server_sig(
        password.as_bytes(),
        &salt,
        iterations,
        &client_first_bare,
        server_first,
        &client_final_without_proof,
    );
    let client_final = format!(
        "{client_final_without_proof},p={}",
        BASE64_STANDARD.encode(client_proof)
    );
    stream
        .write_all(&build_password_frame(client_final.as_bytes()))
        .await
        .expect("write SASLResponse");
    stream.flush().await.expect("flush SASLResponse");

    let mut saw_sasl_final = false;
    let mut saw_auth_ok = false;
    loop {
        let (tag, payload) = tokio::time::timeout(Duration::from_secs(5), read_pg_frame(stream))
            .await
            .expect("timed out waiting for auth completion")
            .expect("read auth completion frame");
        match tag {
            b'R' => {
                let auth_type =
                    u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                match auth_type {
                    12 => {
                        let server_final =
                            std::str::from_utf8(&payload[4..]).expect("utf8 server-final");
                        let sig_b64 = scram_attr(server_final, "v").expect("server verifier");
                        let sig = BASE64_STANDARD.decode(sig_b64).expect("decode verifier");
                        assert_eq!(sig.as_slice(), expected_server_sig.as_slice());
                        saw_sasl_final = true;
                    }
                    0 => {
                        saw_auth_ok = true;
                    }
                    other => panic!("unexpected auth_type {other}"),
                }
            }
            b'Z' => {
                assert!(saw_sasl_final, "must receive AuthenticationSASLFinal");
                assert!(saw_auth_ok, "must receive AuthenticationOk");
                return Ok(());
            }
            b'E' => {
                return Err(String::from_utf8_lossy(&payload).into_owned());
            }
            _ => {}
        }
    }
}

#[tokio::test]
async fn pg_ghost_proxy_scram_sha256_relays_select_and_freezes_destructive_sql() {
    let mock_pg = MockPostgresServer::start().await;

    let vault = Arc::new(InMemoryVault::new());
    let real_dsn = format!(
        "postgres://{PG_REAL_USER}:{PG_REAL_PASSWORD}@127.0.0.1:{}/{PG_DATABASE}?sslmode=disable",
        mock_pg.addr.port()
    );
    vault
        .set(PG_GHOST_PLACEHOLDER, SecretValue::new(real_dsn))
        .expect("store ghost database url");

    let ledger = Arc::new(AuditLedger::open_in_memory().expect("open ledger"));
    let tokens = Arc::new(CapabilityTokenService::generate());
    let coordinator = Arc::new(EscalationCoordinator::new(Arc::clone(&ledger), tokens));

    let pg_proxy = start_pg_proxy(PgProxyConfig {
        bind_addr: "127.0.0.1:0".parse().expect("valid loopback addr"),
        vault: vault as Arc<dyn SecretVault>,
        coordinator: Arc::clone(&coordinator),
        ledger: Arc::clone(&ledger),
        escalation_timeout_secs: 30,
        upstream_tls_root_store: None,
        session_token: zeroize::Zeroizing::new(PG_SESSION_TOKEN.to_owned()),
        placeholder: PG_GHOST_PLACEHOLDER.to_owned(),
        ghost_user: hyperion_core::ghost_pg_user_for(PG_GHOST_PLACEHOLDER),
        upstream_host_scope: None,
        freeze_writes: false,
    })
    .await
    .expect("start pg proxy");

    // -----------------------------------------------------------------------
    // Connection 1: SSLRequest -> SCRAM-SHA-256 -> SELECT 1 -> DROP (Deny) -> TRUNCATE (Approve)
    // -----------------------------------------------------------------------
    {
        let mut client = TcpStream::connect(pg_proxy.local_addr)
            .await
            .expect("connect to pg proxy");

        // 1. Send SSLRequest (0x04d2162f) -> assert proxy responds b"N".
        let ssl_request: [u8; 8] = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f];
        client
            .write_all(&ssl_request)
            .await
            .expect("write SSLRequest");
        client.flush().await.expect("flush SSLRequest");
        let mut ssl_reply = [0u8; 1];
        client
            .read_exact(&mut ssl_reply)
            .await
            .expect("read SSLRequest reply");
        assert_eq!(
            &ssl_reply, b"N",
            "pg proxy must reject local SSLRequest with 'N'"
        );

        // 2. Send StartupMessage (user=hyp_ghost, database=appdb) + SCRAM-SHA-256 with ghost token.
        let startup = build_startup_message(
            &hyperion_core::ghost_pg_user_for(PG_GHOST_PLACEHOLDER),
            PG_DATABASE,
        );
        client.write_all(&startup).await.expect("write startup");
        client.flush().await.expect("flush startup");
        client_scram_authenticate(&mut client, PG_SESSION_TOKEN)
            .await
            .expect("SCRAM-SHA-256 with ghost token must succeed");

        // 3. Send 'Q' Simple Query SELECT 1; -> assert DataRow("1") + CommandComplete("SELECT 1").
        client
            .write_all(&build_simple_query_frame("SELECT 1;"))
            .await
            .expect("write SELECT 1");
        client.flush().await.expect("flush SELECT 1");

        let frames = read_frames_until_ready(&mut client).await;
        let saw_data_row_1 = frames
            .iter()
            .any(|(tag, body)| *tag == b'D' && body.windows(1).any(|w| w == b"1"));
        let saw_cmd_select_1 = frames
            .iter()
            .any(|(tag, body)| *tag == b'C' && String::from_utf8_lossy(body).contains("SELECT 1"));
        assert!(
            saw_data_row_1,
            "expected DataRow containing '1', got {frames:?}"
        );
        assert!(
            saw_cmd_select_1,
            "expected CommandComplete('SELECT 1'), got {frames:?}"
        );
        assert!(
            mock_pg
                .recorded_queries
                .lock()
                .expect("queries lock")
                .iter()
                .any(|q| q == "SELECT 1;"),
            "mock postgres must record SELECT 1;"
        );

        // 4. Send 'Q' Simple Query DROP /* bypass */ TABLE users; -> freeze -> assert not forwarded -> Deny.
        let mut ws_rx = coordinator.subscribe();
        let coord_for_deny = Arc::clone(&coordinator);
        let queries_for_deny = Arc::clone(&mock_pg.recorded_queries);
        let deny_task = tokio::spawn(async move {
            loop {
                let evt = tokio::time::timeout(Duration::from_secs(5), ws_rx.recv())
                    .await
                    .expect("timed out waiting for EscalationCreated")
                    .expect("ws broadcast recv");
                if let WsServerEvent::EscalationCreated { escalation: esc } = evt {
                    // While frozen, mock Postgres must NOT have received DROP.
                    let seen_drop = queries_for_deny
                        .lock()
                        .expect("queries lock")
                        .iter()
                        .any(|q| q.to_ascii_uppercase().contains("DROP"));
                    assert!(!seen_drop, "DROP must not reach upstream while frozen");

                    let cap_path = esc.capability_path.as_deref().expect("capability_path");
                    let token = cap_path
                        .split_once("?token=")
                        .map(|(_, t)| t)
                        .expect("capability token in path");
                    let now_ms = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .expect("system time")
                        .as_millis() as u64;

                    coord_for_deny
                        .decide(
                            &esc.id,
                            token,
                            DecisionRequest {
                                action: DecisionAction::Deny,
                                edited_headers: None,
                                edited_body: None,
                                reason: Some("blocked in v03 e2e test".to_owned()),
                                remember_session: false,
                            },
                            now_ms,
                        )
                        .await
                        .expect("submit Deny decision");
                    break;
                }
            }
        });

        client
            .write_all(&build_simple_query_frame("DROP /* bypass */ TABLE users;"))
            .await
            .expect("write DROP");
        client.flush().await.expect("flush DROP");

        let deny_frames = read_frames_until_ready(&mut client).await;
        deny_task.await.expect("deny task joined");

        let error_frame_text = deny_frames
            .iter()
            .find(|(tag, _)| *tag == b'E')
            .map(|(_, body)| String::from_utf8_lossy(body).into_owned())
            .expect("client must receive 'E' ErrorResponse for denied DROP");
        assert!(
            error_frame_text.contains("42501"),
            "ErrorResponse must contain SQLSTATE 42501, got: {error_frame_text:?}"
        );
        assert!(
            error_frame_text.contains("Hyperion policy blocked this SQL"),
            "ErrorResponse must contain blocked policy message, got: {error_frame_text:?}"
        );
        assert_eq!(
            deny_frames.last().map(|(tag, _)| *tag),
            Some(b'Z'),
            "ErrorResponse must be followed by ReadyForQuery ('Z')"
        );
        assert!(
            !mock_pg
                .recorded_queries
                .lock()
                .expect("queries lock")
                .iter()
                .any(|q| q.to_ascii_uppercase().contains("DROP")),
            "mock postgres must NEVER receive denied DROP query bytes"
        );

        // 5. Send 'P' Extended Query Parse TRUNCATE audit_logs; + 'S' Sync -> Approve -> assert upstream receives it.
        let mut ws_rx_approve = coordinator.subscribe();
        let coord_for_approve = Arc::clone(&coordinator);
        let queries_for_approve = Arc::clone(&mock_pg.recorded_queries);
        let approve_task = tokio::spawn(async move {
            loop {
                let evt = tokio::time::timeout(Duration::from_secs(5), ws_rx_approve.recv())
                    .await
                    .expect("timed out waiting for TRUNCATE EscalationCreated")
                    .expect("ws broadcast recv");
                if let WsServerEvent::EscalationCreated { escalation: esc } = evt {
                    // Preparing is harmless and forwarded; executing waits for approval.
                    let executed = queries_for_approve
                        .lock()
                        .expect("queries lock")
                        .iter()
                        .any(|q| q == "<Execute>");
                    assert!(!executed, "Execute must not reach upstream while frozen");

                    let cap_path = esc.capability_path.as_deref().expect("capability_path");
                    let token = cap_path
                        .split_once("?token=")
                        .map(|(_, t)| t)
                        .expect("capability token in path");
                    let now_ms = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .expect("system time")
                        .as_millis() as u64;

                    coord_for_approve
                        .decide(
                            &esc.id,
                            token,
                            DecisionRequest {
                                action: DecisionAction::Approve,
                                edited_headers: None,
                                edited_body: None,
                                reason: Some("approved in v03 e2e test".to_owned()),
                                remember_session: false,
                            },
                            now_ms,
                        )
                        .await
                        .expect("submit Approve decision");
                    break;
                }
            }
        });

        let mut extended_pipeline = build_parse_frame("", "TRUNCATE audit_logs;");
        // Bind unnamed portal to unnamed statement, then Execute it: approval gates Execute.
        extended_pipeline.extend_from_slice(&[b'B', 0, 0, 0, 12, 0, 0, 0, 0, 0, 0, 0, 0]);
        extended_pipeline.extend_from_slice(&[b'E', 0, 0, 0, 9, 0, 0, 0, 0, 0]);
        extended_pipeline.extend_from_slice(&build_sync_frame());
        client
            .write_all(&extended_pipeline)
            .await
            .expect("write Parse + Sync");
        client.flush().await.expect("flush Parse + Sync");

        let approve_frames = read_frames_until_ready(&mut client).await;
        approve_task.await.expect("approve task joined");
        assert!(
            approve_frames.iter().any(|(tag, _)| *tag == b'1'),
            "expected ParseComplete ('1') after approval, got {approve_frames:?}"
        );
        assert!(
            mock_pg
                .recorded_queries
                .lock()
                .expect("queries lock")
                .iter()
                .any(|q| q == "TRUNCATE audit_logs;"),
            "mock postgres must receive approved TRUNCATE audit_logs;"
        );
        assert!(
            mock_pg
                .recorded_queries
                .lock()
                .expect("queries lock")
                .iter()
                .any(|q| q == "<Execute>"),
            "approved Execute must reach upstream"
        );

        client
            .write_all(&build_terminate_frame())
            .await
            .expect("write Terminate");
        client.flush().await.expect("flush Terminate");
    }

    let upstream_conns_before_bad_auth = mock_pg.connection_count.load(Ordering::SeqCst);

    // -----------------------------------------------------------------------
    // Connection 2: Wrong ghost password -> SQLSTATE 28P01 + zero upstream auth leakage
    // -----------------------------------------------------------------------
    {
        let mut client = TcpStream::connect(pg_proxy.local_addr)
            .await
            .expect("connect to pg proxy (bad auth)");
        let startup = build_startup_message(
            &hyperion_core::ghost_pg_user_for(PG_GHOST_PLACEHOLDER),
            PG_DATABASE,
        );
        client.write_all(&startup).await.expect("write startup");
        client.flush().await.expect("flush startup");

        let err_payload = client_scram_authenticate(&mut client, "HYP_GHOST_WRONG_TOKEN")
            .await
            .expect_err("wrong ghost password must fail with ErrorResponse");
        assert!(
            err_payload.contains("28P01"),
            "wrong ghost password must return SQLSTATE 28P01, got: {err_payload:?}"
        );
    }

    assert_eq!(
        mock_pg.connection_count.load(Ordering::SeqCst),
        upstream_conns_before_bad_auth,
        "failed local ghost auth must never connect to or leak auth to upstream postgres"
    );

    pg_proxy.shutdown().await;
    mock_pg.shutdown().await;
}

/// Routine writes reach upstream without an escalation and are audited. A batch with one
/// unverifiable statement, or any write under `freeze_writes`, is held and (unanswered) denied.
#[tokio::test]
async fn pg_ghost_proxy_forwards_routine_writes_and_holds_the_rest() {
    for freeze_writes in [false, true] {
        let mock_pg = MockPostgresServer::start().await;
        let vault = Arc::new(InMemoryVault::new());
        let real_dsn = format!(
            "postgres://{PG_REAL_USER}:{PG_REAL_PASSWORD}@127.0.0.1:{}/{PG_DATABASE}?sslmode=disable",
            mock_pg.addr.port()
        );
        vault
            .set(PG_GHOST_PLACEHOLDER, SecretValue::new(real_dsn))
            .expect("store ghost database url");
        let ledger = Arc::new(AuditLedger::open_in_memory().expect("open ledger"));
        let tokens = Arc::new(CapabilityTokenService::generate());
        let coordinator = Arc::new(EscalationCoordinator::new(Arc::clone(&ledger), tokens));
        let pg_proxy = start_pg_proxy(PgProxyConfig {
            bind_addr: "127.0.0.1:0".parse().expect("valid loopback addr"),
            vault: vault as Arc<dyn SecretVault>,
            coordinator: Arc::clone(&coordinator),
            ledger: Arc::clone(&ledger),
            escalation_timeout_secs: 1,
            upstream_tls_root_store: None,
            session_token: zeroize::Zeroizing::new(PG_SESSION_TOKEN.to_owned()),
            placeholder: PG_GHOST_PLACEHOLDER.to_owned(),
            ghost_user: hyperion_core::ghost_pg_user_for(PG_GHOST_PLACEHOLDER),
            upstream_host_scope: None,
            freeze_writes,
        })
        .await
        .expect("start pg proxy");

        let mut client = TcpStream::connect(pg_proxy.local_addr)
            .await
            .expect("connect to pg proxy");
        let startup = build_startup_message(
            &hyperion_core::ghost_pg_user_for(PG_GHOST_PLACEHOLDER),
            PG_DATABASE,
        );
        client.write_all(&startup).await.expect("write startup");
        client_scram_authenticate(&mut client, PG_SESSION_TOKEN)
            .await
            .expect("authenticate");

        let mut events = coordinator.subscribe();
        let routine = "INSERT INTO users VALUES (101, 'secret-value')";
        let unverifiable = "INSERT INTO users VALUES (1); ALTER TABLE users RENAME TO gone";
        for sql in [routine, unverifiable] {
            client
                .write_all(&build_simple_query_frame(sql))
                .await
                .expect("write query");
            let frames = read_frames_until_ready(&mut client).await;
            let held = freeze_writes || sql == unverifiable;
            assert_eq!(
                frames.iter().any(|(tag, _)| *tag == b'E'),
                held,
                "{sql} (freeze_writes={freeze_writes})"
            );
            let forwarded = mock_pg
                .recorded_queries
                .lock()
                .expect("queries lock")
                .iter()
                .any(|q| q == sql);
            assert_eq!(forwarded, !held, "{sql} (freeze_writes={freeze_writes})");
        }

        let mut held_paths = Vec::new();
        while let Ok(event) = events.try_recv() {
            if let WsServerEvent::EscalationCreated { escalation } = event {
                held_paths.push(escalation.path);
            }
        }
        let audit = ledger.list_audit_events(10).expect("audit");
        let renamed = format!("/{PG_DATABASE}/alter_table");
        let inserted = format!("/{PG_DATABASE}/insert");
        if freeze_writes {
            assert_eq!(held_paths, vec![inserted.clone(), renamed]);
        } else {
            assert_eq!(held_paths, vec![renamed]);
            let allowed = audit
                .iter()
                .find(|e| e.rule_id.as_deref() == Some("pg-routine-write"))
                .expect("routine write audited");
            assert_eq!(allowed.action, hyperion_core::PolicyAction::Allow);
            assert_eq!(allowed.path, inserted);
            assert!(allowed.escalation_id.is_none());
        }
        assert!(!format!("{audit:?}").contains("secret-value"));

        // Extended protocol: a routine Execute is forwarded without waiting.
        if !freeze_writes {
            let mut pipeline = build_parse_frame("", "UPDATE users SET a = $1 WHERE id = $2");
            pipeline.extend_from_slice(&[b'B', 0, 0, 0, 12, 0, 0, 0, 0, 0, 0, 0, 0]);
            pipeline.extend_from_slice(&[b'E', 0, 0, 0, 9, 0, 0, 0, 0, 0]);
            pipeline.extend_from_slice(&build_sync_frame());
            client.write_all(&pipeline).await.expect("write pipeline");
            let frames = read_frames_until_ready(&mut client).await;
            assert!(!frames.iter().any(|(tag, _)| *tag == b'E'), "{frames:?}");
            let audit = ledger.list_audit_events(10).expect("audit");
            assert!(
                audit
                    .iter()
                    .any(|e| e.path == format!("/{PG_DATABASE}/update")
                        && e.action == hyperion_core::PolicyAction::Allow)
            );
        }

        pg_proxy.shutdown().await;
        mock_pg.shutdown().await;
    }
}
