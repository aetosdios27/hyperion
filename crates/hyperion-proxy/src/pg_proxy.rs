use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use hmac::{Hmac, Mac};
use hyperion_core::pg_sql::{
    GHOST_PG_USER, MAX_PG_FRAME_BYTES, MAX_PG_STARTUP_BYTES, PgDsn, PgFrontendFrame,
    PgStartupPacket, build_error_response, build_ready_for_query, build_startup_message,
    classify_destructive_sql, parse_frontend_frame, parse_postgres_dsn, parse_startup_packet,
};
use hyperion_core::{
    AuditEvent, AuditLedger, EscalationStatus, GHOST_PLACEHOLDER_PREFIX, PolicyAction, SecretVault,
    VaultError,
};
use rand::RngCore;
use rand::rngs::OsRng;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tokio_rustls::TlsConnector;
use tracing::{debug, error, warn};
use zeroize::Zeroizing;

use crate::error::ProxyError;
use crate::escalate::{
    EscalationCoordinator, FreezeRequest, FreezeResolution, current_time_ms, generate_id,
};

type HmacSha256 = Hmac<Sha256>;

const SCRAM_MECHANISM: &str = "SCRAM-SHA-256";
const SERVER_SCRAM_ITERATIONS: u32 = 4096;
const MAX_UPSTREAM_SCRAM_ITERATIONS: u32 = 1_000_000;
const MAX_CONCURRENT_PG_CONNECTIONS: usize = 256;
const LOCAL_AUTH_TIMEOUT: Duration = Duration::from_secs(15);
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const UPSTREAM_SSL_TIMEOUT: Duration = Duration::from_secs(15);
const UPSTREAM_AUTH_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_AUTH_FRAME_BYTES: usize = 64 * 1024;
const MAX_BACKEND_STARTUP_FRAME_BYTES: usize = 64 * 1024;
const IO_CHUNK_BYTES: usize = 16 * 1024;
const CREDENTIAL_EXPIRED_MSG: &str =
    "Hyperion leased database credential expired; renew and reconnect";

/// Configuration for the loopback Ghost Postgres listener.
pub struct PgProxyConfig {
    pub bind_addr: SocketAddr,
    pub vault: Arc<dyn SecretVault>,
    pub coordinator: Arc<EscalationCoordinator>,
    pub ledger: Arc<AuditLedger>,
    pub escalation_timeout_secs: u64,
    pub upstream_tls_root_store: Option<Arc<RootCertStore>>,
    /// High-entropy per-run password. Local SCRAM-SHA-256 (and the cleartext fallback) verify
    /// the client against this token in constant time. Public `HYP_GHOST_*` names are never
    /// accepted as passwords: anyone can read them from a committed `.env`.
    pub session_token: Zeroizing<String>,
    /// The `HYP_GHOST_*` placeholders explicitly granted to this run. Only these may be resolved
    /// from the vault; nothing else in the daemon vault is reachable through this listener.
    pub allowed_placeholders: BTreeSet<String>,
}

/// Running handle for a started Ghost Postgres loopback listener.
pub struct PgProxyHandle {
    pub local_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    join_handle: tokio::task::JoinHandle<()>,
}

impl PgProxyHandle {
    /// Signals the accept loop and active connection tasks to shut down and awaits exit.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.join_handle.await;
    }
}

/// Starts the Ghost Postgres loopback listener on `config.bind_addr`.
pub async fn start_pg_proxy(config: PgProxyConfig) -> Result<PgProxyHandle, ProxyError> {
    let listener = TcpListener::bind(config.bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let shared = Arc::new(config);
    let conn_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_PG_CONNECTIONS));

    let join_handle = tokio::spawn(async move {
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, peer_addr)) => {
                            let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                                warn!(%peer_addr, "rejecting postgres connection: concurrency cap reached");
                                drop(stream);
                                continue;
                            };
                            let cfg = Arc::clone(&shared);
                            let conn_shutdown = shutdown_rx.clone();
                            tasks.spawn(async move {
                                let _permit = permit;
                                if let Err(err) = handle_pg_connection(stream, cfg, conn_shutdown).await {
                                    debug!(%peer_addr, error = %err, "postgres proxy session ended");
                                }
                            });
                        }
                        Err(err) => {
                            warn!(error = %err, "postgres proxy accept failed");
                            tokio::time::sleep(Duration::from_millis(25)).await;
                        }
                    }
                }
            }
        }
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    });

    Ok(PgProxyHandle {
        local_addr,
        shutdown_tx,
        join_handle,
    })
}

/// Computes PBKDF2-HMAC-SHA256 for a 32-byte derived key (`dkLen = 32`, RFC 7677).
pub(crate) fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    if iterations == 0 {
        return [0u8; 32];
    }

    let mut salt_block = Vec::with_capacity(salt.len().saturating_add(4));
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

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let Ok(mut mac) = HmacSha256::new_from_slice(key) else {
        return [0u8; 32];
    };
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

/// Computes `(ClientProof, ServerSignature)` for SCRAM-SHA-256 (RFC 5802 / RFC 7677).
pub(crate) fn compute_scram_proof_and_server_sig(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    client_first_bare: &str,
    server_first: &str,
    client_final_without_proof: &str,
) -> ([u8; 32], [u8; 32]) {
    let salted_password = Zeroizing::new(pbkdf2_hmac_sha256(password, salt, iterations));
    let client_key = Zeroizing::new(hmac_sha256(&salted_password[..], b"Client Key"));
    let stored_key = sha256(&client_key[..]);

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

    let server_key = Zeroizing::new(hmac_sha256(&salted_password[..], b"Server Key"));
    let server_signature = hmac_sha256(&server_key[..], auth_message.as_bytes());

    (client_proof, server_signature)
}

fn generate_random_nonce() -> String {
    let mut bytes = [0u8; 18];
    OsRng.fill_bytes(&mut bytes);
    BASE64_STANDARD.encode(bytes)
}

fn strip_gs2_header(client_first: &str) -> Option<&str> {
    let (_, after_first) = client_first.split_once(',')?;
    let (_, bare) = after_first.split_once(',')?;
    if bare.is_empty() { None } else { Some(bare) }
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

fn build_auth_message(auth_type: u32, payload: &[u8]) -> Vec<u8> {
    let len = u32::try_from(8usize.saturating_add(payload.len())).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(9 + payload.len());
    out.push(b'R');
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&auth_type.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn build_password_message(payload: &[u8]) -> Zeroizing<Vec<u8>> {
    let len = u32::try_from(4usize.saturating_add(payload.len())).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(b'p');
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    Zeroizing::new(out)
}

enum UpstreamStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for UpstreamStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::Tls(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UpstreamStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::Tls(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_flush(cx),
            Self::Tls(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Tls(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

async fn read_tagged_frame<S: AsyncRead + Unpin>(
    stream: &mut S,
    max_len: usize,
) -> Result<(u8, Vec<u8>), String> {
    let mut header = [0u8; 5];
    stream
        .read_exact(&mut header)
        .await
        .map_err(|err| format!("failed reading postgres frame header: {err}"))?;
    let tag = header[0];
    let len_u32 = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
    let len = usize::try_from(len_u32).map_err(|_| "postgres frame length overflow".to_owned())?;
    if len < 4 || len > max_len {
        return Err(format!("invalid postgres frame length: {len}"));
    }
    let payload_len = len - 4;
    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        stream
            .read_exact(&mut payload)
            .await
            .map_err(|err| format!("failed reading postgres frame payload: {err}"))?;
    }
    Ok((tag, payload))
}

async fn write_raw_tagged_frame<S: AsyncWrite + Unpin>(
    stream: &mut S,
    tag: u8,
    payload: &[u8],
) -> Result<(), String> {
    let len = u32::try_from(4usize.saturating_add(payload.len()))
        .map_err(|_| "postgres frame too large to encode".to_owned())?;
    let mut header = [0u8; 5];
    header[0] = tag;
    header[1..5].copy_from_slice(&len.to_be_bytes());
    stream
        .write_all(&header)
        .await
        .map_err(|err| format!("failed writing postgres frame header: {err}"))?;
    if !payload.is_empty() {
        stream
            .write_all(payload)
            .await
            .map_err(|err| format!("failed writing postgres frame payload: {err}"))?;
    }
    Ok(())
}

async fn send_pg_error_and_flush<S: AsyncWrite + Unpin>(
    stream: &mut S,
    sqlstate: &str,
    message: &str,
) {
    let err_frame = build_error_response(sqlstate, message);
    let _ = stream.write_all(&err_frame).await;
    let _ = stream.flush().await;
}

struct AuthenticatedClient {
    placeholder: String,
    upstream_dsn: PgDsn,
    requested_database: String,
}

async fn read_client_startup(
    client: &mut TcpStream,
) -> Result<Option<Vec<(String, String)>>, String> {
    let mut buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 1024];

    for _ in 0..2 {
        loop {
            match parse_startup_packet(&buf) {
                Ok(Some((PgStartupPacket::SslRequest, consumed))) => {
                    buf.drain(..consumed);
                    client
                        .write_all(b"N")
                        .await
                        .map_err(|err| format!("failed rejecting local SSLRequest: {err}"))?;
                    client
                        .flush()
                        .await
                        .map_err(|err| format!("failed flushing local SSLRequest reply: {err}"))?;
                    break;
                }
                Ok(Some((PgStartupPacket::CancelRequest { .. }, _))) => {
                    return Ok(None);
                }
                Ok(Some((PgStartupPacket::Startup { params }, _))) => {
                    return Ok(Some(params));
                }
                Ok(None) => {
                    if buf.len() >= MAX_PG_STARTUP_BYTES {
                        return Err("postgres startup packet exceeded size cap".to_owned());
                    }
                    let n = client
                        .read(&mut tmp)
                        .await
                        .map_err(|err| format!("failed reading client startup: {err}"))?;
                    if n == 0 {
                        return Ok(None);
                    }
                    let remaining = MAX_PG_STARTUP_BYTES.saturating_sub(buf.len());
                    let take = n.min(remaining);
                    buf.extend_from_slice(&tmp[..take]);
                }
                Err(err) => {
                    return Err(format!("malformed client startup packet: {err}"));
                }
            }
        }
    }

    Err("client did not send PostgreSQL StartupMessage after SSLRequest".to_owned())
}

fn list_ghost_pg_candidates(
    vault: &Arc<dyn SecretVault>,
    allowed_placeholders: &BTreeSet<String>,
) -> Vec<(String, PgDsn)> {
    let mut out = Vec::new();
    for key in allowed_placeholders.iter().cloned() {
        if !key.starts_with(GHOST_PLACEHOLDER_PREFIX) {
            continue;
        }
        if let Ok(secret) = vault.get(&key)
            && let Some(dsn) = parse_postgres_dsn(secret.expose())
        {
            out.push((key, dsn));
        }
    }
    out
}

fn select_candidate_for_database(
    candidates: Vec<(String, PgDsn)>,
    requested_database: &str,
) -> Option<(String, PgDsn)> {
    // Exactly one granted DSN for the requested database, or, when the client names no
    // database, exactly one granted DSN overall. Anything ambiguous fails closed rather than
    // routing the client to a database it did not ask for.
    let mut matching = candidates
        .into_iter()
        .filter(|(_, dsn)| requested_database.is_empty() || dsn.database == requested_database);
    let first = matching.next()?;
    if matching.next().is_some() {
        return None;
    }
    Some(first)
}

async fn authenticate_local_client_scram(
    client: &mut TcpStream,
    config: &PgProxyConfig,
    requested_database: String,
) -> Result<AuthenticatedClient, String> {
    // 1. Send AuthenticationSASL advertising SCRAM-SHA-256.
    let sasl_init = build_auth_message(10, b"SCRAM-SHA-256\0\0");
    client
        .write_all(&sasl_init)
        .await
        .map_err(|err| format!("failed sending AuthenticationSASL: {err}"))?;
    client
        .flush()
        .await
        .map_err(|err| format!("failed flushing AuthenticationSASL: {err}"))?;

    // 2. Read SASLInitialResponse ('p').
    let (tag, payload) = read_tagged_frame(client, MAX_AUTH_FRAME_BYTES).await?;
    if tag != b'p' {
        return Err("expected SASLInitialResponse from client".to_owned());
    }
    let mech_end = payload
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| "malformed SASLInitialResponse mechanism".to_owned())?;
    let mechanism = std::str::from_utf8(&payload[..mech_end])
        .map_err(|_| "non-UTF8 SASL mechanism".to_owned())?;
    if mechanism != SCRAM_MECHANISM {
        return Err(format!("unsupported client SASL mechanism: {mechanism}"));
    }

    let rest = &payload[mech_end + 1..];
    if rest.len() < 4 {
        return Err("truncated SASLInitialResponse length".to_owned());
    }
    let init_len_i32 = i32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]);
    let init_len = usize::try_from(init_len_i32)
        .map_err(|_| "negative SASLInitialResponse length".to_owned())?;
    if rest.len() < 4 + init_len {
        return Err("truncated SASLInitialResponse payload".to_owned());
    }
    let client_first = std::str::from_utf8(&rest[4..4 + init_len])
        .map_err(|_| "non-UTF8 SCRAM client-first-message".to_owned())?;
    let client_first_bare =
        strip_gs2_header(client_first).ok_or_else(|| "malformed SCRAM GS2 header".to_owned())?;
    let client_nonce = scram_attr(client_first_bare, "r")
        .filter(|n| !n.is_empty())
        .ok_or_else(|| "missing SCRAM client nonce".to_owned())?;

    // 3. Send AuthenticationSASLContinue with server nonce + 16-byte random salt.
    let server_nonce_suffix = generate_random_nonce();
    let combined_nonce = format!("{client_nonce}{server_nonce_suffix}");
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    let salt_b64 = BASE64_STANDARD.encode(salt);
    let server_first = format!("r={combined_nonce},s={salt_b64},i={SERVER_SCRAM_ITERATIONS}");

    let sasl_cont = build_auth_message(11, server_first.as_bytes());
    client
        .write_all(&sasl_cont)
        .await
        .map_err(|err| format!("failed sending AuthenticationSASLContinue: {err}"))?;
    client
        .flush()
        .await
        .map_err(|err| format!("failed flushing AuthenticationSASLContinue: {err}"))?;

    // 4. Read SASLResponse ('p').
    let (tag, payload) = read_tagged_frame(client, MAX_AUTH_FRAME_BYTES).await?;
    if tag != b'p' {
        return Err("expected SASLResponse from client".to_owned());
    }
    let client_final = std::str::from_utf8(&payload)
        .map_err(|_| "non-UTF8 SCRAM client-final-message".to_owned())?;
    let (client_final_without_proof, proof_b64) = client_final
        .rsplit_once(",p=")
        .ok_or_else(|| "missing SCRAM proof in client-final-message".to_owned())?;

    if scram_attr(client_final_without_proof, "r") != Some(combined_nonce.as_str()) {
        return Err("SCRAM nonce mismatch".to_owned());
    }

    let proof_bytes = BASE64_STANDARD
        .decode(proof_b64)
        .map_err(|_| "invalid base64 in SCRAM client proof".to_owned())?;
    if proof_bytes.len() != 32 {
        return Err("invalid SCRAM client proof length".to_owned());
    }
    let mut presented_proof = [0u8; 32];
    presented_proof.copy_from_slice(&proof_bytes);

    // 5. Verify ClientProof in constant time against either the per-session token (preferred)
    // or the allowed Ghost Postgres placeholders when no session token is configured.
    let (expected_proof, server_sig) = compute_scram_proof_and_server_sig(
        config.session_token.as_bytes(),
        &salt,
        SERVER_SCRAM_ITERATIONS,
        client_first_bare,
        &server_first,
        client_final_without_proof,
    );
    let matched: Option<(String, PgDsn, [u8; 32])> =
        if bool::from(expected_proof.ct_eq(&presented_proof)) {
            let candidates = list_ghost_pg_candidates(&config.vault, &config.allowed_placeholders);
            select_candidate_for_database(candidates, &requested_database)
                .map(|(placeholder, dsn)| (placeholder, dsn, server_sig))
        } else {
            None
        };

    let Some((placeholder, upstream_dsn, server_sig)) = matched else {
        send_pg_error_and_flush(
            client,
            "28P01",
            "password authentication failed for user \"hyp_ghost\"",
        )
        .await;
        return Err("local SCRAM authentication failed".to_owned());
    };

    // 6. Send AuthenticationSASLFinal + AuthenticationOk.
    let server_final = format!("v={}", BASE64_STANDARD.encode(server_sig));
    let sasl_final = build_auth_message(12, server_final.as_bytes());
    let auth_ok = build_auth_message(0, &[]);
    client
        .write_all(&sasl_final)
        .await
        .map_err(|err| format!("failed sending AuthenticationSASLFinal: {err}"))?;
    client
        .write_all(&auth_ok)
        .await
        .map_err(|err| format!("failed sending AuthenticationOk: {err}"))?;
    client
        .flush()
        .await
        .map_err(|err| format!("failed flushing auth completion: {err}"))?;

    Ok(AuthenticatedClient {
        placeholder,
        upstream_dsn,
        requested_database,
    })
}

async fn authenticate_local_client_cleartext(
    client: &mut TcpStream,
    config: &PgProxyConfig,
    requested_database: String,
) -> Result<AuthenticatedClient, String> {
    let ask_cleartext = build_auth_message(3, &[]);
    client
        .write_all(&ask_cleartext)
        .await
        .map_err(|err| format!("failed sending AuthenticationCleartextPassword: {err}"))?;
    client
        .flush()
        .await
        .map_err(|err| format!("failed flushing AuthenticationCleartextPassword: {err}"))?;

    let (tag, payload) = read_tagged_frame(client, MAX_AUTH_FRAME_BYTES).await?;
    if tag != b'p' {
        return Err("expected PasswordMessage from client".to_owned());
    }
    let pw_bytes = match payload.iter().position(|&b| b == 0) {
        Some(nul) => &payload[..nul],
        None => &payload[..],
    };

    let matched: Option<(String, PgDsn)> =
        if bool::from(config.session_token.as_bytes().ct_eq(pw_bytes)) {
            let candidates = list_ghost_pg_candidates(&config.vault, &config.allowed_placeholders);
            select_candidate_for_database(candidates, &requested_database)
        } else {
            None
        };

    let Some((placeholder, upstream_dsn)) = matched else {
        send_pg_error_and_flush(
            client,
            "28P01",
            "password authentication failed for user \"hyp_ghost\"",
        )
        .await;
        return Err("local cleartext authentication failed".to_owned());
    };

    let auth_ok = build_auth_message(0, &[]);
    client
        .write_all(&auth_ok)
        .await
        .map_err(|err| format!("failed sending AuthenticationOk: {err}"))?;
    client
        .flush()
        .await
        .map_err(|err| format!("failed flushing AuthenticationOk: {err}"))?;

    Ok(AuthenticatedClient {
        placeholder,
        upstream_dsn,
        requested_database,
    })
}

fn build_default_root_store() -> RootCertStore {
    let mut store = RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    store.add_parsable_certificates(native.certs);
    store.add_parsable_certificates(webpki_root_certs::TLS_SERVER_ROOT_CERTS.iter().cloned());
    store
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UpstreamSslMode {
    RequireTls,
    Disable,
}

fn parse_upstream_sslmode(sslmode: Option<&str>) -> Result<UpstreamSslMode, String> {
    match sslmode {
        None => Ok(UpstreamSslMode::RequireTls),
        Some(mode)
            if mode.eq_ignore_ascii_case("require") || mode.eq_ignore_ascii_case("verify-full") =>
        {
            Ok(UpstreamSslMode::RequireTls)
        }
        Some(mode) if mode.eq_ignore_ascii_case("disable") => Ok(UpstreamSslMode::Disable),
        Some(other) => Err(format!(
            "unsupported or insecure upstream sslmode '{other}'; allowed values are 'require', 'verify-full', or 'disable'"
        )),
    }
}

fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1"
}

async fn connect_upstream(
    dsn: &PgDsn,
    custom_root_store: Option<&Arc<RootCertStore>>,
) -> Result<UpstreamStream, String> {
    let ssl_mode = parse_upstream_sslmode(dsn.sslmode.as_deref())?;

    let mut tcp = tokio::time::timeout(
        UPSTREAM_CONNECT_TIMEOUT,
        TcpStream::connect((dsn.host.as_str(), dsn.port)),
    )
    .await
    .map_err(|_| "timed out connecting to upstream postgres".to_owned())?
    .map_err(|err| format!("failed to connect to upstream postgres: {err}"))?;

    if ssl_mode == UpstreamSslMode::Disable {
        return Ok(UpstreamStream::Plain(tcp));
    }

    tokio::time::timeout(UPSTREAM_SSL_TIMEOUT, async {
        let ssl_request: [u8; 8] = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f];
        tcp.write_all(&ssl_request)
            .await
            .map_err(|err| format!("failed sending upstream SSLRequest: {err}"))?;
        tcp.flush()
            .await
            .map_err(|err| format!("failed flushing upstream SSLRequest: {err}"))?;

        let mut reply = [0u8; 1];
        tcp.read_exact(&mut reply)
            .await
            .map_err(|err| format!("failed reading upstream SSLRequest reply: {err}"))?;

        match reply[0] {
            b'S' => {
                let root_store = match custom_root_store {
                    Some(store) => Arc::clone(store),
                    None => Arc::new(build_default_root_store()),
                };
                let tls_config = ClientConfig::builder_with_provider(Arc::new(
                    rustls::crypto::aws_lc_rs::default_provider(),
                ))
                .with_safe_default_protocol_versions()
                .map_err(|err| format!("failed configuring upstream TLS versions: {err}"))?
                .with_root_certificates(root_store)
                .with_no_client_auth();

                let server_name = ServerName::try_from(dsn.host.clone())
                    .map_err(|_| "invalid upstream postgres server name for TLS".to_owned())?;
                let connector = TlsConnector::from(Arc::new(tls_config));
                let tls_stream = connector
                    .connect(server_name, tcp)
                    .await
                    .map_err(|err| format!("upstream postgres TLS handshake failed: {err}"))?;
                Ok(UpstreamStream::Tls(Box::new(tls_stream)))
            }
            b'N' => Err("upstream postgres refused TLS but sslmode requires it".to_owned()),
            other => Err(format!(
                "unexpected upstream SSLRequest reply byte: 0x{other:02x}"
            )),
        }
    })
    .await
    .map_err(|_| "timed out negotiating upstream postgres TLS".to_owned())?
}

struct UpstreamScramState {
    client_nonce: String,
    client_first_bare: String,
    expected_server_sig: Option<[u8; 32]>,
    verified_final: bool,
}

async fn authenticate_upstream_and_relay_startup(
    upstream: &mut UpstreamStream,
    client: &mut TcpStream,
    dsn: &PgDsn,
    fallback_database: &str,
) -> Result<u8, String> {
    let target_db = if dsn.database.is_empty() {
        fallback_database
    } else {
        dsn.database.as_str()
    };

    let startup = build_startup_message(&dsn.user, target_db);
    upstream
        .write_all(&startup)
        .await
        .map_err(|err| format!("failed sending upstream StartupMessage: {err}"))?;
    upstream
        .flush()
        .await
        .map_err(|err| format!("failed flushing upstream StartupMessage: {err}"))?;

    let password = dsn.password.clone();
    let is_tls = matches!(upstream, UpstreamStream::Tls(_));
    let allow_plain_cleartext = !is_tls
        && is_loopback_host(&dsn.host)
        && dsn
            .sslmode
            .as_deref()
            .is_some_and(|m| m.eq_ignore_ascii_case("disable"));
    let mut scram_state: Option<UpstreamScramState> = None;
    let mut auth_ok = false;

    loop {
        let (tag, payload) = read_tagged_frame(upstream, MAX_BACKEND_STARTUP_FRAME_BYTES).await?;
        match tag {
            b'R' => {
                if payload.len() < 4 {
                    return Err("truncated upstream Authentication frame".to_owned());
                }
                let auth_type =
                    u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                let body = &payload[4..];
                match auth_type {
                    0 => {
                        if let Some(ref st) = scram_state
                            && !st.verified_final
                        {
                            return Err(
                                "upstream sent AuthenticationOk without SCRAM server signature"
                                    .to_owned(),
                            );
                        }
                        auth_ok = true;
                    }
                    3 => {
                        if !is_tls && !allow_plain_cleartext {
                            return Err(
                                "refusing to send cleartext password over unencrypted upstream connection"
                                    .to_owned(),
                            );
                        }
                        let mut pw_buf = Zeroizing::new(Vec::with_capacity(password.len() + 1));
                        pw_buf.extend_from_slice(password.as_bytes());
                        pw_buf.push(0);
                        let msg = build_password_message(&pw_buf);
                        upstream
                            .write_all(&msg)
                            .await
                            .map_err(|err| format!("failed writing upstream password: {err}"))?;
                        upstream
                            .flush()
                            .await
                            .map_err(|err| format!("failed flushing upstream password: {err}"))?;
                    }
                    10 => {
                        let offered_scram = body
                            .split(|&b| b == 0)
                            .any(|m| m == SCRAM_MECHANISM.as_bytes());
                        if !offered_scram {
                            return Err(
                                "upstream postgres SASL does not offer SCRAM-SHA-256".to_owned()
                            );
                        }
                        let client_nonce = generate_random_nonce();
                        let client_first_bare = format!("n=,r={client_nonce}");
                        let client_first = format!("n,,{client_first_bare}");
                        let client_first_len = u32::try_from(client_first.len())
                            .map_err(|_| "SCRAM client-first too large".to_owned())?;

                        let mut init_payload =
                            Vec::with_capacity(SCRAM_MECHANISM.len() + 5 + client_first.len());
                        init_payload.extend_from_slice(SCRAM_MECHANISM.as_bytes());
                        init_payload.push(0);
                        init_payload.extend_from_slice(&client_first_len.to_be_bytes());
                        init_payload.extend_from_slice(client_first.as_bytes());

                        let msg = build_password_message(&init_payload);
                        upstream
                            .write_all(&msg)
                            .await
                            .map_err(|err| format!("failed sending upstream SASLInit: {err}"))?;
                        upstream
                            .flush()
                            .await
                            .map_err(|err| format!("failed flushing upstream SASLInit: {err}"))?;

                        scram_state = Some(UpstreamScramState {
                            client_nonce,
                            client_first_bare,
                            expected_server_sig: None,
                            verified_final: false,
                        });
                    }
                    11 => {
                        let state = scram_state.as_mut().ok_or_else(|| {
                            "unexpected upstream AuthenticationSASLContinue".to_owned()
                        })?;
                        let server_first = std::str::from_utf8(body)
                            .map_err(|_| "non-UTF8 upstream SCRAM server-first".to_owned())?;
                        let server_nonce = scram_attr(server_first, "r")
                            .ok_or_else(|| "missing upstream SCRAM nonce".to_owned())?;
                        if !server_nonce.starts_with(&state.client_nonce) {
                            return Err(
                                "upstream SCRAM nonce does not start with client nonce".to_owned()
                            );
                        }
                        let salt_b64 = scram_attr(server_first, "s")
                            .ok_or_else(|| "missing upstream SCRAM salt".to_owned())?;
                        let salt = BASE64_STANDARD
                            .decode(salt_b64)
                            .map_err(|_| "invalid base64 in upstream SCRAM salt".to_owned())?;
                        let iterations: u32 = scram_attr(server_first, "i")
                            .ok_or_else(|| "missing upstream SCRAM iterations".to_owned())?
                            .parse()
                            .map_err(|_| "invalid upstream SCRAM iterations".to_owned())?;
                        if iterations == 0 || iterations > MAX_UPSTREAM_SCRAM_ITERATIONS {
                            return Err("upstream SCRAM iteration count out of bounds".to_owned());
                        }

                        let client_final_without_proof = format!("c=biws,r={server_nonce}");
                        let (client_proof, server_sig) = compute_scram_proof_and_server_sig(
                            password.as_bytes(),
                            &salt,
                            iterations,
                            &state.client_first_bare,
                            server_first,
                            &client_final_without_proof,
                        );
                        state.expected_server_sig = Some(server_sig);

                        let client_final = Zeroizing::new(format!(
                            "{client_final_without_proof},p={}",
                            BASE64_STANDARD.encode(client_proof)
                        ));
                        let msg = build_password_message(client_final.as_bytes());
                        upstream.write_all(&msg).await.map_err(|err| {
                            format!("failed sending upstream SASLResponse: {err}")
                        })?;
                        upstream.flush().await.map_err(|err| {
                            format!("failed flushing upstream SASLResponse: {err}")
                        })?;
                    }
                    12 => {
                        let state = scram_state.as_mut().ok_or_else(|| {
                            "unexpected upstream AuthenticationSASLFinal".to_owned()
                        })?;
                        let expected_sig = state.expected_server_sig.ok_or_else(|| {
                            "upstream AuthenticationSASLFinal before continue".to_owned()
                        })?;
                        let server_final = std::str::from_utf8(body)
                            .map_err(|_| "non-UTF8 upstream SCRAM server-final".to_owned())?;
                        let v_b64 = scram_attr(server_final, "v")
                            .ok_or_else(|| "missing upstream SCRAM server verifier".to_owned())?;
                        let v_bytes = BASE64_STANDARD
                            .decode(v_b64)
                            .map_err(|_| "invalid base64 in upstream SCRAM verifier".to_owned())?;
                        if v_bytes.len() != 32 || !bool::from(v_bytes.ct_eq(&expected_sig)) {
                            return Err(
                                "upstream SCRAM server signature verification failed".to_owned()
                            );
                        }
                        state.verified_final = true;
                    }
                    other => {
                        return Err(format!(
                            "unsupported upstream postgres authentication type: {other}"
                        ));
                    }
                }
            }
            b'E' => {
                return Err("upstream postgres rejected startup/authentication".to_owned());
            }
            b'Z' => {
                if !auth_ok {
                    return Err("upstream sent ReadyForQuery before AuthenticationOk".to_owned());
                }
                let tx_status = payload.first().copied().unwrap_or(b'I');
                write_raw_tagged_frame(client, b'Z', &payload).await?;
                client
                    .flush()
                    .await
                    .map_err(|err| format!("failed flushing ReadyForQuery to client: {err}"))?;
                return Ok(tx_status);
            }
            other => {
                // Relay ParameterStatus ('S'), BackendKeyData ('K'), NoticeResponse ('N'), etc.
                write_raw_tagged_frame(client, other, &payload).await?;
            }
        }
    }
}

/// O(1)-memory streaming tracker for the backend `'Z'` (`ReadyForQuery`) transaction status byte.
struct BackendFrameTracker {
    header: [u8; 5],
    header_len: usize,
    current_tag: u8,
    remaining_payload: usize,
    expect_tx_byte: bool,
    tx_status: u8,
}

impl BackendFrameTracker {
    fn new(initial_tx_status: u8) -> Self {
        Self {
            header: [0u8; 5],
            header_len: 0,
            current_tag: 0,
            remaining_payload: 0,
            expect_tx_byte: false,
            tx_status: initial_tx_status,
        }
    }

    fn feed(&mut self, mut chunk: &[u8]) {
        while !chunk.is_empty() {
            if self.remaining_payload > 0 {
                if self.expect_tx_byte {
                    self.tx_status = chunk[0];
                    self.expect_tx_byte = false;
                }
                let skip = chunk.len().min(self.remaining_payload);
                self.remaining_payload -= skip;
                chunk = &chunk[skip..];
                continue;
            }

            let need = 5 - self.header_len;
            let take = chunk.len().min(need);
            self.header[self.header_len..self.header_len + take].copy_from_slice(&chunk[..take]);
            self.header_len += take;
            chunk = &chunk[take..];

            if self.header_len == 5 {
                self.header_len = 0;
                self.current_tag = self.header[0];
                let len = u32::from_be_bytes([
                    self.header[1],
                    self.header[2],
                    self.header[3],
                    self.header[4],
                ]) as usize;
                self.remaining_payload = len.saturating_sub(4);
                self.expect_tx_byte = self.current_tag == b'Z' && self.remaining_payload == 1;
            }
        }
    }

    fn tx_status(&self) -> u8 {
        self.tx_status
    }
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn verify_credential_still_valid(
    vault: &Arc<dyn SecretVault>,
    placeholder: &str,
) -> Result<(), &'static str> {
    match vault.get(placeholder) {
        Ok(_) => Ok(()),
        Err(VaultError::Expired { .. }) | Err(_) => Err(CREDENTIAL_EXPIRED_MSG),
    }
}

async fn handle_pg_connection(
    mut client: TcpStream,
    config: Arc<PgProxyConfig>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), String> {
    // 1. Client startup + Ghost SCRAM-SHA-256 (or cleartext fallback) authentication.
    let auth = tokio::time::timeout(LOCAL_AUTH_TIMEOUT, async {
        let Some(params) = read_client_startup(&mut client).await? else {
            return Ok::<Option<AuthenticatedClient>, String>(None);
        };

        let user = params
            .iter()
            .find(|(k, _)| k == "user")
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        let database = params
            .iter()
            .find(|(k, _)| k == "database")
            .map(|(_, v)| v.clone())
            .unwrap_or_else(|| user.to_owned());
        let use_cleartext = params
            .iter()
            .any(|(k, v)| k == "hyperion_auth" && v.eq_ignore_ascii_case("cleartext"));

        if user != GHOST_PG_USER {
            send_pg_error_and_flush(
                &mut client,
                "28P01",
                "password authentication failed for user \"hyp_ghost\"",
            )
            .await;
            return Err("unexpected local postgres user".to_owned());
        }

        let authed = if use_cleartext {
            authenticate_local_client_cleartext(&mut client, &config, database).await?
        } else {
            authenticate_local_client_scram(&mut client, &config, database).await?
        };
        Ok(Some(authed))
    })
    .await
    .map_err(|_| "timed out during local postgres handshake".to_owned())??;

    let Some(auth) = auth else {
        return Ok(());
    };

    // 2. Connect & authenticate to real upstream Postgres.
    let mut upstream = match connect_upstream(
        &auth.upstream_dsn,
        config.upstream_tls_root_store.as_ref(),
    )
    .await
    {
        Ok(stream) => stream,
        Err(err) => {
            warn!(error = %err, host = %auth.upstream_dsn.host, port = auth.upstream_dsn.port, "upstream postgres connect failed");
            send_pg_error_and_flush(
                &mut client,
                "08006",
                "Hyperion failed to connect to upstream Postgres",
            )
            .await;
            return Err(err);
        }
    };

    let initial_tx_status = match tokio::time::timeout(
        UPSTREAM_AUTH_TIMEOUT,
        authenticate_upstream_and_relay_startup(
            &mut upstream,
            &mut client,
            &auth.upstream_dsn,
            &auth.requested_database,
        ),
    )
    .await
    {
        Ok(Ok(tx)) => tx,
        Ok(Err(err)) => {
            warn!(error = %err, host = %auth.upstream_dsn.host, port = auth.upstream_dsn.port, "upstream postgres auth failed");
            send_pg_error_and_flush(
                &mut client,
                "08006",
                "Hyperion upstream Postgres authentication failed",
            )
            .await;
            return Err(err);
        }
        Err(_) => {
            send_pg_error_and_flush(
                &mut client,
                "08006",
                "Hyperion upstream Postgres handshake timed out",
            )
            .await;
            return Err("upstream postgres handshake timed out".to_owned());
        }
    };

    // Drop the parsed upstream DSN (and its Zeroizing password) immediately after upstream auth;
    // keep only non-secret session metadata for the remainder of the connection.
    let AuthenticatedClient {
        placeholder: matched_placeholder,
        upstream_dsn,
        requested_database,
    } = auth;
    let upstream_host_port = format!("{}:{}", upstream_dsn.host, upstream_dsn.port);
    let upstream_database = if upstream_dsn.database.is_empty() {
        requested_database
    } else {
        upstream_dsn.database.clone()
    };
    drop(upstream_dsn);

    // 3. Full-duplex proxy loop with destructive SQL Freeze-and-Escalate inspection.
    let (mut client_r, mut client_w) = tokio::io::split(client);
    let (mut upstream_r, mut upstream_w) = tokio::io::split(upstream);

    let mut client_buf: Vec<u8> = Vec::with_capacity(IO_CHUNK_BYTES);
    let mut client_chunk = [0u8; IO_CHUNK_BYTES];
    let mut upstream_chunk = [0u8; IO_CHUNK_BYTES];
    let mut backend_tracker = BackendFrameTracker::new(initial_tx_status);
    let max_client_buf = MAX_PG_FRAME_BYTES.saturating_add(5);

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            res = upstream_r.read(&mut upstream_chunk) => {
                match res {
                    Ok(0) => break,
                    Ok(n) => {
                        let data = &upstream_chunk[..n];
                        backend_tracker.feed(data);
                        client_w
                            .write_all(data)
                            .await
                            .map_err(|err| format!("failed forwarding upstream bytes to client: {err}"))?;
                    }
                    Err(err) => {
                        return Err(format!("upstream read error: {err}"));
                    }
                }
            }
            res = client_r.read(&mut client_chunk) => {
                match res {
                    Ok(0) => break,
                    Ok(n) => {
                        if client_buf.len().saturating_add(n) > max_client_buf {
                            send_pg_error_and_flush(
                                &mut client_w,
                                "54000",
                                "Hyperion postgres frame buffer limit exceeded",
                            )
                            .await;
                            return Err("client frame buffer exceeded limit".to_owned());
                        }
                        client_buf.extend_from_slice(&client_chunk[..n]);

                        loop {
                            let parsed = match parse_frontend_frame(&client_buf) {
                                Ok(Some((frame, consumed))) => {
                                    let action = match frame {
                                        PgFrontendFrame::SimpleQuery(sql) => {
                                            FrameInspection::SimpleQuery(sql.to_owned())
                                        }
                                        PgFrontendFrame::Parse { query, .. } => {
                                            FrameInspection::Parse(query.to_owned())
                                        }
                                        PgFrontendFrame::Other { tag, .. } => {
                                            FrameInspection::Other(tag)
                                        }
                                    };
                                    Some((action, consumed))
                                }
                                Ok(None) => None,
                                Err(err) => {
                                    send_pg_error_and_flush(
                                        &mut client_w,
                                        "08P01",
                                        "Hyperion rejected malformed Postgres wire frame",
                                    )
                                    .await;
                                    return Err(format!("malformed client frame: {err}"));
                                }
                            };

                            let Some((inspection, consumed)) = parsed else {
                                break;
                            };

                            let frame_bytes: Vec<u8> = client_buf.drain(..consumed).collect();

                            match inspection {
                                FrameInspection::Other(tag) => {
                                    upstream_w
                                        .write_all(&frame_bytes)
                                        .await
                                        .map_err(|err| format!("failed forwarding frame to upstream: {err}"))?;
                                    if tag == b'X' {
                                        let _ = upstream_w.flush().await;
                                        return Ok(());
                                    }
                                }
                                FrameInspection::SimpleQuery(sql) => {
                                    if let Err(msg) = verify_credential_still_valid(
                                        &config.vault,
                                        &matched_placeholder,
                                    ) {
                                        send_pg_error_and_flush(&mut client_w, "28000", msg).await;
                                        let _ = client_w.shutdown().await;
                                        return Err("database credential expired".to_owned());
                                    }
                                    if let Some(kind) = classify_destructive_sql(&sql) {
                                        let allowed = evaluate_destructive_sql(
                                            &config,
                                            &matched_placeholder,
                                            &upstream_host_port,
                                            &upstream_database,
                                            kind,
                                            &sql,
                                        )
                                        .await;
                                        if allowed {
                                            if let Err(msg) = verify_credential_still_valid(
                                                &config.vault,
                                                &matched_placeholder,
                                            ) {
                                                send_pg_error_and_flush(
                                                    &mut client_w,
                                                    "28000",
                                                    msg,
                                                )
                                                .await;
                                                let _ = client_w.shutdown().await;
                                                return Err(
                                                    "database credential expired during escalation"
                                                        .to_owned(),
                                                );
                                            }
                                            upstream_w
                                                .write_all(&frame_bytes)
                                                .await
                                                .map_err(|err| format!("failed forwarding approved SQL: {err}"))?;
                                        } else {
                                            let err_frame = build_error_response(
                                                "42501",
                                                "Hyperion policy blocked destructive SQL mutation",
                                            );
                                            let ready = build_ready_for_query(backend_tracker.tx_status());
                                            client_w
                                                .write_all(&err_frame)
                                                .await
                                                .map_err(|err| format!("failed writing blocked SQL error: {err}"))?;
                                            client_w
                                                .write_all(&ready)
                                                .await
                                                .map_err(|err| format!("failed writing ReadyForQuery: {err}"))?;
                                            client_w
                                                .flush()
                                                .await
                                                .map_err(|err| format!("failed flushing blocked SQL error: {err}"))?;
                                        }
                                    } else {
                                        upstream_w
                                            .write_all(&frame_bytes)
                                            .await
                                            .map_err(|err| format!("failed forwarding SQL query: {err}"))?;
                                    }
                                }
                                FrameInspection::Parse(sql) => {
                                    if let Err(msg) = verify_credential_still_valid(
                                        &config.vault,
                                        &matched_placeholder,
                                    ) {
                                        send_pg_error_and_flush(&mut client_w, "28000", msg).await;
                                        let _ = client_w.shutdown().await;
                                        return Err("database credential expired".to_owned());
                                    }
                                    if let Some(kind) = classify_destructive_sql(&sql) {
                                        let allowed = evaluate_destructive_sql(
                                            &config,
                                            &matched_placeholder,
                                            &upstream_host_port,
                                            &upstream_database,
                                            kind,
                                            &sql,
                                        )
                                        .await;
                                        if allowed {
                                            if let Err(msg) = verify_credential_still_valid(
                                                &config.vault,
                                                &matched_placeholder,
                                            ) {
                                                send_pg_error_and_flush(
                                                    &mut client_w,
                                                    "28000",
                                                    msg,
                                                )
                                                .await;
                                                let _ = client_w.shutdown().await;
                                                return Err(
                                                    "database credential expired during escalation"
                                                        .to_owned(),
                                                );
                                            }
                                            upstream_w
                                                .write_all(&frame_bytes)
                                                .await
                                                .map_err(|err| format!("failed forwarding approved Parse: {err}"))?;
                                        } else {
                                            // Reply with ErrorResponse + ReadyForQuery and close the
                                            // connection cleanly so pipelined Bind/Execute/Sync frames
                                            // can never desynchronize the extended-query protocol.
                                            let err_frame = build_error_response(
                                                "42501",
                                                "Hyperion policy blocked destructive SQL mutation",
                                            );
                                            let ready = build_ready_for_query(backend_tracker.tx_status());
                                            client_w
                                                .write_all(&err_frame)
                                                .await
                                                .map_err(|err| format!("failed writing blocked Parse error: {err}"))?;
                                            client_w
                                                .write_all(&ready)
                                                .await
                                                .map_err(|err| format!("failed writing ReadyForQuery: {err}"))?;
                                            client_w
                                                .flush()
                                                .await
                                                .map_err(|err| format!("failed flushing blocked Parse error: {err}"))?;
                                            let _ = client_w.shutdown().await;
                                            return Ok(());
                                        }
                                    } else {
                                        upstream_w
                                            .write_all(&frame_bytes)
                                            .await
                                            .map_err(|err| format!("failed forwarding Parse frame: {err}"))?;
                                    }
                                }
                            }
                        }
                    }
                    Err(err) => {
                        return Err(format!("client read error: {err}"));
                    }
                }
            }
        }
    }

    Ok(())
}

enum FrameInspection {
    SimpleQuery(String),
    Parse(String),
    Other(u8),
}

async fn evaluate_destructive_sql(
    config: &PgProxyConfig,
    matched_placeholder: &str,
    upstream_host_port: &str,
    upstream_database: &str,
    kind: hyperion_core::pg_sql::SqlMutationKind,
    sql: &str,
) -> bool {
    let started_at = Instant::now();
    let ts_ms = current_time_ms();
    let request_id = generate_id("pg");
    let path = format!("/{upstream_database}/{}", kind.as_str());

    let freeze_req = FreezeRequest {
        method: "SQL".to_owned(),
        host: upstream_host_port.to_owned(),
        path: path.clone(),
        rule_id: Some(kind.rule_id().to_owned()),
        rule_description: Some(format!("Destructive SQL mutation: {}", kind.as_str())),
        ghost_placeholders: vec![matched_placeholder.to_owned()],
        headers: BTreeMap::from([
            ("x-hyperion-protocol".to_owned(), "postgres".to_owned()),
            ("x-hyperion-sql-kind".to_owned(), kind.as_str().to_owned()),
        ]),
        body: sql.as_bytes().to_vec(),
        timeout_secs: config.escalation_timeout_secs,
    };

    // Only explicit Approve is allowed for SQL; Edit is rejected fail-closed so unedited SQL
    // can never be forwarded when an operator attempted to edit the query.
    let (allowed, escalation_id, escalation_status, audit_error) =
        match config.coordinator.freeze(freeze_req).await {
            Ok(outcome) => match outcome.resolution {
                FreezeResolution::Approve => (
                    true,
                    Some(outcome.escalation_id),
                    Some(outcome.status),
                    None,
                ),
                FreezeResolution::Edit { .. } => (
                    false,
                    Some(outcome.escalation_id),
                    Some(EscalationStatus::Denied),
                    Some("SQL escalation edit is not supported; failing closed".to_owned()),
                ),
                FreezeResolution::Deny { .. }
                | FreezeResolution::TimedOut
                | FreezeResolution::Cancelled => (
                    false,
                    Some(outcome.escalation_id),
                    Some(outcome.status),
                    Some(
                        outcome
                            .reason
                            .unwrap_or_else(|| "destructive SQL blocked by operator".to_owned()),
                    ),
                ),
            },
            Err(err) => (
                false,
                None,
                Some(EscalationStatus::Cancelled),
                Some(format!("escalation failed closed: {err}")),
            ),
        };

    let event = AuditEvent {
        id: request_id,
        ts_ms,
        method: "SQL".to_owned(),
        host: upstream_host_port.to_owned(),
        path,
        action: PolicyAction::Freeze,
        rule_id: Some(kind.rule_id().to_owned()),
        ghost_placeholders: vec![matched_placeholder.to_owned()],
        status_code: None,
        escalation_id,
        escalation_status,
        latency_ms: Some(elapsed_ms(started_at)),
        error: audit_error,
        lease_id: None,
    };

    if let Err(err) = config.ledger.record_audit_event(&event) {
        error!(error = %err, "failed to record postgres SQL audit event");
    }
    config.coordinator.publish_audit_event(event);

    allowed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scram_sha256_matches_rfc_7677_test_vector() {
        // RFC 7677 Section 3 example:
        // password = "pencil"
        // salt = "W22ZaJ0SNY7soEsUEjb6gQ=="
        // iterations = 4096
        let password = b"pencil";
        let salt = BASE64_STANDARD
            .decode("W22ZaJ0SNY7soEsUEjb6gQ==")
            .expect("decode salt");
        let iterations = 4096;

        let client_first_bare = "n=user,r=rOprNGfwEbeRWgbNEkqO";
        let server_first = "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
        let client_final_without_proof =
            "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0";

        let (client_proof, server_sig) = compute_scram_proof_and_server_sig(
            password,
            &salt,
            iterations,
            client_first_bare,
            server_first,
            client_final_without_proof,
        );

        assert_eq!(
            BASE64_STANDARD.encode(client_proof),
            "dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="
        );
        assert_eq!(
            BASE64_STANDARD.encode(server_sig),
            "6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="
        );
    }

    #[test]
    fn pbkdf2_zero_iterations_returns_zero_without_panicking() {
        assert_eq!(pbkdf2_hmac_sha256(b"password", b"salt", 0), [0u8; 32]);
    }

    #[test]
    fn backend_frame_tracker_tracks_ready_for_query_across_chunks() {
        let mut tracker = BackendFrameTracker::new(b'I');
        // ParameterStatus ('S', len=10, 6 bytes payload) + ReadyForQuery ('Z', len=5, b'T')
        let mut stream = vec![b'S', 0, 0, 0, 10, b'a', 0, b'b', 0, b'c', 0];
        stream.extend_from_slice(&[b'Z', 0, 0, 0, 5, b'T']);

        // Feed 1 byte at a time to exercise chunk-boundary handling.
        for byte in stream {
            tracker.feed(&[byte]);
        }
        assert_eq!(tracker.tx_status(), b'T');

        tracker.feed(&[b'Z', 0, 0, 0, 5, b'E']);
        assert_eq!(tracker.tx_status(), b'E');
    }

    #[test]
    fn parse_upstream_sslmode_is_strict_and_rejects_downgrade_modes() {
        assert_eq!(
            parse_upstream_sslmode(None),
            Ok(UpstreamSslMode::RequireTls)
        );
        assert_eq!(
            parse_upstream_sslmode(Some("require")),
            Ok(UpstreamSslMode::RequireTls)
        );
        assert_eq!(
            parse_upstream_sslmode(Some("VERIFY-FULL")),
            Ok(UpstreamSslMode::RequireTls)
        );
        assert_eq!(
            parse_upstream_sslmode(Some("disable")),
            Ok(UpstreamSslMode::Disable)
        );
        assert!(parse_upstream_sslmode(Some("prefer")).is_err());
        assert!(parse_upstream_sslmode(Some("allow")).is_err());
        assert!(parse_upstream_sslmode(Some("verify-ca")).is_err());
        assert!(parse_upstream_sslmode(Some("requrie")).is_err());
    }

    #[test]
    fn loopback_host_detection_matches_only_loopback() {
        assert!(is_loopback_host("127.0.0.1"));
        assert!(is_loopback_host("::1"));
        assert!(is_loopback_host("localhost"));
        assert!(is_loopback_host("LOCALHOST"));
        assert!(!is_loopback_host("db.internal"));
        assert!(!is_loopback_host("10.0.0.1"));
    }

    #[test]
    fn allowed_placeholders_scopes_vault_candidates() {
        use hyperion_core::{InMemoryVault, SecretValue};

        let vault = Arc::new(InMemoryVault::new());
        vault
            .set(
                "HYP_GHOST_DB_ALLOWED",
                SecretValue::new("postgres://u:p@127.0.0.1:5432/app?sslmode=disable"),
            )
            .expect("set allowed");
        vault
            .set(
                "HYP_GHOST_DB_OTHER",
                SecretValue::new("postgres://u:p@127.0.0.1:5432/other?sslmode=disable"),
            )
            .expect("set other");

        let dyn_vault: Arc<dyn SecretVault> = vault;
        let allow = BTreeSet::from(["HYP_GHOST_DB_ALLOWED".to_owned()]);
        let scoped = list_ghost_pg_candidates(&dyn_vault, &allow);
        assert_eq!(scoped.len(), 1);
        assert_eq!(scoped[0].0, "HYP_GHOST_DB_ALLOWED");

        let empty = BTreeSet::new();
        assert!(list_ghost_pg_candidates(&dyn_vault, &empty).is_empty());
    }

    #[tokio::test]
    async fn session_token_auth_expiry_recheck_edit_rejection_and_parse_denial_close() {
        use hyperion_core::{
            CapabilityTokenService, DecisionAction, DecisionRequest, InMemoryVault, SecretValue,
            WsServerEvent,
        };

        // Minimal mock upstream Postgres server accepting cleartext auth on loopback.
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
        let upstream_port = upstream_listener.local_addr().expect("addr").port();
        let upstream_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = upstream_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 512];
                    let _ = sock.read(&mut buf).await; // StartupMessage
                    // Request cleartext password (allowed on loopback + sslmode=disable).
                    let _ = sock.write_all(&build_auth_message(3, &[])).await;
                    let _ = read_tagged_frame(&mut sock, MAX_AUTH_FRAME_BYTES).await;
                    let _ = sock.write_all(&build_auth_message(0, &[])).await;
                    let _ = sock.write_all(&build_ready_for_query(b'I')).await;
                    let _ = sock.flush().await;

                    while let Ok((tag, _payload)) = read_tagged_frame(&mut sock, 4096).await {
                        if tag == b'X' {
                            break;
                        }
                        // Reply with ReadyForQuery for any forwarded safe query.
                        let _ = sock.write_all(&build_ready_for_query(b'I')).await;
                        let _ = sock.flush().await;
                    }
                });
            }
        });

        let mem_vault = Arc::new(InMemoryVault::new());
        mem_vault
            .set(
                "HYP_GHOST_DB",
                SecretValue::new(format!(
                    "postgres://realuser:realpass@127.0.0.1:{upstream_port}/app?sslmode=disable"
                )),
            )
            .expect("set secret");

        let ledger = Arc::new(AuditLedger::open_in_memory().expect("ledger"));
        let tokens = Arc::new(CapabilityTokenService::generate());
        let coordinator = Arc::new(EscalationCoordinator::new(Arc::clone(&ledger), tokens));

        let session_tok = "high_entropy_session_token_value_123456".to_owned();
        let handle = start_pg_proxy(PgProxyConfig {
            bind_addr: "127.0.0.1:0".parse().expect("bind addr"),
            vault: Arc::clone(&mem_vault) as Arc<dyn SecretVault>,
            coordinator: Arc::clone(&coordinator),
            ledger: Arc::clone(&ledger),
            escalation_timeout_secs: 5,
            upstream_tls_root_store: None,
            session_token: Zeroizing::new(session_tok.clone()),
            allowed_placeholders: BTreeSet::from(["HYP_GHOST_DB".to_owned()]),
        })
        .await
        .expect("start proxy");

        // Helper: cleartext startup + password handshake.
        async fn connect_cleartext(addr: SocketAddr, password: &str) -> (TcpStream, u8, Vec<u8>) {
            let mut stream = TcpStream::connect(addr).await.expect("connect");
            let mut startup = Vec::new();
            startup.extend_from_slice(&[0, 0, 0, 0]);
            startup.extend_from_slice(&hyperion_core::pg_sql::PG_PROTOCOL_V3.to_be_bytes());
            startup
                .extend_from_slice(b"user\0hyp_ghost\0database\0app\0hyperion_auth\0cleartext\0\0");
            let len = (startup.len() as u32).to_be_bytes();
            startup[0..4].copy_from_slice(&len);
            stream.write_all(&startup).await.expect("write startup");
            let (tag, _) = read_tagged_frame(&mut stream, 4096)
                .await
                .expect("auth req");
            assert_eq!(tag, b'R');

            let mut pw = password.as_bytes().to_vec();
            pw.push(0);
            let pw_msg = build_password_message(&pw);
            stream.write_all(&pw_msg).await.expect("write pw");
            let (tag, payload) = read_tagged_frame(&mut stream, 4096)
                .await
                .expect("auth resp");
            (stream, tag, payload)
        }

        // 1. Public placeholder name MUST be rejected when session_token is set.
        let (_bad, tag, _payload) = connect_cleartext(handle.local_addr, "HYP_GHOST_DB").await;
        assert_eq!(tag, b'E');

        // 2. Valid session_token succeeds; Edit resolution is rejected fail-closed for SQL.
        let (mut client, tag, _) = connect_cleartext(handle.local_addr, &session_tok).await;
        assert_eq!(tag, b'R');
        let (tag, _) = read_tagged_frame(&mut client, 4096).await.expect("ready");
        assert_eq!(tag, b'Z');

        let mut esc_rx = coordinator.subscribe();
        let coord_clone = Arc::clone(&coordinator);
        let resolver = tokio::spawn(async move {
            while let Ok(ev) = esc_rx.recv().await {
                if let WsServerEvent::EscalationCreated { escalation } = ev {
                    let _ = coord_clone.decide_as_operator(
                        &escalation.id,
                        DecisionRequest {
                            action: DecisionAction::Edit,
                            edited_headers: None,
                            edited_body: Some("SELECT 1".to_owned()),
                            reason: None,
                            remember_session: false,
                        },
                        current_time_ms(),
                    );
                    break;
                }
            }
        });

        // Send SimpleQuery DROP TABLE -> operator clicks Edit -> must be rejected with 42501.
        let mut q = vec![b'Q'];
        let sql = b"DROP TABLE users;\0";
        q.extend_from_slice(&((4 + sql.len()) as u32).to_be_bytes());
        q.extend_from_slice(sql);
        client.write_all(&q).await.expect("write Q");

        let (tag, err_payload) = read_tagged_frame(&mut client, 4096).await.expect("err");
        assert_eq!(tag, b'E');
        assert!(err_payload.windows(6).any(|w| w == b"C42501"));
        let (tag, _) = read_tagged_frame(&mut client, 4096).await.expect("ready");
        assert_eq!(tag, b'Z');
        let _ = resolver.await;

        // 3. Denied Extended Query ('P') returns ErrorResponse + ReadyForQuery and closes conn.
        let mut esc_rx2 = coordinator.subscribe();
        let coord_clone2 = Arc::clone(&coordinator);
        let resolver2 = tokio::spawn(async move {
            while let Ok(ev) = esc_rx2.recv().await {
                if let WsServerEvent::EscalationCreated { escalation } = ev {
                    let _ = coord_clone2.decide_as_operator(
                        &escalation.id,
                        DecisionRequest {
                            action: DecisionAction::Deny,
                            edited_headers: None,
                            edited_body: None,
                            reason: Some("nope".to_owned()),
                            remember_session: false,
                        },
                        current_time_ms(),
                    );
                    break;
                }
            }
        });

        let mut p = vec![b'P'];
        let parse_payload = b"s1\0TRUNCATE TABLE users\0\0\0";
        p.extend_from_slice(&((4 + parse_payload.len()) as u32).to_be_bytes());
        p.extend_from_slice(parse_payload);
        client.write_all(&p).await.expect("write P");

        let (tag, err_payload) = read_tagged_frame(&mut client, 4096).await.expect("err");
        assert_eq!(tag, b'E');
        assert!(err_payload.windows(6).any(|w| w == b"C42501"));
        let (tag, _) = read_tagged_frame(&mut client, 4096).await.expect("ready");
        assert_eq!(tag, b'Z');
        // Next read must observe EOF (connection cleanly closed).
        let mut eof_buf = [0u8; 8];
        let n = client.read(&mut eof_buf).await.expect("eof read");
        assert_eq!(n, 0);
        let _ = resolver2.await;

        // 4. Mid-session credential expiry/removal returns 28000 and closes connection.
        let (mut client2, tag, _) = connect_cleartext(handle.local_addr, &session_tok).await;
        assert_eq!(tag, b'R');
        let (tag, _) = read_tagged_frame(&mut client2, 4096).await.expect("ready");
        assert_eq!(tag, b'Z');

        // Remove/expire the secret from vault mid-session.
        mem_vault.remove("HYP_GHOST_DB").expect("remove secret");

        let mut q2 = vec![b'Q'];
        let sql2 = b"SELECT 1;\0";
        q2.extend_from_slice(&((4 + sql2.len()) as u32).to_be_bytes());
        q2.extend_from_slice(sql2);
        client2.write_all(&q2).await.expect("write Q2");

        let (tag, err_payload) = read_tagged_frame(&mut client2, 4096).await.expect("err2");
        assert_eq!(tag, b'E');
        assert!(err_payload.windows(6).any(|w| w == b"C28000"));
        let n = client2.read(&mut eof_buf).await.expect("eof read2");
        assert_eq!(n, 0);

        handle.shutdown().await;
        upstream_task.abort();
    }
}
