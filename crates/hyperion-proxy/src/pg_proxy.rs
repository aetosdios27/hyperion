use std::collections::{BTreeMap, HashMap};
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
    MAX_PG_FRAME_BYTES, MAX_PG_STARTUP_BYTES, PgDsn, PgFrontendFrame, PgStartupPacket, SqlFocus,
    SqlIndeterminate, SqlRisk, assess_sql, build_error_response, build_ready_for_query,
    build_startup_message_with, parse_frontend_frame, parse_postgres_dsn, parse_startup_packet,
    redact_sql_preview, sql_focus, sql_may_start_copy, unsupported_pg_option,
};
use hyperion_core::{AuditEvent, AuditLedger, EscalationStatus, PolicyAction, SecretVault};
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
    EscalationCoordinator, FreezeRequest, FreezeResolution, PROTOCOL_HEADER, current_time_ms,
    generate_id,
};

type HmacSha256 = Hmac<Sha256>;

/// Escalation header carrying the redacted statement an approval card leads with.
pub const SQL_STATEMENT_HEADER: &str = "x-hyperion-sql-statement";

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
const CREDENTIAL_EXPIRED_MSG: &str = "Hyperion lease expired";
/// How often an open session re-checks its credential (deadline enforcement for idle/COPY).
const CREDENTIAL_RECHECK_INTERVAL: Duration = Duration::from_secs(1);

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
    /// The single `HYP_GHOST_*` placeholder this listener serves. Each granted DSN gets its own
    /// listener, so routing never depends on the client-chosen database name.
    pub placeholder: String,
    /// The local user this listener accepts (`hyp_ghost_<dsn_id>`, see
    /// [`hyperion_core::ghost_pg_user_for`]); any other startup user is rejected.
    pub ghost_user: String,
    /// Host scope of the placeholder (`[secrets.<NAME>] hosts`, including scopes restored from
    /// signed lease bundles). When set, the DSN's upstream host must match it or the client is
    /// refused before Hyperion dials anything.
    pub upstream_host_scope: Option<Vec<String>>,
    /// `[defaults] pg_freeze_writes`: also hold routine writes and row locks for approval.
    pub freeze_writes: bool,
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
                changed = shutdown_rx.changed() => {
                    // A dropped handle closes the channel: treat that as shutdown too.
                    if changed.is_err() || *shutdown_rx.borrow() {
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

/// Splits the GS2 header off a client-first-message. Hyperion advertises SCRAM-SHA-256 without
/// channel binding and accepts no authzid, so the header must be exactly `n,,` or `y,,`.
fn strip_gs2_header(client_first: &str) -> Option<(&'static str, &str)> {
    let (header, bare) = if let Some(bare) = client_first.strip_prefix("n,,") {
        ("n,,", bare)
    } else {
        ("y,,", client_first.strip_prefix("y,,")?)
    };
    if bare.is_empty() || !scram_attrs_unique(bare) {
        return None;
    }
    Some((header, bare))
}

/// Every SCRAM attribute is `k=v` with a single-letter key, and no key repeats.
fn scram_attrs_unique(msg: &str) -> bool {
    let mut seen = [false; 128];
    for part in msg.split(',') {
        let Some((k, _)) = part.split_once('=') else {
            return false;
        };
        let [key] = k.as_bytes() else {
            return false;
        };
        let Some(slot) = seen.get_mut(usize::from(*key)) else {
            return false;
        };
        if *slot {
            return false;
        }
        *slot = true;
    }
    true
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

pub(crate) enum UpstreamStream {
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

/// Resolves this listener's single granted DSN. The client may name the DSN's database or
/// none; any other database is rejected rather than silently rerouted.
fn resolve_granted_dsn(
    vault: &Arc<dyn SecretVault>,
    placeholder: &str,
    requested_database: Option<&str>,
    host_scope: Option<&[String]>,
) -> Option<(String, PgDsn)> {
    let secret = vault.get(placeholder).ok()?;
    let dsn = parse_postgres_dsn(secret.expose())?;
    if let Some(scope) = host_scope
        && !scope
            .iter()
            .any(|pattern| hyperion_core::host_matches_pattern(&dsn.host, pattern))
    {
        return None;
    }
    match requested_database {
        Some(db) if !db.is_empty() && db != dsn.effective_database() => None,
        _ => Some((placeholder.to_owned(), dsn)),
    }
}

async fn authenticate_local_client_scram(
    client: &mut TcpStream,
    config: &PgProxyConfig,
    requested_database: Option<String>,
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
    let (gs2_header, client_first_bare) =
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

    if !scram_attrs_unique(client_final) {
        return Err("duplicate or malformed SCRAM attributes".to_owned());
    }
    if scram_attr(client_final_without_proof, "r") != Some(combined_nonce.as_str()) {
        return Err("SCRAM nonce mismatch".to_owned());
    }
    // Channel-binding field must echo the client-first GS2 header (no binding data).
    if scram_attr(client_final_without_proof, "c")
        != Some(BASE64_STANDARD.encode(gs2_header).as_str())
    {
        return Err("SCRAM channel-binding mismatch".to_owned());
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
            resolve_granted_dsn(
                &config.vault,
                &config.placeholder,
                requested_database.as_deref(),
                config.upstream_host_scope.as_deref(),
            )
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
    })
}

async fn authenticate_local_client_cleartext(
    client: &mut TcpStream,
    config: &PgProxyConfig,
    requested_database: Option<String>,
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
    // The cleartext frame carries the per-run token: wipe it once compared.
    let payload = Zeroizing::new(payload);
    let pw_bytes = match payload.iter().position(|&b| b == 0) {
        Some(nul) => &payload[..nul],
        None => &payload[..],
    };

    let matched: Option<(String, PgDsn)> =
        if bool::from(config.session_token.as_bytes().ct_eq(pw_bytes)) {
            resolve_granted_dsn(
                &config.vault,
                &config.placeholder,
                requested_database.as_deref(),
                config.upstream_host_scope.as_deref(),
            )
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
    })
}

pub(crate) fn build_default_root_store() -> RootCertStore {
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
    client_params: &[(String, String)],
) -> Result<u8, String> {
    let target_db = dsn.effective_database();

    let startup = build_startup_message_with(&dsn.user, target_db, client_params);
    upstream
        .write_all(&startup)
        .await
        .map_err(|err| format!("failed sending upstream StartupMessage: {err}"))?;
    upstream
        .flush()
        .await
        .map_err(|err| format!("failed flushing upstream StartupMessage: {err}"))?;

    let password = dsn.password.clone();
    // Cleartext over a plaintext socket only when the *connected peer* is loopback, not
    // whatever the DSN hostname claims.
    let peer_is_loopback = match upstream {
        UpstreamStream::Plain(tcp) => tcp.peer_addr().is_ok_and(|a| a.ip().is_loopback()),
        UpstreamStream::Tls(_) => false,
    };
    let allow_plain_cleartext = peer_is_loopback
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
                        if !matches!(upstream, UpstreamStream::Tls(_)) && !allow_plain_cleartext {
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
                        if !scram_attrs_unique(server_first) {
                            return Err(
                                "duplicate attribute in upstream SCRAM server-first".to_owned()
                            );
                        }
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
                        if !scram_attrs_unique(server_final) {
                            return Err(
                                "duplicate attribute in upstream SCRAM server-final".to_owned()
                            );
                        }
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
    /// ReadyForQuery messages seen (one per client Sync / Query / FunctionCall cycle).
    ready_count: u64,
    /// Cycle index (`ready_count` at the time) of each ErrorResponse not yet taken.
    error_cycles: Vec<u64>,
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
            ready_count: 0,
            error_cycles: Vec::new(),
        }
    }

    /// Cycles that reported an error since the last call (deduplicated, bounded).
    fn take_error_cycles(&mut self) -> Vec<u64> {
        std::mem::take(&mut self.error_cycles)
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
                match self.current_tag {
                    b'E' if self.error_cycles.last() != Some(&self.ready_count) => {
                        self.error_cycles.push(self.ready_count);
                    }
                    b'Z' => self.ready_count = self.ready_count.saturating_add(1),
                    _ => {}
                }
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

/// Digest identifying the exact upstream credential a session authenticated with.
fn dsn_digest(dsn: &PgDsn) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in [
        dsn.user.as_bytes(),
        dsn.password.as_bytes(),
        dsn.host.as_bytes(),
        &dsn.port.to_be_bytes(),
        dsn.effective_database().as_bytes(),
    ] {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// The session stays valid only while the placeholder still resolves, unexpired, to the very
/// credential the session authenticated with. A replaced (renewed or rotated) credential ends
/// sessions opened with the old one.
fn verify_credential_still_valid(
    vault: &Arc<dyn SecretVault>,
    placeholder: &str,
    authenticated: &[u8; 32],
) -> Result<(), &'static str> {
    let Ok(secret) = vault.get(placeholder) else {
        return Err(CREDENTIAL_EXPIRED_MSG);
    };
    match parse_postgres_dsn(secret.expose()) {
        Some(dsn) if dsn_digest(&dsn) == *authenticated => Ok(()),
        _ => Err(CREDENTIAL_EXPIRED_MSG),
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
            return Ok::<Option<(AuthenticatedClient, Vec<(String, String)>)>, String>(None);
        };

        let user = params
            .iter()
            .find(|(k, _)| k == "user")
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        let database = params
            .iter()
            .find(|(k, _)| k == "database")
            .map(|(_, v)| v.clone());
        let use_cleartext = params
            .iter()
            .any(|(k, v)| k == "hyperion_auth" && v.eq_ignore_ascii_case("cleartext"));

        if !bool::from(user.as_bytes().ct_eq(config.ghost_user.as_bytes())) {
            send_pg_error_and_flush(&mut client, "28P01", "password authentication failed").await;
            return Err("unexpected local postgres user".to_owned());
        }

        let authed = if use_cleartext {
            authenticate_local_client_cleartext(&mut client, &config, database).await?
        } else {
            authenticate_local_client_scram(&mut client, &config, database).await?
        };
        Ok(Some((authed, params)))
    })
    .await
    .map_err(|_| "timed out during local postgres handshake".to_owned())??;

    let Some((auth, client_params)) = auth else {
        return Ok(());
    };

    // Say why before dialling, rather than drop the option or fail with a generic error.
    if let Some(reason) = unsupported_pg_option(&auth.upstream_dsn) {
        let message = format!(
            "Hyperion cannot use the database URL stored for {}: {reason}",
            auth.placeholder
        );
        send_pg_error_and_flush(&mut client, "08004", &message).await;
        return Err(message);
    }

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
            &client_params,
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
    } = auth;
    let upstream_host_port = format!("{}:{}", upstream_dsn.host, upstream_dsn.port);
    let upstream_database = upstream_dsn.effective_database().to_owned();
    let credential_digest = dsn_digest(&upstream_dsn);
    drop(upstream_dsn);

    // 3. Full-duplex relay. Every frontend frame is inspected in order; risky SQL is approved
    //    per execution (simple Query, or extended-protocol Execute), never per preparation.
    let session = RelaySession {
        config: &config,
        placeholder: matched_placeholder,
        upstream_host_port,
        upstream_database,
        credential_digest,
    };
    let (mut client_r, mut client_w) = tokio::io::split(client);
    let (mut upstream_r, mut upstream_w) = tokio::io::split(upstream);

    let mut budget = BufferBudget::default();
    let mut client_buf: Vec<u8> = Vec::with_capacity(IO_CHUNK_BYTES);
    let mut client_chunk = [0u8; IO_CHUNK_BYTES];
    let mut upstream_chunk = [0u8; IO_CHUNK_BYTES];
    let mut backend_tracker = BackendFrameTracker::new(initial_tx_status);
    let mut prepared = PreparedState::default();
    let max_client_buf = MAX_PG_FRAME_BYTES.saturating_add(5);
    let mut ttl_watchdog = tokio::time::interval(CREDENTIAL_RECHECK_INTERVAL);
    ttl_watchdog.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            changed = shutdown_rx.changed() => {
                // A dropped handle closes the channel: treat that as shutdown too.
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = ttl_watchdog.tick() => {
                // Idle sessions and COPY streams still end at the credential's deadline.
                if session.credential_expired() {
                    send_pg_error_and_flush(&mut client_w, "28000", CREDENTIAL_EXPIRED_MSG).await;
                    let _ = client_w.shutdown().await;
                    let _ = upstream_w.shutdown().await;
                    return Err("database credential expired".to_owned());
                }
            }
            res = upstream_r.read(&mut upstream_chunk) => {
                match res {
                    Ok(0) => break,
                    Ok(n) => {
                        let data = &upstream_chunk[..n];
                        backend_tracker.feed(data);
                        // PostgreSQL discards extended-protocol messages after an error until
                        // Sync, so names (re)defined in a failed cycle may not exist as recorded.
                        for cycle in backend_tracker.take_error_cycles() {
                            prepared.invalidate_cycle(cycle);
                        }
                        prepared.confirm_through(backend_tracker.ready_count);
                        client_w
                            .write_all(data)
                            .await
                            .map_err(|err| format!("failed forwarding upstream bytes to client: {err}"))?;
                    }
                    Err(err) => return Err(format!("upstream read error: {err}")),
                }
            }
            res = client_r.read(&mut client_chunk) => {
                let n = match res {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(err) => return Err(format!("client read error: {err}")),
                };
                if client_buf.len().saturating_add(n) > max_client_buf || !budget.reserve(n) {
                    send_pg_error_and_flush(
                        &mut client_w,
                        "53200",
                        "Hyperion postgres buffer limit exceeded",
                    )
                    .await;
                    return Err("client frame buffer exceeded limit".to_owned());
                }
                client_buf.extend_from_slice(&client_chunk[..n]);

                loop {
                    let (inspection, consumed) = match parse_frontend_frame(&client_buf) {
                        // Charge the frame and its inspection copy before allocating the copy.
                        Ok(Some((_, consumed))) if !budget.reserve(consumed) => {
                            send_pg_error_and_flush(
                                &mut client_w,
                                "53200",
                                "Hyperion postgres buffer limit exceeded",
                            )
                            .await;
                            return Err("client frame buffer exceeded limit".to_owned());
                        }
                        Ok(Some((frame, consumed))) => (FrameInspection::from_frame(&frame), consumed),
                        Ok(None) => break,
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
                    // The frame (and the inspection's copy of its text) stay charged to the
                    // shared budget until forwarded or rejected.
                    let frame_bytes: Vec<u8> = client_buf.drain(..consumed).collect();
                    client_buf.shrink_to(RETAINED_CLIENT_BUF_BYTES);

                    let gate = match &inspection {
                        FrameInspection::SimpleQuery(sql) => {
                            // A simple Query destroys the unnamed statement and portal.
                            prepared.forget_unnamed();
                            Some(Verdict::of(sql, redact_sql_preview(sql)))
                        }
                        FrameInspection::Parse { statement, sql } => {
                            if !prepared.record_statement(statement, sql) {
                                send_pg_error_and_flush(&mut client_w, "53400", "Hyperion prepared statement limit exceeded").await;
                                return Err("too many prepared statements".to_owned());
                            }
                            None
                        }
                        FrameInspection::Bind { portal, statement } => {
                            if !prepared.record_portal(portal, statement) {
                                send_pg_error_and_flush(&mut client_w, "53400", "Hyperion portal limit exceeded").await;
                                return Err("too many portals".to_owned());
                            }
                            None
                        }
                        FrameInspection::Execute { portal } => Some(prepared.risk_for_portal(portal)),
                        FrameInspection::Close { kind, name } => {
                            prepared.close(*kind, name);
                            None
                        }
                        FrameInspection::FunctionCall => Some(Verdict::unseen(
                            SqlIndeterminate::DynamicExecution,
                            "fast_path_function_call",
                            "[fast-path function call]",
                            false,
                        )),
                        FrameInspection::Other(_) => None,
                    };

                    let executes = gate.is_some();
                    let may_start_copy = gate.as_ref().is_some_and(|v| v.may_copy);
                    if executes && session.credential_expired() {
                        send_pg_error_and_flush(&mut client_w, "28000", CREDENTIAL_EXPIRED_MSG).await;
                        let _ = client_w.shutdown().await;
                        let _ = upstream_w.shutdown().await;
                        return Err("database credential expired".to_owned());
                    }

                    if let Some(verdict) = &gate
                        && verdict.risk == SqlRisk::Routine
                        && !config.freeze_writes
                    {
                        session.audit_routine(verdict);
                    } else if let Some(verdict) = gate
                        && verdict.risk != SqlRisk::Safe
                    {
                        let allowed = session.escalate(&verdict).await;
                        if !allowed {
                            let err_frame = build_error_response(
                                "42501",
                                "Hyperion policy blocked this SQL (approval denied)",
                            );
                            let _ = client_w.write_all(&err_frame).await;
                            if matches!(inspection, FrameInspection::SimpleQuery(_)) {
                                // Simple-query protocol stays in sync: report and continue.
                                let ready = build_ready_for_query(backend_tracker.tx_status());
                                client_w
                                    .write_all(&ready)
                                    .await
                                    .map_err(|err| format!("failed writing ReadyForQuery: {err}"))?;
                                client_w
                                    .flush()
                                    .await
                                    .map_err(|err| format!("failed flushing blocked SQL error: {err}"))?;
                                budget.release(consumed.saturating_mul(2));
                                continue;
                            }
                            // Extended protocol: pipelined Bind/Execute/Sync frames are already in
                            // flight, so close both sides rather than risk desynchronising them.
                            let _ = client_w.flush().await;
                            let _ = client_w.shutdown().await;
                            let _ = upstream_w.shutdown().await;
                            return Ok(());
                        }
                        if session.credential_expired() {
                            send_pg_error_and_flush(&mut client_w, "28000", CREDENTIAL_EXPIRED_MSG).await;
                            let _ = client_w.shutdown().await;
                            let _ = upstream_w.shutdown().await;
                            return Err("database credential expired during escalation".to_owned());
                        }
                    }

                    upstream_w
                        .write_all(&frame_bytes)
                        .await
                        .map_err(|err| format!("failed forwarding frame to upstream: {err}"))?;
                    budget.release(consumed.saturating_mul(2));
                    if matches!(inspection, FrameInspection::Other(b'S')) {
                        prepared.note_sync();
                    }
                    if may_start_copy {
                        prepared.note_possible_copy();
                    }
                    if matches!(
                        inspection,
                        FrameInspection::SimpleQuery(_)
                            | FrameInspection::FunctionCall
                            | FrameInspection::Other(b'S')
                    ) {
                        prepared.client_cycle = prepared.client_cycle.saturating_add(1);
                    }
                    if matches!(inspection, FrameInspection::Other(b'X')) {
                        let _ = upstream_w.flush().await;
                        return Ok(());
                    }
                }
            }
        }
    }

    Ok(())
}

/// Capacity a session's client buffer shrinks back to after each frame.
const RETAINED_CLIENT_BUF_BYTES: usize = 64 * 1024;

/// Process-wide cap on buffered, not-yet-forwarded client bytes across all Postgres sessions.
const MAX_TOTAL_BUFFERED_PG_BYTES: usize = 64 * 1024 * 1024;
static TOTAL_BUFFERED_PG_BYTES: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// A session's share of [`MAX_TOTAL_BUFFERED_PG_BYTES`], released on drop.
#[derive(Default)]
struct BufferBudget {
    held: usize,
}

impl BufferBudget {
    fn reserve(&mut self, n: usize) -> bool {
        use std::sync::atomic::Ordering;
        let mut cur = TOTAL_BUFFERED_PG_BYTES.load(Ordering::Acquire);
        loop {
            let Some(next) = cur
                .checked_add(n)
                .filter(|next| *next <= MAX_TOTAL_BUFFERED_PG_BYTES)
            else {
                return false;
            };
            match TOTAL_BUFFERED_PG_BYTES.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.held = self.held.saturating_add(n);
                    return true;
                }
                Err(actual) => cur = actual,
            }
        }
    }

    fn release(&mut self, n: usize) {
        let n = n.min(self.held);
        self.held -= n;
        TOTAL_BUFFERED_PG_BYTES.fetch_sub(n, std::sync::atomic::Ordering::AcqRel);
    }
}

impl Drop for BufferBudget {
    fn drop(&mut self) {
        self.release(self.held);
    }
}

/// Bound on tracked prepared statements and portals per connection.
const MAX_TRACKED_PREPARED: usize = 1024;

/// Per-connection extended-protocol state: statement name -> (risk, redacted preview) and
/// portal name -> statement name. Approval is evaluated on every Execute and never cached.
/// Longest statement or portal name tracked (drivers use short generated names).
const MAX_TRACKED_NAME_BYTES: usize = 256;
/// Longest redacted SQL preview kept per prepared statement or portal.
const MAX_TRACKED_PREVIEW_BYTES: usize = 1024;

/// What one execution would do, as far as Hyperion can tell.
#[derive(Clone)]
struct Verdict {
    risk: SqlRisk,
    /// Redacted structural preview of the whole SQL text.
    preview: String,
    /// Statement kind and text for the card and audit path; empty for [`SqlRisk::Safe`].
    focus: SqlFocus,
    /// Decided from the full SQL text by [`sql_may_start_copy`].
    may_copy: bool,
}

impl Verdict {
    fn of(sql: &str, preview: String) -> Self {
        let risk = assess_sql(sql);
        let focus = if risk == SqlRisk::Safe {
            SqlFocus {
                kind: String::new(),
                statement: String::new(),
            }
        } else {
            sql_focus(risk, sql)
        };
        Self {
            risk,
            preview,
            focus,
            may_copy: sql_may_start_copy(risk, sql),
        }
    }

    /// Something Hyperion has no trustworthy SQL text for.
    fn unseen(why: SqlIndeterminate, kind: &str, text: &str, may_copy: bool) -> Self {
        Self {
            risk: SqlRisk::Indeterminate(why),
            preview: text.to_owned(),
            focus: SqlFocus {
                kind: kind.to_owned(),
                statement: text.to_owned(),
            },
            may_copy,
        }
    }
}

fn uncertain_prepared() -> Verdict {
    let why = SqlIndeterminate::UnknownPreparedStatement;
    Verdict::unseen(
        why,
        why.as_str(),
        "[execution of an unknown prepared statement]",
        true,
    )
}

fn bounded_preview(sql: &str) -> String {
    let mut preview = redact_sql_preview(sql);
    if preview.len() > MAX_TRACKED_PREVIEW_BYTES {
        let mut cut = MAX_TRACKED_PREVIEW_BYTES;
        while !preview.is_char_boundary(cut) {
            cut -= 1;
        }
        preview.truncate(cut);
        preview.push_str(" [truncated]");
        preview.shrink_to_fit();
    }
    preview
}

/// Per-connection view of prepared statements and portals. A portal keeps the risk of the
/// statement it was bound from (PostgreSQL binds a portal to that plan), so re-preparing the
/// statement later cannot change it. Re-using an existing named statement or portal is an
/// error in PostgreSQL that leaves the old object in place, so Hyperion marks that name
/// uncertain instead of trusting the new text.
/// What Hyperion believes a prepared statement or portal runs, and the client cycles
/// (Sync/Query/FunctionCall rounds) it was defined in: `[statement cycle, portal cycle]`.
#[derive(Clone)]
struct Tracked {
    verdict: Verdict,
    cycles: [u64; 2],
}

#[derive(Default)]
struct PreparedState {
    statements: HashMap<String, Tracked>,
    portals: HashMap<String, Tracked>,
    /// Index of the client's current Sync/Query/FunctionCall cycle.
    client_cycle: u64,
    /// Cycles below this have completed on the backend (ReadyForQuery seen).
    confirmed: u64,
    /// Latest cycle the backend reported an error for.
    failed_cycle: Option<u64>,
    /// Latest cycle that forwarded something which may start `COPY FROM STDIN`.
    copy_cycle: Option<u64>,
    /// PostgreSQL ignores `Sync` during COPY-in, so a `Sync` sent while a COPY may be running
    /// can misalign Hyperion's cycle count with the backend's. Once that happens no prepared
    /// verdict is trusted for the rest of the connection.
    desynced: bool,
}

impl PreparedState {
    fn uncertain(&self) -> Tracked {
        Tracked {
            verdict: uncertain_prepared(),
            cycles: [self.client_cycle; 2],
        }
    }

    /// The backend failed cycle `cycle` and discards the rest of it: anything defined in it, or
    /// bound from something defined in it, may not exist as recorded.
    fn invalidate_cycle(&mut self, cycle: u64) {
        self.failed_cycle = Some(self.failed_cycle.map_or(cycle, |c| c.max(cycle)));
        let uncertain = uncertain_prepared();
        for entry in self
            .statements
            .values_mut()
            .chain(self.portals.values_mut())
        {
            if entry.cycles.contains(&cycle) {
                entry.verdict.clone_from(&uncertain);
            }
        }
    }

    /// Cycles before `ready_count` completed on the backend.
    fn confirm_through(&mut self, ready_count: u64) {
        self.confirmed = self.confirmed.max(ready_count);
    }

    fn note_possible_copy(&mut self) {
        self.copy_cycle = Some(self.client_cycle);
    }

    fn note_sync(&mut self) {
        if matches!(self.copy_cycle, Some(c) if c >= self.confirmed) {
            self.desynced = true;
        }
    }

    fn in_failed_cycle(&self) -> bool {
        self.failed_cycle == Some(self.client_cycle)
    }

    fn record_statement(&mut self, name: &str, sql: &str) -> bool {
        if name.len() > MAX_TRACKED_NAME_BYTES {
            return false;
        }
        if !self.statements.contains_key(name) && self.statements.len() >= MAX_TRACKED_PREPARED {
            return false;
        }
        let entry =
            if self.in_failed_cycle() || (!name.is_empty() && self.statements.contains_key(name)) {
                self.uncertain()
            } else {
                Tracked {
                    verdict: Verdict::of(sql, bounded_preview(sql)),
                    cycles: [self.client_cycle; 2],
                }
            };
        self.statements.insert(name.to_owned(), entry);
        true
    }

    fn record_portal(&mut self, portal: &str, statement: &str) -> bool {
        if portal.len() > MAX_TRACKED_NAME_BYTES {
            return false;
        }
        if !self.portals.contains_key(portal) && self.portals.len() >= MAX_TRACKED_PREPARED {
            return false;
        }
        let entry = if self.in_failed_cycle()
            || (!portal.is_empty() && self.portals.contains_key(portal))
        {
            self.uncertain()
        } else {
            match self.statements.get(statement) {
                Some(stmt) => Tracked {
                    verdict: stmt.verdict.clone(),
                    cycles: [stmt.cycles[0], self.client_cycle],
                },
                None => self.uncertain(),
            }
        };
        self.portals.insert(portal.to_owned(), entry);
        true
    }

    /// Risk of executing `portal`. Trusted only when every definition it depends on is either
    /// in the current cycle (if that failed, PostgreSQL discards this Execute too) or in a cycle
    /// the backend has completed. A portal Hyperion never saw bound (e.g. SQL `DECLARE`) or one
    /// depending on a still-unconfirmed earlier cycle is indeterminate and needs approval.
    /// `may_copy` comes from the recorded SQL only when the verdict is trusted; otherwise it is
    /// always true.
    fn risk_for_portal(&self, portal: &str) -> Verdict {
        match self.portals.get(portal) {
            Some(entry)
                if !self.desynced
                    && entry
                        .cycles
                        .iter()
                        .all(|&c| c == self.client_cycle || c < self.confirmed) =>
            {
                entry.verdict.clone()
            }
            // Untrusted: the backend may be running different SQL than recorded.
            _ => uncertain_prepared(),
        }
    }

    fn close(&mut self, kind: u8, name: &str) {
        match kind {
            b'S' => {
                self.statements.remove(name);
            }
            b'P' => {
                self.portals.remove(name);
            }
            _ => {}
        }
    }

    fn forget_unnamed(&mut self) {
        self.statements.remove("");
        self.portals.remove("");
    }
}

enum FrameInspection {
    SimpleQuery(String),
    Parse { statement: String, sql: String },
    Bind { portal: String, statement: String },
    Execute { portal: String },
    Close { kind: u8, name: String },
    FunctionCall,
    Other(u8),
}

/// Reads a NUL-terminated string at the start of `bytes`, returning it and the rest.
fn split_cstr(bytes: &[u8]) -> Option<(String, &[u8])> {
    let nul = bytes.iter().position(|&b| b == 0)?;
    let text = std::str::from_utf8(&bytes[..nul]).ok()?;
    Some((text.to_owned(), &bytes[nul + 1..]))
}

impl FrameInspection {
    fn from_frame(frame: &PgFrontendFrame<'_>) -> Self {
        match frame {
            PgFrontendFrame::SimpleQuery(sql) => Self::SimpleQuery((*sql).to_owned()),
            PgFrontendFrame::Parse { statement, query } => Self::Parse {
                statement: (*statement).to_owned(),
                sql: (*query).to_owned(),
            },
            PgFrontendFrame::Other { tag: b'B', payload } => match split_cstr(payload)
                .and_then(|(portal, rest)| Some((portal, split_cstr(rest)?.0)))
            {
                Some((portal, statement)) => Self::Bind { portal, statement },
                // Unparseable Bind: its later Execute resolves to an unknown portal.
                None => Self::Other(b'B'),
            },
            PgFrontendFrame::Other { tag: b'E', payload } => Self::Execute {
                // Unparseable portal name maps to a name no Bind recorded -> needs approval.
                portal: split_cstr(payload).map_or_else(|| "\u{0}invalid".to_owned(), |(p, _)| p),
            },
            PgFrontendFrame::Other { tag: b'C', payload } => match payload.split_first() {
                Some((kind, rest)) => Self::Close {
                    kind: *kind,
                    name: split_cstr(rest).map(|(n, _)| n).unwrap_or_default(),
                },
                None => Self::Other(b'C'),
            },
            PgFrontendFrame::Other { tag: b'F', .. } => Self::FunctionCall,
            PgFrontendFrame::Other { tag, .. } => Self::Other(*tag),
        }
    }
}

/// Per-connection context for credential checks and escalations.
struct RelaySession<'a> {
    config: &'a PgProxyConfig,
    placeholder: String,
    upstream_host_port: String,
    upstream_database: String,
    credential_digest: [u8; 32],
}

impl RelaySession<'_> {
    fn credential_expired(&self) -> bool {
        verify_credential_still_valid(
            &self.config.vault,
            &self.placeholder,
            &self.credential_digest,
        )
        .is_err()
    }

    fn audit_event(&self, verdict: &Verdict, action: PolicyAction) -> AuditEvent {
        AuditEvent {
            id: generate_id("pg"),
            ts_ms: current_time_ms(),
            method: "SQL".to_owned(),
            host: self.upstream_host_port.clone(),
            path: format!("/{}/{}", self.upstream_database, verdict.focus.kind),
            action,
            rule_id: Some(verdict.risk.rule_id().to_owned()),
            ghost_placeholders: vec![self.placeholder.clone()],
            status_code: None,
            escalation_id: None,
            escalation_status: None,
            latency_ms: None,
            error: None,
            lease_id: None,
        }
    }

    fn record(&self, event: AuditEvent) {
        if let Err(err) = self.config.ledger.record_audit_event(&event) {
            error!(error = %err, "failed to record postgres SQL audit event");
        }
        self.config.coordinator.publish_audit_event(event);
    }

    /// Records a routine write that is forwarded without approval.
    fn audit_routine(&self, verdict: &Verdict) {
        self.record(self.audit_event(verdict, PolicyAction::Allow));
    }

    /// Freezes one execution for a human decision. Only redacted structural previews are
    /// sent to the coordinator (and so to SQLite and every approval surface).
    async fn escalate(&self, verdict: &Verdict) -> bool {
        let config = self.config;
        let started_at = Instant::now();
        let risk = verdict.risk;
        let mut event = self.audit_event(verdict, PolicyAction::Freeze);
        let kind = verdict.focus.kind.replace('_', " ");

        let freeze_req = FreezeRequest {
            approval: Default::default(),
            method: "SQL".to_owned(),
            host: self.upstream_host_port.clone(),
            path: event.path.clone(),
            rule_id: event.rule_id.clone(),
            rule_description: Some(match risk {
                SqlRisk::Destructive(mutation) => {
                    format!("Destructive SQL mutation: {}", mutation.as_str())
                }
                SqlRisk::Routine => format!("SQL write held by pg_freeze_writes: {kind}"),
                _ => format!("SQL Hyperion cannot verify as safe: {kind}"),
            }),
            ghost_placeholders: vec![self.placeholder.clone()],
            headers: BTreeMap::from([
                (PROTOCOL_HEADER.to_owned(), "postgres".to_owned()),
                ("x-hyperion-sql-kind".to_owned(), risk.as_str().to_owned()),
                (
                    SQL_STATEMENT_HEADER.to_owned(),
                    verdict.focus.statement.clone(),
                ),
            ]),
            body: verdict.preview.as_bytes().to_vec(),
            timeout_secs: config.escalation_timeout_secs,
        };

        // Edit is rejected by the coordinator for non-HTTP escalations, so only Approve forwards.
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
                                .unwrap_or_else(|| "SQL blocked by operator".to_owned()),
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

        event.escalation_id = escalation_id;
        event.escalation_status = escalation_status;
        event.latency_ms = Some(elapsed_ms(started_at));
        event.error = audit_error;
        self.record(event);
        allowed
    }
}

#[cfg(test)]
mod tests {
    type RecordedFrames = Arc<std::sync::Mutex<Vec<(u8, Vec<u8>)>>>;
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
    fn scram_gs2_header_and_attributes_are_strict() {
        assert_eq!(strip_gs2_header("n,,n=,r=abc").map(|(h, _)| h), Some("n,,"));
        assert_eq!(strip_gs2_header("y,,n=,r=abc").map(|(h, _)| h), Some("y,,"));
        assert!(strip_gs2_header("p=tls-unique,,n=,r=abc").is_none());
        assert!(strip_gs2_header("n,a=admin,n=,r=abc").is_none());
        assert!(strip_gs2_header("n,,n=,r=abc,r=evil").is_none());
        assert!(scram_attrs_unique("c=biws,r=x,p=y"));
        assert!(!scram_attrs_unique("c=biws,r=x,r=y,p=z"));
        assert!(!scram_attrs_unique("cc=biws"));
    }

    /// Mock upstream that records every frontend frame it receives after auth and answers
    /// `Q` and `S` with ReadyForQuery.
    async fn recording_upstream() -> (u16, RecordedFrames, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
        let port = listener.local_addr().expect("addr").port();
        let frames = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = Arc::clone(&frames);
        let task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let seen = Arc::clone(&seen);
                tokio::spawn(async move {
                    let mut len = [0u8; 4];
                    if sock.read_exact(&mut len).await.is_err() {
                        return;
                    }
                    let mut rest = vec![0u8; (u32::from_be_bytes(len) as usize).saturating_sub(4)];
                    let _ = sock.read_exact(&mut rest).await; // StartupMessage
                    seen.lock().expect("lock").push((b'0', rest));
                    let _ = sock.write_all(&build_auth_message(3, &[])).await;
                    let _ = read_tagged_frame(&mut sock, MAX_AUTH_FRAME_BYTES).await;
                    let _ = sock.write_all(&build_auth_message(0, &[])).await;
                    let _ = sock.write_all(&build_ready_for_query(b'I')).await;
                    let _ = sock.flush().await;
                    while let Ok((tag, payload)) = read_tagged_frame(&mut sock, 1 << 20).await {
                        seen.lock().expect("lock").push((tag, payload));
                        if tag == b'X' {
                            break;
                        }
                        if tag == b'Q' || tag == b'S' {
                            let _ = sock.write_all(&build_ready_for_query(b'I')).await;
                            let _ = sock.flush().await;
                        }
                    }
                });
            }
        });
        (port, frames, task)
    }

    fn frame(tag: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        out.extend_from_slice(&u32::try_from(4 + payload.len()).expect("len").to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    async fn connect_cleartext(addr: SocketAddr, user: &str, password: &str) -> (TcpStream, u8) {
        let mut stream = TcpStream::connect(addr).await.expect("connect");
        let mut startup = Vec::new();
        startup.extend_from_slice(&[0, 0, 0, 0]);
        startup.extend_from_slice(&hyperion_core::pg_sql::PG_PROTOCOL_V3.to_be_bytes());
        startup.extend_from_slice(format!("user\0{user}\0hyperion_auth\0cleartext\0\0").as_bytes());
        let len = u32::try_from(startup.len()).expect("len").to_be_bytes();
        startup[0..4].copy_from_slice(&len);
        stream.write_all(&startup).await.expect("write startup");
        let (tag, _) = read_tagged_frame(&mut stream, 4096)
            .await
            .expect("auth req");
        if tag != b'R' {
            return (stream, tag);
        }
        let mut pw = password.as_bytes().to_vec();
        pw.push(0);
        stream
            .write_all(&build_password_message(&pw))
            .await
            .expect("write pw");
        let (tag, _) = read_tagged_frame(&mut stream, 4096)
            .await
            .expect("auth resp");
        if tag == b'R' {
            let (ready, _) = read_tagged_frame(&mut stream, 4096).await.expect("ready");
            assert_eq!(ready, b'Z');
        }
        (stream, tag)
    }

    struct Harness {
        handle: PgProxyHandle,
        coordinator: Arc<EscalationCoordinator>,
        ledger: Arc<AuditLedger>,
        vault: Arc<hyperion_core::InMemoryVault>,
        upstream: RecordedFrames,
        upstream_task: tokio::task::JoinHandle<()>,
        user: String,
    }

    const TOKEN: &str = "high_entropy_session_token_value_123456";

    async fn harness(placeholder: &str, database: &str) -> Harness {
        use hyperion_core::{CapabilityTokenService, InMemoryVault, SecretValue};
        let (port, upstream, upstream_task) = recording_upstream().await;
        let vault = Arc::new(InMemoryVault::new());
        vault
            .set(
                placeholder,
                SecretValue::new(format!(
                    "postgres://realuser:realpass@127.0.0.1:{port}/{database}?sslmode=disable"
                )),
            )
            .expect("set secret");
        let ledger = Arc::new(AuditLedger::open_in_memory().expect("ledger"));
        let tokens = Arc::new(CapabilityTokenService::generate());
        let coordinator = Arc::new(EscalationCoordinator::new(Arc::clone(&ledger), tokens));
        let user = hyperion_core::ghost_pg_user_for(placeholder);
        let handle = start_pg_proxy(PgProxyConfig {
            bind_addr: "127.0.0.1:0".parse().expect("bind addr"),
            vault: Arc::clone(&vault) as Arc<dyn SecretVault>,
            coordinator: Arc::clone(&coordinator),
            ledger: Arc::clone(&ledger),
            escalation_timeout_secs: 5,
            upstream_tls_root_store: None,
            session_token: Zeroizing::new(TOKEN.to_owned()),
            placeholder: placeholder.to_owned(),
            ghost_user: user.clone(),
            upstream_host_scope: None,
            freeze_writes: false,
        })
        .await
        .expect("start proxy");
        Harness {
            handle,
            coordinator,
            ledger,
            vault,
            upstream,
            upstream_task,
            user,
        }
    }

    /// Answers escalations in order with `decisions`; returns the escalation ids seen.
    fn script_decisions(
        coordinator: &Arc<EscalationCoordinator>,
        decisions: Vec<hyperion_core::DecisionAction>,
    ) -> tokio::task::JoinHandle<Vec<String>> {
        use hyperion_core::{DecisionAction, DecisionRequest, WsServerEvent};
        let mut rx = coordinator.subscribe();
        let coordinator = Arc::clone(coordinator);
        tokio::spawn(async move {
            let mut ids = Vec::new();
            let total = decisions.len();
            let mut decisions = decisions.into_iter();
            while ids.len() < total {
                let Ok(ev) = rx.recv().await else {
                    break;
                };
                let WsServerEvent::EscalationCreated { escalation } = ev else {
                    continue;
                };
                let Some(action) = decisions.next() else {
                    break;
                };
                let req = |action| DecisionRequest {
                    action,
                    edited_headers: None,
                    edited_body: Some("SELECT 1".to_owned()),
                    reason: Some("scripted".to_owned()),
                    remember_session: false,
                };
                if action == DecisionAction::Edit {
                    // SQL escalations reject Edit up front, then the operator denies.
                    assert!(
                        coordinator
                            .decide_as_operator(
                                &escalation.id,
                                req(DecisionAction::Edit),
                                current_time_ms()
                            )
                            .await
                            .is_err()
                    );
                    let _ = coordinator
                        .decide_as_operator(
                            &escalation.id,
                            req(DecisionAction::Deny),
                            current_time_ms(),
                        )
                        .await;
                } else {
                    let _ = coordinator
                        .decide_as_operator(&escalation.id, req(action), current_time_ms())
                        .await;
                }
                ids.push(escalation.id);
            }
            ids
        })
    }

    fn upstream_tags(h: &Harness) -> Vec<u8> {
        h.upstream
            .lock()
            .expect("lock")
            .iter()
            .map(|(t, _)| *t)
            .collect()
    }

    async fn expect_error(stream: &mut TcpStream, sqlstate: &[u8]) {
        let (tag, payload) = read_tagged_frame(stream, 4096).await.expect("error frame");
        assert_eq!(tag, b'E');
        let mut code = b"C".to_vec();
        code.extend_from_slice(sqlstate);
        assert!(payload.windows(code.len()).any(|w| w == code.as_slice()));
    }

    async fn expect_eof(stream: &mut TcpStream) {
        let mut buf = [0u8; 64];
        loop {
            match stream.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
        }
    }

    #[tokio::test]
    async fn listener_accepts_only_its_ghost_user_and_the_per_run_token() {
        let h = harness("HYP_GHOST_DB", "app").await;
        let (_s, tag) = connect_cleartext(h.handle.local_addr, &h.user, "HYP_GHOST_DB").await;
        assert_eq!(tag, b'E', "public placeholder name is never a password");
        let (_s, tag) = connect_cleartext(h.handle.local_addr, "hyp_ghost", TOKEN).await;
        assert_eq!(
            tag, b'E',
            "the generic ghost user is not this listener's user"
        );
        let other = hyperion_core::ghost_pg_user_for("HYP_GHOST_OTHER");
        let (_s, tag) = connect_cleartext(h.handle.local_addr, &other, TOKEN).await;
        assert_eq!(tag, b'E', "another DSN's ghost user is rejected");
        let (_s, tag) = connect_cleartext(h.handle.local_addr, &h.user, TOKEN).await;
        assert_eq!(tag, b'R');
        h.handle.shutdown().await;
        h.upstream_task.abort();
    }

    #[tokio::test]
    async fn unsupported_dsn_option_fails_clearly_and_never_dials_upstream() {
        use hyperion_core::SecretValue;
        let h = harness("HYP_GHOST_DB", "app").await;
        h.vault
            .set(
                "HYP_GHOST_DB",
                SecretValue::new(
                    "postgres://realuser:realpass@127.0.0.1:1/app?sslmode=disable&channel_binding=require"
                        .to_owned(),
                ),
            )
            .expect("set secret");
        let mut stream = TcpStream::connect(h.handle.local_addr)
            .await
            .expect("connect");
        let startup = format!("user\0{}\0hyperion_auth\0cleartext\0\0", h.user);
        let mut message = u32::try_from(8 + startup.len())
            .expect("len")
            .to_be_bytes()
            .to_vec();
        message.extend_from_slice(&hyperion_core::pg_sql::PG_PROTOCOL_V3.to_be_bytes());
        message.extend_from_slice(startup.as_bytes());
        stream.write_all(&message).await.expect("startup");
        read_tagged_frame(&mut stream, 4096).await.expect("ask");
        stream
            .write_all(&build_password_message(format!("{TOKEN}\0").as_bytes()))
            .await
            .expect("password");
        let (tag, _) = read_tagged_frame(&mut stream, 4096).await.expect("ok");
        assert_eq!(tag, b'R');
        let (tag, payload) = read_tagged_frame(&mut stream, 4096).await.expect("error");
        assert_eq!(tag, b'E');
        let text = String::from_utf8_lossy(&payload);
        assert!(text.contains("HYP_GHOST_DB"), "{text}");
        assert!(text.contains("channel_binding needs TLS"), "{text}");
        assert!(!text.contains("realpass"), "{text}");
        assert!(upstream_tags(&h).is_empty());
        h.handle.shutdown().await;
        h.upstream_task.abort();
    }

    #[tokio::test]
    async fn client_search_path_and_application_name_reach_upstream() {
        let h = harness("HYP_GHOST_DB", "app").await;
        let extra = "search_path\0tenant\0application_name\0api\0role\0admin\0";
        let user = format!("{}\0{}", h.user, extra.trim_end_matches('\0'));
        let (_s, tag) = connect_cleartext(h.handle.local_addr, &user, TOKEN).await;
        assert_eq!(tag, b'R');
        let startup = h.upstream.lock().expect("lock")[0].1.clone();
        let startup = String::from_utf8_lossy(&startup);
        assert!(startup.contains("search_path\0tenant\0"), "{startup}");
        assert!(startup.contains("application_name\0api\0"), "{startup}");
        assert!(!startup.contains("role\0admin"), "{startup}");
        h.handle.shutdown().await;
        h.upstream_task.abort();
    }

    #[tokio::test]
    async fn two_dsns_sharing_a_database_name_route_to_their_own_upstreams() {
        let a = harness("HYP_GHOST_DB_A", "app").await;
        let b = harness("HYP_GHOST_DB_B", "app").await;
        let (_sa, tag) = connect_cleartext(a.handle.local_addr, &a.user, TOKEN).await;
        assert_eq!(tag, b'R');
        let (_sb, tag) = connect_cleartext(b.handle.local_addr, &b.user, TOKEN).await;
        assert_eq!(tag, b'R');
        // Cross-wiring is impossible: A's user is refused on B's listener.
        let (_sx, tag) = connect_cleartext(b.handle.local_addr, &a.user, TOKEN).await;
        assert_eq!(tag, b'E');
        assert_eq!(upstream_tags(&a), vec![b'0']);
        assert_eq!(upstream_tags(&b), vec![b'0']);
        for h in [a, b] {
            h.handle.shutdown().await;
            h.upstream_task.abort();
        }
    }

    #[tokio::test]
    async fn unparseable_sql_and_rejected_edit_never_reach_upstream_and_previews_are_redacted() {
        use hyperion_core::DecisionAction;
        let h = harness("HYP_GHOST_DB", "app").await;
        let resolver = script_decisions(
            &h.coordinator,
            vec![DecisionAction::Deny, DecisionAction::Edit],
        );
        let (mut c, tag) = connect_cleartext(h.handle.local_addr, &h.user, TOKEN).await;
        assert_eq!(tag, b'R');

        // Unparseable SQL is frozen and, on denial, never forwarded.
        c.write_all(&frame(b'Q', b"SELECT 'sk_live_unterminated\0"))
            .await
            .expect("write");
        expect_error(&mut c, b"42501").await;
        assert_eq!(
            read_tagged_frame(&mut c, 4096).await.expect("ready").0,
            b'Z'
        );

        // Destructive SQL carrying a secret literal; operator tries Edit (rejected), then denies.
        c.write_all(&frame(
            b'Q',
            b"UPDATE users SET api_key = 'sk_live_topsecret'\0",
        ))
        .await
        .expect("write");
        expect_error(&mut c, b"42501").await;
        assert_eq!(
            read_tagged_frame(&mut c, 4096).await.expect("ready").0,
            b'Z'
        );

        let ids = resolver.await.expect("resolver");
        assert_eq!(ids.len(), 2);
        assert_eq!(
            upstream_tags(&h),
            vec![b'0'],
            "nothing but startup reached upstream"
        );
        for id in ids {
            let detail = h.ledger.get_escalation(&id).expect("ledger").expect("row");
            assert_eq!(
                detail.status,
                EscalationStatus::Denied,
                "Edit is never recorded as approved"
            );
            let preview = detail.body_preview.unwrap_or_default();
            assert!(
                !preview.contains("sk_live"),
                "secret persisted in SQLite: {preview}"
            );
        }
        let detail_previews: Vec<String> = h
            .ledger
            .list_pending_escalations()
            .expect("pending")
            .into_iter()
            .map(|e| e.id)
            .collect();
        assert!(detail_previews.is_empty());
        h.handle.shutdown().await;
        h.upstream_task.abort();
    }

    #[test]
    fn granted_dsn_must_match_the_placeholder_host_scope() {
        use hyperion_core::{InMemoryVault, SecretValue};
        let vault: Arc<dyn SecretVault> = Arc::new(InMemoryVault::new());
        vault
            .set(
                "HYP_GHOST_DB",
                SecretValue::new("postgres://u:p@db.internal.example:5432/app"),
            )
            .expect("set");
        let resolve =
            |scope: Option<&[String]>| resolve_granted_dsn(&vault, "HYP_GHOST_DB", None, scope);
        assert!(resolve(None).is_some(), "unscoped secrets keep working");
        assert!(resolve(Some(&["*.internal.example".to_owned()])).is_some());
        assert!(resolve(Some(&["api.stripe.com".to_owned()])).is_none());
        assert!(resolve(Some(&[])).is_none(), "deny-all scope never dials");
    }

    #[test]
    fn backend_tracker_attributes_errors_to_the_cycle_they_end() {
        let mut t = BackendFrameTracker::new(b'I');
        // Cycle 0 ok: ParseComplete + ReadyForQuery.
        t.feed(&[b'1', 0, 0, 0, 4, b'Z', 0, 0, 0, 5, b'I']);
        // Cycle 1 fails: ErrorResponse (split across chunks) + ReadyForQuery.
        t.feed(&[b'E', 0, 0]);
        t.feed(&[0, 6, b'S', 0, b'Z', 0, 0, 0, 5, b'I']);
        assert_eq!(t.ready_count, 2);
        assert_eq!(t.take_error_cycles(), vec![1]);
        assert!(t.take_error_cycles().is_empty());
    }

    #[test]
    fn portals_keep_the_risk_they_were_bound_with_and_reused_names_are_uncertain() {
        let mut state = PreparedState::default();
        assert!(state.record_statement("", "DROP TABLE users"));
        assert!(state.record_portal("p", ""));
        // Replacing the unnamed statement must not relabel the already-bound portal.
        assert!(state.record_statement("", "SELECT 1"));
        assert!(state.risk_for_portal("p").risk.needs_approval());

        // PostgreSQL rejects re-Parse of an existing named statement and keeps the old one.
        assert!(state.record_statement("s1", "DROP TABLE users"));
        assert!(state.record_statement("s1", "SELECT 1"));
        assert!(state.record_portal("", "s1"));
        assert!(state.risk_for_portal("").risk.needs_approval());

        // Same for re-Bind of an existing named portal.
        assert!(state.record_statement("safe", "SELECT 1"));
        assert!(state.record_portal("q", "safe"));
        assert_eq!(state.risk_for_portal("q").risk, SqlRisk::Safe);
        assert!(state.record_portal("q", "safe"));
        assert!(state.risk_for_portal("q").risk.needs_approval());

        // A cycle the backend failed: the re-Parse of the unnamed statement was discarded, so
        // the backend still holds the earlier DROP. Hyperion must not trust "SELECT 1".
        let mut failed = PreparedState::default();
        assert!(failed.record_statement("", "DROP TABLE users"));
        failed.client_cycle += 1; // Sync
        failed.confirm_through(1); // ReadyForQuery for cycle 0
        assert!(failed.record_statement("", "SELECT 1")); // cycle 1, discarded by backend
        failed.invalidate_cycle(1); // ErrorResponse in cycle 1
        failed.client_cycle += 1;
        failed.confirm_through(2);
        assert!(failed.record_portal("", ""));
        assert!(failed.risk_for_portal("").risk.needs_approval());

        // Pipelined: Execute in cycle 2 of a portal bound from a statement parsed in cycle 1,
        // before the backend has answered cycle 1. Not trusted until cycle 1 completes.
        let mut piped = PreparedState::default();
        assert!(piped.record_statement("", "SELECT 1")); // cycle 0
        piped.client_cycle += 1; // Sync
        assert!(piped.record_portal("", "")); // cycle 1
        assert!(piped.risk_for_portal("").risk.needs_approval());
        piped.confirm_through(1);
        assert_eq!(piped.risk_for_portal("").risk, SqlRisk::Safe);

        // A Sync sent while a COPY may be running (PostgreSQL ignores it in COPY-in mode) ends
        // trust in prepared verdicts for the connection.
        let mut copying = PreparedState::default();
        assert!(copying.record_statement("s", "SELECT 1"));
        copying.client_cycle += 1;
        copying.confirm_through(1);
        assert!(copying.record_portal("", "s"));
        assert_eq!(copying.risk_for_portal("").risk, SqlRisk::Safe);
        assert!(sql_may_start_copy(SqlRisk::Safe, "COPY t FROM STDIN"));
        assert!(!sql_may_start_copy(
            SqlRisk::Safe,
            "SELECT copyright FROM t"
        ));
        copying.note_possible_copy();
        copying.note_sync();
        assert!(copying.risk_for_portal("").risk.needs_approval());

        // Definitions arriving after the backend reported an error in the same cycle are
        // discarded by PostgreSQL, so they are never trusted.
        let mut late = PreparedState::default();
        late.invalidate_cycle(0);
        assert!(late.record_statement("", "SELECT 1"));
        assert!(late.record_portal("", ""));
        assert!(late.risk_for_portal("").risk.needs_approval());

        assert!(!state.record_statement(&"n".repeat(MAX_TRACKED_NAME_BYTES + 1), "SELECT 1"));
        let long = format!("SELECT '{}'", "x".repeat(10_000));
        assert!(state.record_statement("big", &long));
        assert!(state.statements["big"].verdict.preview.len() <= MAX_TRACKED_PREVIEW_BYTES + 16);

        // R7-1: PostgreSQL skips leading empty statements, so a COPY can sit past the preview
        // cutoff. COPY-in detection must still see it.
        let hidden_copy = format!(
            "{}COPY t FROM STDIN",
            ";".repeat(4 * MAX_TRACKED_PREVIEW_BYTES)
        );
        let mut hidden = PreparedState::default();
        assert!(hidden.record_statement("h", &hidden_copy));
        assert!(!hidden.statements["h"].verdict.preview.contains("COPY"));
        assert!(hidden.record_portal("", "h"));
        assert!(hidden.risk_for_portal("").may_copy);
        assert!(hidden.risk_for_portal("missing").may_copy);

        // R9-2: SQL Hyperion cannot classify may start COPY even without the word, so an
        // approved Execute of it followed by Sync ends trust in later prepared verdicts.
        let mut opaque = PreparedState::default();
        assert!(opaque.record_statement("d", "DO $$ BEGIN PERFORM 1; END $$"));
        assert!(opaque.record_statement("s", "SELECT 1"));
        opaque.client_cycle += 1;
        opaque.confirm_through(1);
        assert!(opaque.record_portal("pd", "d"));
        assert!(opaque.record_portal("ps", "s"));
        let Verdict { risk, may_copy, .. } = opaque.risk_for_portal("pd");
        assert!(matches!(risk, SqlRisk::Indeterminate(_)) && may_copy);
        assert_eq!(opaque.risk_for_portal("ps").risk, SqlRisk::Safe);
        opaque.note_possible_copy();
        opaque.note_sync();
        assert!(opaque.risk_for_portal("ps").risk.needs_approval());

        // R8-1: an untrusted portal (depends on an unconfirmed earlier cycle) may run different
        // SQL than recorded, so it may start COPY even if the recorded SQL has none.
        let mut stale = PreparedState::default();
        assert!(stale.record_statement("s", "SELECT 1"));
        assert!(!stale.statements["s"].verdict.may_copy);
        stale.client_cycle += 1;
        assert!(stale.record_portal("", "s"));
        let Verdict { risk, may_copy, .. } = stale.risk_for_portal("");
        assert!(risk.needs_approval());
        assert!(may_copy);
    }

    #[tokio::test]
    async fn every_execution_of_a_prepared_destructive_statement_needs_its_own_approval() {
        use hyperion_core::DecisionAction;
        let h = harness("HYP_GHOST_DB", "app").await;
        let resolver = script_decisions(
            &h.coordinator,
            vec![DecisionAction::Approve, DecisionAction::Deny],
        );
        let (mut c, tag) = connect_cleartext(h.handle.local_addr, &h.user, TOKEN).await;
        assert_eq!(tag, b'R');

        let parse = frame(b'P', b"purge\0DELETE FROM users\0\0\0");
        let bind = frame(b'B', b"\0purge\0\0\0\0\0\0\0");
        let execute = frame(b'E', b"\0\0\0\0\0");
        let sync = frame(b'S', b"");
        // Parse once; execute twice.
        c.write_all(&[parse, bind.clone(), execute.clone(), sync.clone()].concat())
            .await
            .expect("first execution");
        assert_eq!(
            read_tagged_frame(&mut c, 4096).await.expect("ready").0,
            b'Z'
        );
        c.write_all(&[bind, execute, sync].concat())
            .await
            .expect("second execution");
        expect_error(&mut c, b"42501").await;
        expect_eof(&mut c).await;

        let ids = resolver.await.expect("resolver");
        assert_eq!(ids.len(), 2, "one approval per execution");
        let executes = upstream_tags(&h).iter().filter(|t| **t == b'E').count();
        assert_eq!(
            executes, 1,
            "the denied second Execute never reached upstream"
        );
        h.handle.shutdown().await;
        h.upstream_task.abort();
    }

    #[tokio::test]
    async fn expired_credential_rejects_the_next_execute_and_closes_the_session() {
        // Expired (removed) and replaced (renewed/rotated) credentials both end the session.
        for replace in [false, true] {
            let h = harness("HYP_GHOST_DB", "app").await;
            let (mut c, tag) = connect_cleartext(h.handle.local_addr, &h.user, TOKEN).await;
            assert_eq!(tag, b'R');
            c.write_all(
                &[
                    frame(b'P', b"\0SELECT 1\0\0\0"),
                    frame(b'B', b"\0\0\0\0\0\0\0\0"),
                ]
                .concat(),
            )
            .await
            .expect("prepare");
            if replace {
                h.vault
                    .set(
                        "HYP_GHOST_DB",
                        hyperion_core::SecretValue::new(
                            "postgres://realuser:rotated@127.0.0.1:1/app?sslmode=disable",
                        ),
                    )
                    .expect("replace");
            } else {
                h.vault.remove("HYP_GHOST_DB").expect("expire");
            }
            c.write_all(&frame(b'E', b"\0\0\0\0\0"))
                .await
                .expect("execute");
            let (tag, payload) = read_tagged_frame(&mut c, 4096).await.expect("error");
            assert_eq!(tag, b'E');
            assert!(payload.windows(6).any(|w| w == b"C28000"));
            assert!(String::from_utf8_lossy(&payload).contains("Hyperion lease expired"));
            expect_eof(&mut c).await;
            assert!(!upstream_tags(&h).contains(&b'E'));
            h.handle.shutdown().await;
            h.upstream_task.abort();
        }
    }
}
