//! Ghost Redis: a per-run loopback listener that authenticates the child with ghost
//! credentials, authenticates upstream with the real ones, and gates every command.
//!
//! Ordering model: every forwarded command owns one reply slot. Upstream replies are framed
//! (never buffered) and matched to slots in order, so a local error for a denied command is
//! spliced into the reply stream exactly where its reply belongs, and pipelined commands behind
//! a pending approval are not even parsed until the decision lands.
//!
//! Pub/Sub, `MONITOR` and `CLIENT REPLY` escalate. Once approved, the connection switches to
//! streaming mode (replies are no longer one per command); a later denial then closes the
//! connection instead of risking an out-of-order error.

use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use hyperion_core::redis_resp::{
    MAX_REDIS_COMMAND_BYTES, ParsedCommand, RedisCommand, RedisControl, RedisDsn, RedisRiskKind,
    RedisVerdict, ReplyEvent, RespReplyFramer, build_redis_error, build_redis_ok,
    classify_redis_command, encode_command, parse_command, parse_redis_dsn, redact_redis_preview,
};
use hyperion_core::{AuditEvent, AuditLedger, EscalationStatus, PolicyAction, SecretVault};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, WriteHalf};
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
use crate::pg_proxy::{BufferBudget, UpstreamStream, build_default_root_store};

const MAX_CONCURRENT_REDIS_CONNECTIONS: usize = 256;
const LOCAL_AUTH_TIMEOUT: Duration = Duration::from_secs(15);
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const UPSTREAM_AUTH_TIMEOUT: Duration = Duration::from_secs(15);
const CREDENTIAL_RECHECK_INTERVAL: Duration = Duration::from_secs(1);
const IO_CHUNK_BYTES: usize = 16 * 1024;
/// Pre-auth bytes a client may buffer (AUTH / HELLO are tiny).
const MAX_PREAUTH_BYTES: usize = 64 * 1024;
/// Commands a client may send before authenticating.
const MAX_PREAUTH_COMMANDS: usize = 16;
const MAX_AUTH_FAILURES: usize = 3;
/// Outstanding replies before Hyperion stops reading the client (backpressure, not an error).
const MAX_PENDING_REPLIES: usize = 4096;
/// Bytes of upstream handshake replies Hyperion will buffer.
const MAX_HANDSHAKE_REPLY_BYTES: usize = 1024 * 1024;
/// Previews collected for one transaction's escalation.
const MAX_MULTI_PREVIEWS: usize = 16;
const RETAINED_CLIENT_BUF_BYTES: usize = 64 * 1024;

const CREDENTIAL_EXPIRED_MSG: &str = "ERR Hyperion lease expired";
const NOAUTH_MSG: &str = "NOAUTH Authentication required.";
const WRONGPASS_MSG: &str = "WRONGPASS invalid username-password pair or user is disabled.";
const HELLO_NOAUTH_MSG: &str = "NOAUTH HELLO must be called with the client already authenticated, otherwise the HELLO <proto> AUTH <user> <pass> option can be used to authenticate the client and select the RESP protocol version at the same time";
const DENIED_MSG: &str = "NOPERM Hyperion policy blocked this command (approval denied)";
const EXEC_DENIED_MSG: &str =
    "EXECABORT Hyperion policy blocked this transaction (approval denied)";
const EXEC_POISONED_MSG: &str = "EXECABORT Transaction discarded because of previous errors.";

/// Configuration for one Ghost Redis loopback listener (one per granted DSN).
pub struct RedisProxyConfig {
    pub bind_addr: SocketAddr,
    pub vault: Arc<dyn SecretVault>,
    pub coordinator: Arc<EscalationCoordinator>,
    pub ledger: Arc<AuditLedger>,
    pub escalation_timeout_secs: u64,
    pub upstream_tls_root_store: Option<Arc<RootCertStore>>,
    /// High-entropy per-run password, compared in constant time. Placeholder names never
    /// authenticate.
    pub session_token: Zeroizing<String>,
    /// The `HYP_GHOST_*` placeholder whose vault value is the real `redis://` / `rediss://` DSN.
    pub placeholder: String,
    /// The local user this listener accepts (see [`hyperion_core::ghost_redis_user_for`]).
    pub ghost_user: String,
    /// Host scope of the placeholder; the DSN's host must match before Hyperion dials.
    pub upstream_host_scope: Option<Vec<String>>,
}

/// Running handle for a Ghost Redis listener.
pub struct RedisProxyHandle {
    pub local_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    join_handle: tokio::task::JoinHandle<()>,
}

impl RedisProxyHandle {
    /// Signals the accept loop and every session to stop and awaits exit.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.join_handle.await;
    }
}

/// Starts a Ghost Redis loopback listener on `config.bind_addr`.
pub async fn start_redis_proxy(config: RedisProxyConfig) -> Result<RedisProxyHandle, ProxyError> {
    let listener = TcpListener::bind(config.bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let shared = Arc::new(config);
    let conn_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_REDIS_CONNECTIONS));

    let join_handle = tokio::spawn(async move {
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, peer_addr)) => {
                            let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                                warn!(%peer_addr, "rejecting redis connection: concurrency cap reached");
                                drop(stream);
                                continue;
                            };
                            let cfg = Arc::clone(&shared);
                            let conn_shutdown = shutdown_rx.clone();
                            tasks.spawn(async move {
                                let _permit = permit;
                                if let Err(err) = handle_redis_connection(stream, cfg, conn_shutdown).await {
                                    debug!(%peer_addr, error = %err, "redis proxy session ended");
                                }
                            });
                        }
                        Err(err) => {
                            warn!(error = %err, "redis proxy accept failed");
                            tokio::time::sleep(Duration::from_millis(25)).await;
                        }
                    }
                }
            }
        }
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    });

    Ok(RedisProxyHandle {
        local_addr,
        shutdown_tx,
        join_handle,
    })
}

// ---------------------------------------------------------------------------
// Credentials
// ---------------------------------------------------------------------------

fn dsn_digest(dsn: &RedisDsn) -> [u8; 32] {
    let mut hasher = Sha256::new();
    let user = dsn.user.as_deref().unwrap_or("");
    let password = dsn.password.as_ref().map(|p| p.as_str()).unwrap_or("");
    for part in [
        &[u8::from(dsn.tls)][..],
        user.as_bytes(),
        password.as_bytes(),
        dsn.host.as_bytes(),
        &dsn.port.to_be_bytes(),
        &dsn.db.to_be_bytes(),
    ] {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// Resolves the granted DSN, enforcing the host scope before anything is dialed.
fn resolve_granted_dsn(config: &RedisProxyConfig) -> Result<RedisDsn, &'static str> {
    let secret = config
        .vault
        .get(&config.placeholder)
        .map_err(|_| "ERR Hyperion could not resolve this Redis credential")?;
    let dsn = parse_redis_dsn(secret.expose())
        .ok_or("ERR Hyperion could not parse this Redis credential")?;
    if let Some(scope) = config.upstream_host_scope.as_deref()
        && !scope
            .iter()
            .any(|pattern| hyperion_core::host_matches_pattern(&dsn.host, pattern))
    {
        return Err("ERR Hyperion refused: upstream host is outside this secret's scope");
    }
    Ok(dsn)
}

fn credential_still_valid(config: &RedisProxyConfig, digest: &[u8; 32]) -> bool {
    let Ok(secret) = config.vault.get(&config.placeholder) else {
        return false;
    };
    matches!(parse_redis_dsn(secret.expose()), Some(dsn) if dsn_digest(&dsn) == *digest)
}

/// Checks `[user] pass` against the listener's ghost user and per-run token (constant time).
fn ghost_credentials_match(config: &RedisProxyConfig, user: Option<&[u8]>, pass: &[u8]) -> bool {
    let user_ok = match user {
        Some(u) => bool::from(u.ct_eq(config.ghost_user.as_bytes())),
        None => true,
    };
    let pass_ok = bool::from(pass.ct_eq(config.session_token.as_bytes()));
    user_ok & pass_ok
}

/// What a `HELLO` asked for: protocol version, optional AUTH pair, optional SETNAME.
struct HelloRequest {
    proto: Option<Vec<u8>>,
    auth: Option<(Vec<u8>, Zeroizing<Vec<u8>>)>,
    setname: Option<Vec<u8>>,
}

fn parse_hello(cmd: &RedisCommand) -> Option<HelloRequest> {
    let mut req = HelloRequest {
        proto: None,
        auth: None,
        setname: None,
    };
    let mut i = 1;
    if let Some(p) = cmd.args.get(1)
        && !p.eq_ignore_ascii_case(b"AUTH")
        && !p.eq_ignore_ascii_case(b"SETNAME")
    {
        if p.as_slice() != b"2" && p.as_slice() != b"3" {
            return None;
        }
        req.proto = Some(p.clone());
        i = 2;
    }
    while i < cmd.args.len() {
        let opt = &cmd.args[i];
        if opt.eq_ignore_ascii_case(b"AUTH") && req.auth.is_none() {
            let user = cmd.args.get(i + 1)?.clone();
            let pass = Zeroizing::new(cmd.args.get(i + 2)?.clone());
            req.auth = Some((user, pass));
            i += 3;
        } else if opt.eq_ignore_ascii_case(b"SETNAME") && req.setname.is_none() {
            req.setname = Some(cmd.args.get(i + 1)?.clone());
            i += 2;
        } else {
            return None;
        }
    }
    Some(req)
}

/// Builds `HELLO <proto> [AUTH real-user real-pass] [SETNAME name]` in a zeroizing buffer.
fn build_upstream_hello(
    proto: Option<&[u8]>,
    dsn: Option<&RedisDsn>,
    setname: Option<&[u8]>,
) -> Zeroizing<Vec<u8>> {
    let mut args: Vec<Zeroizing<Vec<u8>>> = vec![Zeroizing::new(b"HELLO".to_vec())];
    if let Some(p) = proto {
        args.push(Zeroizing::new(p.to_vec()));
    } else if dsn.is_some_and(|d| d.password.is_some()) || setname.is_some() {
        // HELLO options require a protocol version.
        args.push(Zeroizing::new(b"2".to_vec()));
    }
    if let Some(d) = dsn
        && let Some(pass) = d.password.as_ref()
    {
        args.push(Zeroizing::new(b"AUTH".to_vec()));
        args.push(Zeroizing::new(
            d.user.as_deref().unwrap_or("default").as_bytes().to_vec(),
        ));
        args.push(Zeroizing::new(pass.as_bytes().to_vec()));
    }
    if let Some(name) = setname {
        args.push(Zeroizing::new(b"SETNAME".to_vec()));
        args.push(Zeroizing::new(name.to_vec()));
    }
    let refs: Vec<&[u8]> = args.iter().map(|a| a.as_slice()).collect();
    Zeroizing::new(encode_command(&refs))
}

fn build_upstream_auth(dsn: &RedisDsn) -> Option<Zeroizing<Vec<u8>>> {
    let pass = dsn.password.as_ref()?;
    let bytes = match dsn.user.as_deref() {
        Some(user) => encode_command(&[b"AUTH".as_slice(), user.as_bytes(), pass.as_bytes()]),
        None => encode_command(&[b"AUTH".as_slice(), pass.as_bytes()]),
    };
    Some(Zeroizing::new(bytes))
}

// ---------------------------------------------------------------------------
// Upstream
// ---------------------------------------------------------------------------

async fn connect_upstream(
    dsn: &RedisDsn,
    custom_root_store: Option<&Arc<RootCertStore>>,
) -> Result<UpstreamStream, String> {
    let tcp = tokio::time::timeout(
        UPSTREAM_CONNECT_TIMEOUT,
        TcpStream::connect((dsn.host.as_str(), dsn.port)),
    )
    .await
    .map_err(|_| "timed out connecting to upstream redis".to_owned())?
    .map_err(|err| format!("failed to connect to upstream redis: {err}"))?;
    if !dsn.tls {
        return Ok(UpstreamStream::Plain(tcp));
    }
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
        .map_err(|_| "invalid upstream redis server name for TLS".to_owned())?;
    let connector = TlsConnector::from(Arc::new(tls_config));
    let tls = tokio::time::timeout(
        UPSTREAM_CONNECT_TIMEOUT,
        connector.connect(server_name, tcp),
    )
    .await
    .map_err(|_| "timed out negotiating upstream redis TLS".to_owned())?
    .map_err(|err| format!("upstream redis TLS handshake failed: {err}"))?;
    Ok(UpstreamStream::Tls(Box::new(tls)))
}

/// Reads exactly `count` top-level replies (push frames skipped), bounded.
async fn read_handshake_replies<S: AsyncRead + Unpin>(
    upstream: &mut S,
    count: usize,
) -> Result<Vec<Vec<u8>>, String> {
    let mut framer = RespReplyFramer::new();
    let mut replies: Vec<Vec<u8>> = Vec::with_capacity(count);
    let mut current: Vec<u8> = Vec::new();
    let mut total = 0usize;
    let mut chunk = [0u8; 4096];
    let mut events = Vec::new();
    while replies.len() < count {
        let n = upstream
            .read(&mut chunk)
            .await
            .map_err(|err| format!("upstream redis read failed: {err}"))?;
        if n == 0 {
            return Err("upstream redis closed during handshake".to_owned());
        }
        total = total.saturating_add(n);
        if total > MAX_HANDSHAKE_REPLY_BYTES {
            return Err("upstream redis handshake reply too large".to_owned());
        }
        events.clear();
        framer
            .feed(&chunk[..n], &mut events)
            .map_err(|err| format!("malformed upstream redis reply: {err}"))?;
        let mut cursor = 0;
        for ev in &events {
            if let ReplyEvent::End { at } = *ev {
                current.extend_from_slice(&chunk[cursor..at]);
                cursor = at;
                let frame = std::mem::take(&mut current);
                if frame.first() != Some(&b'>') {
                    replies.push(frame);
                }
            }
        }
        if replies.len() >= count && cursor < n {
            return Err("upstream redis sent unsolicited data during handshake".to_owned());
        }
        current.extend_from_slice(&chunk[cursor..n]);
    }
    Ok(replies)
}

fn is_error_reply(frame: &[u8]) -> bool {
    matches!(frame.first(), Some(b'-' | b'!'))
}

/// How the client authenticated, which decides the upstream handshake and the client reply.
enum ClientAuth {
    Auth,
    Hello {
        proto: Option<Vec<u8>>,
        setname: Option<Vec<u8>>,
    },
}

/// Dials and authenticates upstream with the real credential. Returns the stream and the bytes
/// to send the client as the reply to its AUTH / HELLO.
async fn open_upstream(
    config: &RedisProxyConfig,
    dsn: &RedisDsn,
    how: &ClientAuth,
) -> Result<(UpstreamStream, Vec<u8>), String> {
    let mut upstream = connect_upstream(dsn, config.upstream_tls_root_store.as_ref()).await?;
    tokio::time::timeout(UPSTREAM_AUTH_TIMEOUT, async {
        let mut payload: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
        let mut expected = 0usize;
        let mut hello_index = None;
        match how {
            ClientAuth::Auth => {
                if let Some(auth) = build_upstream_auth(dsn) {
                    payload.extend_from_slice(&auth);
                    expected += 1;
                }
            }
            ClientAuth::Hello { proto, setname } => {
                let hello = build_upstream_hello(proto.as_deref(), Some(dsn), setname.as_deref());
                payload.extend_from_slice(&hello);
                hello_index = Some(expected);
                expected += 1;
            }
        }
        if dsn.db != 0 {
            let db = dsn.db.to_string();
            payload.extend_from_slice(&encode_command(&[b"SELECT".as_slice(), db.as_bytes()]));
            expected += 1;
        }
        if expected == 0 {
            return Ok((upstream, build_redis_ok()));
        }
        upstream
            .write_all(&payload)
            .await
            .map_err(|err| format!("failed writing upstream redis handshake: {err}"))?;
        upstream
            .flush()
            .await
            .map_err(|err| format!("failed flushing upstream redis handshake: {err}"))?;
        drop(payload);
        let replies = read_handshake_replies(&mut upstream, expected).await?;
        if replies.iter().any(|r| is_error_reply(r)) {
            // The upstream error text is not relayed: it may describe the real account.
            return Err("upstream redis rejected the handshake".to_owned());
        }
        let client_reply = match hello_index.and_then(|i| replies.get(i)) {
            Some(hello_reply) => hello_reply.clone(),
            None => build_redis_ok(),
        };
        Ok((upstream, client_reply))
    })
    .await
    .map_err(|_| "upstream redis handshake timed out".to_owned())?
}

// ---------------------------------------------------------------------------
// Local authentication
// ---------------------------------------------------------------------------

struct Authenticated {
    upstream: UpstreamStream,
    dsn_digest: [u8; 32],
    host_port: String,
    db: u32,
    leftover: Vec<u8>,
}

async fn write_flush<W: AsyncWrite + Unpin>(w: &mut W, bytes: &[u8]) -> Result<(), String> {
    w.write_all(bytes)
        .await
        .map_err(|err| format!("redis write failed: {err}"))?;
    w.flush()
        .await
        .map_err(|err| format!("redis flush failed: {err}"))
}

/// Runs the pre-auth phase. `Ok(None)` means the client quit or disconnected.
async fn authenticate_client(
    client: &mut TcpStream,
    config: &RedisProxyConfig,
) -> Result<Option<Authenticated>, String> {
    let mut buf: Vec<u8> = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    let mut commands = 0usize;
    let mut failures = 0usize;
    loop {
        let parsed = match parse_command(&buf) {
            Ok(p) => p,
            Err(err) => {
                let _ = write_flush(client, &build_redis_error("ERR Protocol error")).await;
                return Err(format!("malformed pre-auth redis command: {err}"));
            }
        };
        let Some((parsed, consumed)) = parsed else {
            if buf.len() >= MAX_PREAUTH_BYTES {
                return Err("pre-auth redis buffer limit exceeded".to_owned());
            }
            let n = client
                .read(&mut chunk)
                .await
                .map_err(|err| format!("client read error: {err}"))?;
            if n == 0 {
                return Ok(None);
            }
            let take = n.min(MAX_PREAUTH_BYTES.saturating_sub(buf.len()).max(1));
            buf.extend_from_slice(&chunk[..take]);
            continue;
        };
        // Pre-auth bytes may carry the token: never let them outlive this loop unwiped.
        let frame: Zeroizing<Vec<u8>> = Zeroizing::new(buf.drain(..consumed).collect());
        drop(frame);
        let ParsedCommand::Command(cmd) = parsed else {
            continue;
        };
        commands += 1;
        if commands > MAX_PREAUTH_COMMANDS {
            let _ = write_flush(client, &build_redis_error(NOAUTH_MSG)).await;
            return Err("too many pre-auth redis commands".to_owned());
        }

        let how = match classify_redis_command(&cmd.args) {
            RedisVerdict::Control(RedisControl::Quit) => {
                let _ = write_flush(client, &build_redis_ok()).await;
                return Ok(None);
            }
            RedisVerdict::Control(RedisControl::Auth) => {
                let ok = match cmd.args.len() {
                    2 => ghost_credentials_match(config, None, &cmd.args[1]),
                    3 => ghost_credentials_match(config, Some(&cmd.args[1]), &cmd.args[2]),
                    _ => false,
                };
                if ok { Some(ClientAuth::Auth) } else { None }
            }
            RedisVerdict::Control(RedisControl::Hello) => match parse_hello(&cmd) {
                None => {
                    write_flush(
                        client,
                        &build_redis_error("NOPROTO unsupported protocol version"),
                    )
                    .await?;
                    continue;
                }
                Some(hello) => match hello.auth.as_ref() {
                    None => {
                        write_flush(client, &build_redis_error(HELLO_NOAUTH_MSG)).await?;
                        continue;
                    }
                    Some((user, pass)) => {
                        if ghost_credentials_match(config, Some(user), pass) {
                            Some(ClientAuth::Hello {
                                proto: hello.proto,
                                setname: hello.setname,
                            })
                        } else {
                            None
                        }
                    }
                },
            },
            _ => {
                write_flush(client, &build_redis_error(NOAUTH_MSG)).await?;
                continue;
            }
        };
        zeroize_args(cmd);

        let Some(how) = how else {
            failures += 1;
            write_flush(client, &build_redis_error(WRONGPASS_MSG)).await?;
            if failures >= MAX_AUTH_FAILURES {
                return Err("too many failed redis authentication attempts".to_owned());
            }
            continue;
        };

        let dsn = match resolve_granted_dsn(config) {
            Ok(dsn) => dsn,
            Err(msg) => {
                let _ = write_flush(client, &build_redis_error(msg)).await;
                return Err(msg.to_owned());
            }
        };
        let (upstream, reply) = match open_upstream(config, &dsn, &how).await {
            Ok(ok) => ok,
            Err(err) => {
                warn!(error = %err, host = %dsn.host, port = dsn.port, "upstream redis handshake failed");
                let _ = write_flush(
                    client,
                    &build_redis_error("ERR Hyperion failed to connect to upstream Redis"),
                )
                .await;
                return Err(err);
            }
        };
        write_flush(client, &reply).await?;
        return Ok(Some(Authenticated {
            upstream,
            dsn_digest: dsn_digest(&dsn),
            host_port: format!("{}:{}", dsn.host, dsn.port),
            db: dsn.db,
            leftover: std::mem::take(&mut buf),
        }));
    }
}

fn zeroize_args(cmd: RedisCommand) {
    for arg in cmd.args {
        drop(Zeroizing::new(arg));
    }
}

// ---------------------------------------------------------------------------
// Relay
// ---------------------------------------------------------------------------

/// Who owns the next upstream reply.
#[derive(Debug)]
enum Slot {
    /// Forward the reply to the client.
    Forward,
    /// Consume the reply silently (a `DISCARD` Hyperion sent in place of a denied `EXEC`).
    Swallow,
    /// A local reply, emitted once every earlier slot has been answered.
    Local(Vec<u8>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Disposition {
    Idle,
    Forward,
    ForwardAndPop,
    SwallowAndPop,
}

enum AfterDecision {
    /// Forward this command; `streaming` switches the connection to streaming mode.
    Forward { bytes: Vec<u8>, streaming: bool },
    /// Gate an `EXEC`; `streaming` if a queued command changes the reply stream.
    Exec { streaming: bool },
}

type DecisionFuture = Pin<Box<dyn Future<Output = bool> + Send>>;

struct Pending {
    decision: DecisionFuture,
    then: AfterDecision,
}

#[derive(Default)]
struct MultiState {
    active: bool,
    poisoned: bool,
    worst: Option<RedisRiskKind>,
    streaming: bool,
    previews: Vec<String>,
    queued: usize,
}

impl MultiState {
    /// Records a queued command for the EXEC escalation preview (bounded).
    fn note_queued(&mut self, cmd: &RedisCommand) {
        self.queued += 1;
        if self.previews.len() < MAX_MULTI_PREVIEWS {
            self.previews.push(redact_redis_preview(&cmd.args));
        }
    }
}

enum Flow {
    Continue,
    Close,
}

struct Relay<C, U> {
    config: Arc<RedisProxyConfig>,
    client_w: C,
    upstream_w: U,
    host_port: String,
    db: u32,
    digest: [u8; 32],
    slots: VecDeque<Slot>,
    disposition: Disposition,
    streaming: bool,
    multi: MultiState,
    pending: Option<Pending>,
    /// An approved stream-changing command waiting for earlier replies to drain.
    held: Option<Vec<u8>>,
    client_buf: Vec<u8>,
    budget: BufferBudget,
}

impl<C, U> Relay<C, U>
where
    C: AsyncWrite + Unpin,
    U: AsyncWrite + Unpin,
{
    fn can_read_client(&self) -> bool {
        self.pending.is_none() && self.held.is_none() && self.slots.len() < MAX_PENDING_REPLIES
    }

    fn credential_expired(&self) -> bool {
        !credential_still_valid(&self.config, &self.digest)
    }

    async fn close_expired(&mut self) -> Flow {
        let _ = write_flush(
            &mut self.client_w,
            &build_redis_error(CREDENTIAL_EXPIRED_MSG),
        )
        .await;
        Flow::Close
    }

    async fn forward(&mut self, bytes: &[u8], slot: Slot) -> Result<(), String> {
        self.upstream_w
            .write_all(bytes)
            .await
            .map_err(|err| format!("failed forwarding command upstream: {err}"))?;
        self.upstream_w
            .flush()
            .await
            .map_err(|err| format!("failed flushing upstream: {err}"))?;
        if !self.streaming {
            self.slots.push_back(slot);
        }
        Ok(())
    }

    /// Queues a local reply in order. In streaming mode order cannot be guaranteed: close.
    async fn local(&mut self, bytes: Vec<u8>) -> Result<Flow, String> {
        if self.streaming {
            let _ = write_flush(&mut self.client_w, &bytes).await;
            return Ok(Flow::Close);
        }
        self.slots.push_back(Slot::Local(bytes));
        self.flush_locals().await?;
        Ok(Flow::Continue)
    }

    async fn flush_locals(&mut self) -> Result<(), String> {
        let mut wrote = false;
        while let Some(Slot::Local(_)) = self.slots.front() {
            if let Some(Slot::Local(bytes)) = self.slots.pop_front() {
                self.client_w
                    .write_all(&bytes)
                    .await
                    .map_err(|err| format!("client write failed: {err}"))?;
                wrote = true;
            }
        }
        if wrote {
            self.client_w
                .flush()
                .await
                .map_err(|err| format!("client flush failed: {err}"))?;
        }
        Ok(())
    }

    async fn try_release_held(&mut self) -> Result<(), String> {
        if self.held.is_some() && self.slots.is_empty() && !self.disposition_open() {
            if let Some(bytes) = self.held.take() {
                self.streaming = true;
                self.forward(&bytes, Slot::Forward).await?;
            }
        }
        Ok(())
    }

    fn disposition_open(&self) -> bool {
        self.disposition != Disposition::Idle
    }

    async fn write_client_segment(&mut self, seg: &[u8]) -> Result<(), String> {
        if seg.is_empty() {
            return Ok(());
        }
        match self.disposition {
            Disposition::Forward | Disposition::ForwardAndPop => self
                .client_w
                .write_all(seg)
                .await
                .map_err(|err| format!("client write failed: {err}")),
            Disposition::SwallowAndPop => Ok(()),
            Disposition::Idle => Err("upstream bytes outside a reply frame".to_owned()),
        }
    }

    /// Routes one chunk of upstream bytes to reply slots.
    async fn on_upstream(
        &mut self,
        framer: &mut RespReplyFramer,
        data: &[u8],
    ) -> Result<(), String> {
        let mut events = Vec::new();
        framer
            .feed(data, &mut events)
            .map_err(|err| format!("malformed upstream redis reply: {err}"))?;
        let mut cursor = 0;
        for ev in events {
            match ev {
                ReplyEvent::Start { at, kind } => {
                    self.write_client_segment(&data[cursor..at]).await?;
                    cursor = at;
                    self.disposition = if self.streaming || kind == b'>' {
                        Disposition::Forward
                    } else {
                        match self.slots.front() {
                            Some(Slot::Forward) => Disposition::ForwardAndPop,
                            Some(Slot::Swallow) => Disposition::SwallowAndPop,
                            // Locals are flushed eagerly, so an empty queue means the server
                            // replied to nothing Hyperion forwarded: desync, fail closed.
                            _ => return Err("unsolicited upstream redis reply".to_owned()),
                        }
                    };
                }
                ReplyEvent::End { at } => {
                    self.write_client_segment(&data[cursor..at]).await?;
                    cursor = at;
                    if matches!(
                        self.disposition,
                        Disposition::ForwardAndPop | Disposition::SwallowAndPop
                    ) {
                        self.slots.pop_front();
                    }
                    self.disposition = Disposition::Idle;
                    self.flush_locals().await?;
                }
            }
        }
        self.write_client_segment(&data[cursor..]).await?;
        self.client_w
            .flush()
            .await
            .map_err(|err| format!("client flush failed: {err}"))?;
        self.try_release_held().await
    }

    fn start_escalation(&mut self, kind: RedisRiskKind, preview: String, then: AfterDecision) {
        let decision = Box::pin(escalate(
            Arc::clone(&self.config),
            self.host_port.clone(),
            self.db,
            kind,
            preview,
        ));
        self.pending = Some(Pending { decision, then });
    }

    async fn on_decision(&mut self, allowed: bool, then: AfterDecision) -> Result<Flow, String> {
        if allowed && self.credential_expired() {
            return Ok(self.close_expired().await);
        }
        match then {
            AfterDecision::Forward { bytes, streaming } => {
                if !allowed {
                    return self.local(build_redis_error(DENIED_MSG)).await;
                }
                if streaming {
                    self.held = Some(bytes);
                    self.try_release_held().await?;
                } else {
                    self.forward(&bytes, Slot::Forward).await?;
                }
            }
            AfterDecision::Exec { streaming } => {
                if !allowed {
                    return self.abort_exec(EXEC_DENIED_MSG).await;
                }
                let exec = encode_command(&[b"EXEC".as_slice()]);
                if streaming {
                    self.held = Some(exec);
                    self.try_release_held().await?;
                } else {
                    self.forward(&exec, Slot::Forward).await?;
                }
            }
        }
        Ok(Flow::Continue)
    }

    /// Replaces `EXEC` with `DISCARD` upstream (reply swallowed) and answers locally.
    async fn abort_exec(&mut self, msg: &str) -> Result<Flow, String> {
        let discard = encode_command(&[b"DISCARD".as_slice()]);
        self.forward(&discard, Slot::Swallow).await?;
        self.local(build_redis_error(msg)).await
    }

    /// Parses and routes buffered client commands, in order, until blocked.
    async fn process_client(&mut self) -> Result<Flow, String> {
        while self.can_read_client() {
            let (parsed, consumed) = match parse_command(&self.client_buf) {
                Ok(Some(ok)) => ok,
                Ok(None) => break,
                Err(err) => {
                    // Protocol errors are answered in order, then the connection closes.
                    let _ = self.local(build_redis_error("ERR Protocol error")).await;
                    return Err(format!("malformed client redis command: {err}"));
                }
            };
            self.client_buf.drain(..consumed);
            self.client_buf.shrink_to(RETAINED_CLIENT_BUF_BYTES);
            self.budget.release(consumed);
            let ParsedCommand::Command(cmd) = parsed else {
                continue;
            };
            if self.credential_expired() {
                return Ok(self.close_expired().await);
            }
            if let Flow::Close = self.route(cmd).await? {
                return Ok(Flow::Close);
            }
        }
        Ok(Flow::Continue)
    }

    async fn route(&mut self, cmd: RedisCommand) -> Result<Flow, String> {
        let verdict = classify_redis_command(&cmd.args);
        match verdict {
            RedisVerdict::Allow => {
                if self.multi.active {
                    self.multi.note_queued(&cmd);
                }
                self.forward(&cmd.encode(), Slot::Forward).await?;
                Ok(Flow::Continue)
            }
            RedisVerdict::Escalate(kind) => self.route_risky(kind, &cmd).await,
            RedisVerdict::Control(control) => self.route_control(control, cmd).await,
        }
    }

    async fn route_risky(
        &mut self,
        kind: RedisRiskKind,
        cmd: &RedisCommand,
    ) -> Result<Flow, String> {
        let preview = redact_redis_preview(&cmd.args);
        if self.multi.active {
            // Queued, not run: record the risk now and gate EXEC on the worst one.
            if self
                .multi
                .worst
                .is_none_or(|w| kind.severity() > w.severity())
            {
                self.multi.worst = Some(kind);
            }
            self.multi.streaming |= kind.changes_reply_stream();
            self.multi.note_queued(cmd);
            self.forward(&cmd.encode(), Slot::Forward).await?;
            return Ok(Flow::Continue);
        }
        self.start_escalation(
            kind,
            preview,
            AfterDecision::Forward {
                bytes: cmd.encode(),
                streaming: kind.changes_reply_stream(),
            },
        );
        Ok(Flow::Continue)
    }

    async fn route_control(
        &mut self,
        control: RedisControl,
        cmd: RedisCommand,
    ) -> Result<Flow, String> {
        match control {
            RedisControl::Quit => {
                self.forward(&cmd.encode(), Slot::Forward).await?;
                Ok(Flow::Continue)
            }
            RedisControl::Reset => {
                // RESET would drop the upstream authentication Hyperion performed.
                if self.multi.active {
                    self.multi.poisoned = true;
                }
                self.local(build_redis_error(
                    "ERR Hyperion does not allow RESET on a Ghost Redis connection",
                ))
                .await
            }
            RedisControl::Auth | RedisControl::Hello => self.route_reauth(control, cmd).await,
            RedisControl::Select => {
                let same_db = cmd.args.len() == 2
                    && std::str::from_utf8(&cmd.args[1])
                        .ok()
                        .and_then(|s| s.parse::<u32>().ok())
                        == Some(self.db);
                if same_db {
                    if self.multi.active {
                        self.multi.note_queued(&cmd);
                    }
                    self.forward(&cmd.encode(), Slot::Forward).await?;
                    Ok(Flow::Continue)
                } else {
                    self.route_risky(RedisRiskKind::CrossDb, &cmd).await
                }
            }
            RedisControl::Multi => {
                if !self.multi.active {
                    self.multi = MultiState {
                        active: true,
                        ..MultiState::default()
                    };
                }
                self.forward(&cmd.encode(), Slot::Forward).await?;
                Ok(Flow::Continue)
            }
            RedisControl::Discard => {
                self.multi = MultiState::default();
                self.forward(&cmd.encode(), Slot::Forward).await?;
                Ok(Flow::Continue)
            }
            RedisControl::Exec => {
                if !self.multi.active {
                    self.forward(&cmd.encode(), Slot::Forward).await?;
                    return Ok(Flow::Continue);
                }
                let multi = std::mem::take(&mut self.multi);
                if multi.poisoned {
                    return self.abort_exec(EXEC_POISONED_MSG).await;
                }
                match multi.worst {
                    None => {
                        self.forward(&cmd.encode(), Slot::Forward).await?;
                        Ok(Flow::Continue)
                    }
                    Some(kind) => {
                        let mut preview = format!("MULTI ({} queued):", multi.queued);
                        for p in &multi.previews {
                            preview.push_str(" ");
                            preview.push_str(p);
                            preview.push(';');
                        }
                        self.start_escalation(
                            kind,
                            preview,
                            AfterDecision::Exec {
                                streaming: multi.streaming,
                            },
                        );
                        Ok(Flow::Continue)
                    }
                }
            }
        }
    }

    /// AUTH / HELLO after authentication. Hyperion never re-sends the real credential: a
    /// valid ghost AUTH is answered locally, HELLO is forwarded without its AUTH clause.
    async fn route_reauth(
        &mut self,
        control: RedisControl,
        cmd: RedisCommand,
    ) -> Result<Flow, String> {
        if self.multi.active {
            self.multi.poisoned = true;
            zeroize_args(cmd);
            return self
                .local(build_redis_error(
                    "ERR Hyperion does not allow AUTH or HELLO inside MULTI",
                ))
                .await;
        }
        if control == RedisControl::Auth {
            let ok = match cmd.args.len() {
                2 => ghost_credentials_match(&self.config, None, &cmd.args[1]),
                3 => ghost_credentials_match(&self.config, Some(&cmd.args[1]), &cmd.args[2]),
                _ => false,
            };
            zeroize_args(cmd);
            let reply = if ok {
                build_redis_ok()
            } else {
                build_redis_error(WRONGPASS_MSG)
            };
            return self.local(reply).await;
        }
        let Some(hello) = parse_hello(&cmd) else {
            zeroize_args(cmd);
            return self
                .local(build_redis_error("NOPROTO unsupported protocol version"))
                .await;
        };
        zeroize_args(cmd);
        if let Some((user, pass)) = hello.auth.as_ref()
            && !ghost_credentials_match(&self.config, Some(user), pass)
        {
            return self.local(build_redis_error(WRONGPASS_MSG)).await;
        }
        let bytes = build_upstream_hello(hello.proto.as_deref(), None, hello.setname.as_deref());
        self.forward(&bytes, Slot::Forward).await?;
        Ok(Flow::Continue)
    }
}

async fn wait_decision(pending: &mut Option<Pending>) -> bool {
    match pending {
        Some(p) => p.decision.as_mut().await,
        None => std::future::pending().await,
    }
}

async fn handle_redis_connection(
    mut client: TcpStream,
    config: Arc<RedisProxyConfig>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), String> {
    let auth = tokio::time::timeout(
        LOCAL_AUTH_TIMEOUT,
        authenticate_client(&mut client, &config),
    )
    .await
    .map_err(|_| "timed out during local redis authentication".to_owned())??;
    let Some(auth) = auth else {
        return Ok(());
    };

    let (mut client_r, client_w) = tokio::io::split(client);
    let (mut upstream_r, upstream_w) = tokio::io::split(auth.upstream);
    let mut budget = BufferBudget::default();
    if !budget.reserve(auth.leftover.len()) {
        return Err("redis buffer budget exhausted".to_owned());
    }
    let mut relay: Relay<WriteHalf<TcpStream>, WriteHalf<UpstreamStream>> = Relay {
        config: Arc::clone(&config),
        client_w,
        upstream_w,
        host_port: auth.host_port,
        db: auth.db,
        digest: auth.dsn_digest,
        slots: VecDeque::new(),
        disposition: Disposition::Idle,
        streaming: false,
        multi: MultiState::default(),
        pending: None,
        held: None,
        client_buf: auth.leftover,
        budget,
    };
    let mut framer = RespReplyFramer::new();
    let mut client_chunk = vec![0u8; IO_CHUNK_BYTES];
    let mut upstream_chunk = vec![0u8; IO_CHUNK_BYTES];
    let mut ttl_watchdog = tokio::time::interval(CREDENTIAL_RECHECK_INTERVAL);
    ttl_watchdog.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let result = async {
        if let Flow::Close = relay.process_client().await? {
            return Ok(());
        }
        loop {
            let can_read = relay.can_read_client();
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        return Ok(());
                    }
                }
                _ = ttl_watchdog.tick() => {
                    if relay.credential_expired() {
                        relay.close_expired().await;
                        return Err("redis credential expired".to_owned());
                    }
                }
                allowed = wait_decision(&mut relay.pending) => {
                    let Some(pending) = relay.pending.take() else { continue };
                    if let Flow::Close = relay.on_decision(allowed, pending.then).await? {
                        return Ok(());
                    }
                    if let Flow::Close = relay.process_client().await? {
                        return Ok(());
                    }
                }
                res = upstream_r.read(&mut upstream_chunk) => {
                    let n = match res {
                        Ok(0) => return Ok(()),
                        Ok(n) => n,
                        Err(err) => return Err(format!("upstream read error: {err}")),
                    };
                    relay.on_upstream(&mut framer, &upstream_chunk[..n]).await?;
                    if let Flow::Close = relay.process_client().await? {
                        return Ok(());
                    }
                }
                res = client_r.read(&mut client_chunk), if can_read => {
                    let n = match res {
                        Ok(0) => return Ok(()),
                        Ok(n) => n,
                        Err(err) => return Err(format!("client read error: {err}")),
                    };
                    if relay.client_buf.len().saturating_add(n) > MAX_REDIS_COMMAND_BYTES
                        || !relay.budget.reserve(n)
                    {
                        let _ = relay.local(build_redis_error("ERR Hyperion redis buffer limit exceeded")).await;
                        return Err("client redis buffer exceeded limit".to_owned());
                    }
                    relay.client_buf.extend_from_slice(&client_chunk[..n]);
                    if let Flow::Close = relay.process_client().await? {
                        return Ok(());
                    }
                }
            }
        }
    }
    .await;

    let _ = relay.client_w.flush().await;
    let _ = relay.client_w.shutdown().await;
    let _ = relay.upstream_w.shutdown().await;
    result
}

// ---------------------------------------------------------------------------
// Escalation
// ---------------------------------------------------------------------------

/// Freezes one command (or one transaction) for a human decision. Only the redacted preview
/// leaves this function.
async fn escalate(
    config: Arc<RedisProxyConfig>,
    host_port: String,
    db: u32,
    kind: RedisRiskKind,
    preview: String,
) -> bool {
    let started_at = Instant::now();
    let ts_ms = current_time_ms();
    let request_id = generate_id("redis");
    let path = format!("/{db}/{}", kind.as_str());
    let freeze_req = FreezeRequest {
        method: "REDIS".to_owned(),
        host: host_port.clone(),
        path: path.clone(),
        rule_id: Some(kind.rule_id().to_owned()),
        rule_description: Some(match kind {
            RedisRiskKind::Unknown => "Redis command Hyperion cannot verify as safe".to_owned(),
            other => format!("Risky Redis command: {}", other.as_str()),
        }),
        ghost_placeholders: vec![config.placeholder.clone()],
        headers: BTreeMap::from([
            (PROTOCOL_HEADER.to_owned(), "redis".to_owned()),
            ("x-hyperion-redis-kind".to_owned(), kind.as_str().to_owned()),
        ]),
        body: preview.into_bytes(),
        timeout_secs: config.escalation_timeout_secs,
    };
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
                    Some("Redis escalation edit is not supported; failing closed".to_owned()),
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
                            .unwrap_or_else(|| "Redis command blocked by operator".to_owned()),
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
        method: "REDIS".to_owned(),
        host: host_port,
        path,
        action: PolicyAction::Freeze,
        rule_id: Some(kind.rule_id().to_owned()),
        ghost_placeholders: vec![config.placeholder.clone()],
        status_code: None,
        escalation_id,
        escalation_status,
        latency_ms: Some(u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX)),
        error: audit_error,
        lease_id: None,
    };
    if let Err(err) = config.ledger.record_audit_event(&event) {
        error!(error = %err, "failed to record redis audit event");
    }
    config.coordinator.publish_audit_event(event);
    allowed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cmd(parts: &[&str]) -> RedisCommand {
        RedisCommand {
            args: parts.iter().map(|p| p.as_bytes().to_vec()).collect(),
        }
    }

    #[test]
    fn hello_parsing_is_strict() {
        let h = parse_hello(&cmd(&["HELLO", "3", "AUTH", "u", "p", "SETNAME", "n"])).expect("ok");
        assert_eq!(h.proto.as_deref(), Some(b"3".as_slice()));
        assert!(h.auth.is_some());
        assert_eq!(h.setname.as_deref(), Some(b"n".as_slice()));
        assert!(parse_hello(&cmd(&["HELLO"])).is_some());
        assert!(parse_hello(&cmd(&["HELLO", "4"])).is_none());
        assert!(parse_hello(&cmd(&["HELLO", "3", "AUTH", "u"])).is_none());
        assert!(parse_hello(&cmd(&["HELLO", "3", "BOGUS"])).is_none());
    }

    #[test]
    fn upstream_handshake_commands_carry_real_credentials_only_upstream() {
        let dsn = parse_redis_dsn("redis://app:realpw@h:6379/2").expect("dsn");
        let auth = build_upstream_auth(&dsn).expect("auth");
        assert_eq!(
            auth.as_slice(),
            b"*3\r\n$4\r\nAUTH\r\n$3\r\napp\r\n$6\r\nrealpw\r\n"
        );
        let hello = build_upstream_hello(Some(b"3"), Some(&dsn), None);
        assert!(hello.windows(6).any(|w| w == b"realpw"));
        let nodsn = build_upstream_hello(Some(b"3"), None, Some(b"n"));
        assert!(!nodsn.windows(4).any(|w| w == b"AUTH"));
        let open = parse_redis_dsn("redis://h").expect("dsn");
        assert!(build_upstream_auth(&open).is_none());
        let default_user = parse_redis_dsn("redis://:pw@h").expect("dsn");
        let hello = build_upstream_hello(None, Some(&default_user), None);
        assert!(hello.windows(7).any(|w| w == b"default"));
    }

    #[test]
    fn digest_changes_on_rotation() {
        let a = parse_redis_dsn("redis://u:one@h/0").expect("dsn");
        let b = parse_redis_dsn("redis://u:two@h/0").expect("dsn");
        assert_ne!(dsn_digest(&a), dsn_digest(&b));
    }
}
