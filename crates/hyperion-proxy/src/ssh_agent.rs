//! Per-run ssh-agent proxy (v0.4).
//!
//! `hyp run` binds a private Unix socket (mode `0600` inside a `0700` per-run directory) and
//! points the child's `SSH_AUTH_SOCK` at it. Each client connection gets its own connection to
//! the user's real agent. Only identity listing, signing and `session-bind@openssh.com` are
//! forwarded; key loading/removal, lock/unlock and every other message get `SSH_AGENT_FAILURE`
//! without touching the real agent. Each sign request is decided by [`SshAgentPolicy`]:
//! auto-signed for an allowlisted, *proven* destination host, frozen for a human otherwise
//! (denied on timeout), or denied outright. Every sign decision is audited with the key
//! fingerprint and the host, never with signature bytes.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use hyperion_core::ssh_agent_wire::{
    AgentRequest, SSH_AGENT_EXTENSION_FAILURE, SSH_AGENT_FAILURE, SSH_AGENT_IDENTITIES_ANSWER,
    SSH_AGENT_SIGN_RESPONSE, SSH_AGENT_SUCCESS, SSH_AGENTC_EXTENSION, SessionBind, check_frame_len,
    encode_agent_frame, encode_identities_answer, failure_frame, parse_agent_request,
    parse_identities_answer, parse_userauth_sign_data, verify_session_bind,
};
use hyperion_core::{
    AuditEvent, AuditLedger, EscalationStatus, PolicyAction, SignDecision, SignVerdict,
    SshAgentPolicy,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tracing::{debug, error, warn};

use crate::error::ProxyError;
use crate::escalate::{
    EscalationCoordinator, FreezeRequest, FreezeResolution, PROTOCOL_HEADER, current_time_ms,
    generate_id,
};

/// Rule id recorded for every ssh-agent sign decision.
pub const SSH_AGENT_SIGN_RULE_ID: &str = "ssh-agent-sign";
/// Rule id recorded for refused management / unknown agent messages.
pub const SSH_AGENT_DENIED_RULE_ID: &str = "ssh-agent-denied";
/// Audit `method` for sign decisions.
pub const SSH_SIGN_METHOD: &str = "SSH-SIGN";

const MAX_CONCURRENT_AGENT_CONNECTIONS: usize = 64;
/// OpenSSH keeps at most 16 session bindings per agent connection; so do we.
const MAX_SESSION_BINDINGS: usize = 16;
const CLIENT_IDLE_TIMEOUT: Duration = Duration::from_secs(15 * 60);
const FRAME_BODY_TIMEOUT: Duration = Duration::from_secs(10);
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Generous: a hardware key may wait for a touch.
const UPSTREAM_REPLY_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_DISPLAY_USER_CHARS: usize = 64;

/// Configuration for [`start_ssh_agent_proxy`].
pub struct SshAgentProxyConfig {
    /// The user's real agent socket. Never exposed to the child.
    pub upstream_socket: PathBuf,
    pub policy: SshAgentPolicy,
    pub coordinator: Arc<EscalationCoordinator>,
    pub ledger: Arc<AuditLedger>,
    pub escalation_timeout_secs: u64,
}

/// Running per-run agent socket. Dropping it removes the socket directory.
pub struct SshAgentProxyHandle {
    socket_path: PathBuf,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    join_handle: tokio::task::JoinHandle<()>,
    _dir: tempfile::TempDir,
}

impl SshAgentProxyHandle {
    /// Path the child's `SSH_AUTH_SOCK` points to.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Stops accepting, aborts live connections (parked escalations are cancelled) and removes
    /// the socket directory.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.join_handle.await;
    }
}

/// Starts the per-run agent socket. Fails closed (no socket, an error) when the platform has
/// no Unix sockets or the real agent cannot be reached.
#[cfg(not(unix))]
pub async fn start_ssh_agent_proxy(
    _config: SshAgentProxyConfig,
) -> Result<SshAgentProxyHandle, ProxyError> {
    Err(ProxyError::ProxyServer(
        "the ssh-agent proxy requires Unix domain sockets".to_owned(),
    ))
}

/// Starts the per-run agent socket. Fails closed (no socket, an error) when the platform has
/// no Unix sockets or the real agent cannot be reached.
#[cfg(unix)]
pub async fn start_ssh_agent_proxy(
    config: SshAgentProxyConfig,
) -> Result<SshAgentProxyHandle, ProxyError> {
    use std::os::unix::fs::PermissionsExt;
    use tokio::net::{UnixListener, UnixStream};
    use tokio::sync::Semaphore;
    use tokio::task::JoinSet;

    // Prove the real agent answers before handing the child a socket that cannot work.
    match tokio::time::timeout(
        UPSTREAM_CONNECT_TIMEOUT,
        UnixStream::connect(&config.upstream_socket),
    )
    .await
    {
        Ok(Ok(_)) => {}
        _ => {
            return Err(ProxyError::ProxyServer(
                "cannot reach the ssh-agent named by SSH_AUTH_SOCK".to_owned(),
            ));
        }
    }

    let dir = tempfile::Builder::new()
        .prefix("hyp-ssh-")
        .tempdir()
        .map_err(ProxyError::Io)?;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
    let socket_path = dir.path().join("agent.sock");
    let listener = UnixListener::bind(&socket_path)?;
    std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))?;

    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
    let shared = Arc::new(config);
    let limit = Arc::new(Semaphore::new(MAX_CONCURRENT_AGENT_CONNECTIONS));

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
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _)) => {
                            let Ok(permit) = Arc::clone(&limit).try_acquire_owned() else {
                                warn!("rejecting ssh-agent connection: concurrency cap reached");
                                continue;
                            };
                            let cfg = Arc::clone(&shared);
                            tasks.spawn(async move {
                                let _permit = permit;
                                let upstream_path = cfg.upstream_socket.clone();
                                let connect = move || {
                                    let path = upstream_path.clone();
                                    async move {
                                        tokio::time::timeout(
                                            UPSTREAM_CONNECT_TIMEOUT,
                                            UnixStream::connect(path),
                                        )
                                        .await
                                        .ok()
                                        .and_then(Result::ok)
                                    }
                                };
                                if let Err(err) = serve_agent_client(stream, &cfg, connect).await {
                                    debug!(error = %err, "ssh-agent client session ended");
                                }
                            });
                        }
                        Err(err) => {
                            warn!(error = %err, "ssh-agent accept failed");
                            tokio::time::sleep(Duration::from_millis(25)).await;
                        }
                    }
                }
            }
        }
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    });

    Ok(SshAgentProxyHandle {
        socket_path,
        shutdown_tx,
        join_handle,
        _dir: dir,
    })
}

#[derive(Debug)]
enum FrameError {
    Io,
    BadLength,
    /// A zero-length frame: no message type at all.
    Empty,
    Timeout,
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Io => "agent socket I/O error",
            Self::BadLength => "agent frame length out of bounds",
            Self::Empty => "empty agent frame",
            Self::Timeout => "agent socket timed out",
        })
    }
}

/// Reads one bounded frame: `Ok(None)` on a clean EOF before a new frame.
async fn read_frame<S: AsyncRead + Unpin>(
    stream: &mut S,
    header_timeout: Duration,
) -> Result<Option<(u8, Vec<u8>)>, FrameError> {
    let mut len_buf = [0u8; 4];
    let first = tokio::time::timeout(header_timeout, stream.read(&mut len_buf[..1]))
        .await
        .map_err(|_| FrameError::Timeout)?
        .map_err(|_| FrameError::Io)?;
    if first == 0 {
        return Ok(None);
    }
    let len = tokio::time::timeout(FRAME_BODY_TIMEOUT, async {
        stream
            .read_exact(&mut len_buf[1..])
            .await
            .map_err(|_| FrameError::Io)?;
        let declared = u32::from_be_bytes(len_buf);
        if declared == 0 {
            return Err(FrameError::Empty);
        }
        let len = check_frame_len(declared).map_err(|_| FrameError::BadLength)?;
        Ok::<usize, FrameError>(len)
    })
    .await
    .map_err(|_| FrameError::Timeout)??;
    let mut body = vec![0u8; len];
    tokio::time::timeout(FRAME_BODY_TIMEOUT, stream.read_exact(&mut body))
        .await
        .map_err(|_| FrameError::Timeout)?
        .map_err(|_| FrameError::Io)?;
    let msg_type = body.first().copied().ok_or(FrameError::BadLength)?;
    body.remove(0);
    Ok(Some((msg_type, body)))
}

/// Every write has a deadline; a peer that stops reading is dropped.
async fn write_all<S: AsyncWrite + Unpin>(stream: &mut S, bytes: &[u8]) -> Result<(), FrameError> {
    tokio::time::timeout(WRITE_TIMEOUT, async {
        stream.write_all(bytes).await.map_err(|_| FrameError::Io)?;
        stream.flush().await.map_err(|_| FrameError::Io)
    })
    .await
    .map_err(|_| FrameError::Timeout)?
}

/// A destination host key proven by a Hyperion-verified `session-bind` that the real agent
/// also accepted. Kept in arrival order, like OpenSSH.
struct Binding {
    session_id: Vec<u8>,
    host_key: Vec<u8>,
    forwarding: bool,
}

/// The real agent went away, desynchronised, or sent a frame that breaks the protocol. Its
/// session bindings are gone with it, so the client connection is closed rather than
/// continued against a fresh, unbound upstream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UpstreamError {
    Lost,
    /// A zero-length or out-of-bounds frame from the real agent: audited before closing.
    Malformed,
}

/// Audits a malformed upstream frame, then yields the error that closes the client.
fn upstream_failed(cfg: &SshAgentProxyConfig, err: UpstreamError) -> FrameError {
    if err == UpstreamError::Malformed {
        audit_refused(cfg, REASON_UPSTREAM_MALFORMED);
    }
    FrameError::Io
}

/// Fixed audit reason codes for refusals that carry no sign decision. Payloads, host keys and
/// signatures are never recorded.
const REASON_MALFORMED: &str = "malformed-request";
const REASON_OVERSIZED: &str = "oversized-frame";
const REASON_BIND_UNVERIFIED: &str = "session-bind-unverified";
const REASON_BIND_CONFLICT: &str = "session-bind-conflict";
const REASON_BIND_AFTER_AUTH: &str = "session-bind-after-auth";
const REASON_BIND_LIMIT: &str = "session-bind-limit";
const REASON_BIND_UPSTREAM_REFUSED: &str = "session-bind-upstream-refused";
const REASON_BIND_UPSTREAM_UNEXPECTED: &str = "session-bind-upstream-unexpected";
const REASON_UPSTREAM_MALFORMED: &str = "upstream-malformed-frame";

/// Serves one client connection. `connect` opens the matching connection to the real agent
/// (lazily, so a client that only sends refused messages never reaches it).
async fn serve_agent_client<C, U, F, Fut>(
    mut client: C,
    cfg: &SshAgentProxyConfig,
    connect: F,
) -> Result<(), FrameError>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = Option<U>>,
{
    let mut upstream: Option<U> = None;
    let mut bindings: Vec<Binding> = Vec::new();
    // Key blobs the real agent last listed on this connection (bounded by the parser).
    let mut listed: HashSet<Vec<u8>> = HashSet::new();
    loop {
        let (msg_type, payload) = match read_frame(&mut client, CLIENT_IDLE_TIMEOUT).await {
            Ok(Some(frame)) => frame,
            Ok(None) => return Ok(()),
            Err(FrameError::Empty) => {
                audit_refused(cfg, REASON_MALFORMED);
                return Err(FrameError::Empty);
            }
            Err(FrameError::BadLength) => {
                audit_refused(cfg, REASON_OVERSIZED);
                return Err(FrameError::BadLength);
            }
            Err(err) => return Err(err),
        };
        let reply = match parse_agent_request(msg_type, &payload) {
            Err(_) => {
                audit_refused(cfg, REASON_MALFORMED);
                failure_frame().to_vec()
            }
            Ok(AgentRequest::Denied(kind)) => {
                audit_refused(cfg, kind.as_str());
                failure_frame().to_vec()
            }
            Ok(AgentRequest::RequestIdentities) => {
                match relay(&mut upstream, &connect, msg_type, &payload).await {
                    Ok((SSH_AGENT_IDENTITIES_ANSWER, body)) => {
                        let (reply, blobs) = filter_identities(cfg, &body);
                        listed = blobs;
                        reply
                    }
                    Ok(_) => failure_frame().to_vec(),
                    Err(err) => return Err(upstream_failed(cfg, err)),
                }
            }
            Ok(AgentRequest::SessionBind(bind)) => {
                match handle_session_bind(
                    cfg,
                    &mut upstream,
                    &connect,
                    &mut bindings,
                    &bind,
                    &payload,
                )
                .await
                {
                    Ok(reply) => reply,
                    Err(err) => return Err(upstream_failed(cfg, err)),
                }
            }
            Ok(AgentRequest::Sign(sign)) => {
                let (host_key, user) =
                    destination_for(sign.key_blob, sign.data, &bindings, &listed);
                let decision = cfg.policy.decide(sign.key_blob, host_key.as_deref());
                let started = Instant::now();
                let (allowed, escalation) = match decision.verdict {
                    SignVerdict::AutoApprove => (true, None),
                    SignVerdict::Deny => (false, None),
                    SignVerdict::Escalate => escalate_sign(cfg, &decision, user.as_deref()).await,
                };
                let relayed = if allowed {
                    Some(relay(&mut upstream, &connect, msg_type, &payload).await)
                } else {
                    None
                };
                let reply = match &relayed {
                    Some(Ok((SSH_AGENT_SIGN_RESPONSE, body))) => {
                        encode_agent_frame(SSH_AGENT_SIGN_RESPONSE, body).ok()
                    }
                    _ => None,
                };
                audit_sign(
                    cfg,
                    &decision,
                    allowed,
                    reply.is_some(),
                    escalation,
                    started,
                );
                if let Some(Err(err)) = relayed {
                    return Err(upstream_failed(cfg, err));
                }
                reply.unwrap_or_else(|| failure_frame().to_vec())
            }
        };
        write_all(&mut client, &reply).await?;
    }
}

/// Forwards one request to the real agent and returns its bounded reply. The upstream
/// connection is opened once per client connection and never silently replaced.
async fn relay<U, F, Fut>(
    upstream: &mut Option<U>,
    connect: &F,
    msg_type: u8,
    payload: &[u8],
) -> Result<(u8, Vec<u8>), UpstreamError>
where
    U: AsyncRead + AsyncWrite + Unpin,
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = Option<U>>,
{
    if upstream.is_none() {
        *upstream = connect().await;
    }
    let stream = upstream.as_mut().ok_or(UpstreamError::Lost)?;
    let frame = encode_agent_frame(msg_type, payload).map_err(|_| UpstreamError::Lost)?;
    write_all(stream, &frame)
        .await
        .map_err(|_| UpstreamError::Lost)?;
    match read_frame(stream, UPSTREAM_REPLY_TIMEOUT).await {
        Ok(Some(reply)) => Ok(reply),
        Err(FrameError::Empty | FrameError::BadLength) => Err(UpstreamError::Malformed),
        Ok(None) | Err(FrameError::Io | FrameError::Timeout) => Err(UpstreamError::Lost),
    }
}

/// The filtered answer for the client, plus every key blob the real agent listed.
fn filter_identities(cfg: &SshAgentProxyConfig, body: &[u8]) -> (Vec<u8>, HashSet<Vec<u8>>) {
    let Ok(mut ids) = parse_identities_answer(body) else {
        return (failure_frame().to_vec(), HashSet::new());
    };
    let listed = ids.iter().map(|id| id.key_blob.clone()).collect();
    ids.retain(|id| cfg.policy.identity_allowed(&id.key_blob));
    let reply = encode_identities_answer(&ids).unwrap_or_else(|_| failure_frame().to_vec());
    (reply, listed)
}

/// Records a `session-bind` with OpenSSH's semantics (`process_ext_session_bind`): the host
/// signature must verify; once a connection is bound for authentication (non-forwarding) no
/// further binding is accepted; a session id already bound to the same key is a no-op and to
/// a different key is refused; at most [`MAX_SESSION_BINDINGS`]. The binding is recorded only
/// after the real agent replies SUCCESS.
async fn handle_session_bind<U, F, Fut>(
    cfg: &SshAgentProxyConfig,
    upstream: &mut Option<U>,
    connect: &F,
    bindings: &mut Vec<Binding>,
    bind: &SessionBind<'_>,
    payload: &[u8],
) -> Result<Vec<u8>, UpstreamError>
where
    U: AsyncRead + AsyncWrite + Unpin,
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = Option<U>>,
{
    let refuse = |reason: &'static str| {
        audit_refused(cfg, reason);
        Ok(failure_frame().to_vec())
    };
    if !verify_session_bind(bind) {
        return refuse(REASON_BIND_UNVERIFIED);
    }
    if bindings.iter().any(|b| !b.forwarding) {
        return refuse(REASON_BIND_AFTER_AUTH);
    }
    if let Some(existing) = bindings.iter().find(|b| b.session_id == bind.session_id) {
        if existing.host_key == bind.host_key {
            return Ok(encode_agent_frame(SSH_AGENT_SUCCESS, &[])
                .unwrap_or_else(|_| failure_frame().to_vec()));
        }
        return refuse(REASON_BIND_CONFLICT);
    }
    if bindings.len() >= MAX_SESSION_BINDINGS {
        return refuse(REASON_BIND_LIMIT);
    }
    match relay(upstream, connect, SSH_AGENTC_EXTENSION, payload).await? {
        (SSH_AGENT_SUCCESS, body) if body.is_empty() => {
            bindings.push(Binding {
                session_id: bind.session_id.to_vec(),
                host_key: bind.host_key.to_vec(),
                forwarding: bind.is_forwarding,
            });
            Ok(encode_agent_frame(SSH_AGENT_SUCCESS, &[])
                .unwrap_or_else(|_| failure_frame().to_vec()))
        }
        (SSH_AGENT_FAILURE | SSH_AGENT_EXTENSION_FAILURE, body) if body.is_empty() => {
            refuse(REASON_BIND_UPSTREAM_REFUSED)
        }
        // Any other reply means the real agent's state is unknown.
        _ => {
            audit_refused(cfg, REASON_BIND_UPSTREAM_UNEXPECTED);
            Err(UpstreamError::Lost)
        }
    }
}

/// The proven destination host key for a sign request, plus the SSH user for display.
///
/// A destination is proven only by the most recent Hyperion-verified, upstream-accepted,
/// non-forwarding `session-bind` whose session id equals the one in the (fully validated)
/// userauth data. A hostbound request's host key is only a consistency check and must equal
/// the bound key. The signing key (byte-identical to the key embedded in the userauth data)
/// must be one the real agent listed on this connection. Anything else yields `None`, which
/// escalates.
fn destination_for(
    key_blob: &[u8],
    data: &[u8],
    bindings: &[Binding],
    listed: &HashSet<Vec<u8>>,
) -> (Option<Vec<u8>>, Option<String>) {
    let Some(auth) = parse_userauth_sign_data(data, key_blob) else {
        return (None, None);
    };
    let user = Some(display_safe(auth.user));
    if !listed.contains(key_blob) {
        return (None, user);
    }
    let Some(bound) = bindings
        .last()
        .filter(|b| b.session_id == auth.session_id && !b.forwarding)
    else {
        return (None, user);
    };
    if auth.hostbound_key.is_some_and(|h| h != bound.host_key) {
        return (None, user);
    }
    (Some(bound.host_key.clone()), user)
}

fn display_safe(raw: &[u8]) -> String {
    String::from_utf8_lossy(raw)
        .chars()
        .filter(|c| c.is_ascii_graphic())
        .take(MAX_DISPLAY_USER_CHARS)
        .collect()
}

fn display_host(decision: &SignDecision) -> String {
    if let Some(name) = decision.host_names.first() {
        return name.clone();
    }
    match &decision.host_key_fingerprint {
        Some(fp) => format!("host-key {fp}"),
        None => "unknown-host".to_owned(),
    }
}

async fn escalate_sign(
    cfg: &SshAgentProxyConfig,
    decision: &SignDecision,
    user: Option<&str>,
) -> (bool, Option<(String, EscalationStatus)>) {
    let mut headers = BTreeMap::from([
        (PROTOCOL_HEADER.to_owned(), "ssh-agent".to_owned()),
        (
            "x-hyperion-ssh-key".to_owned(),
            decision.key_fingerprint.clone(),
        ),
    ]);
    if let Some(fp) = &decision.host_key_fingerprint {
        headers.insert("x-hyperion-ssh-host-key".to_owned(), fp.clone());
    }
    if let Some(user) = user {
        headers.insert("x-hyperion-ssh-user".to_owned(), user.to_owned());
    }
    let summary = format!(
        "ssh-agent sign request\nkey: {}\nhost: {}\nuser: {}\nreason: {}\n",
        decision.key_fingerprint,
        display_host(decision),
        user.unwrap_or("-"),
        decision.reason,
    );
    let req = FreezeRequest {
        approval: Default::default(),
        method: SSH_SIGN_METHOD.to_owned(),
        host: display_host(decision),
        path: format!("/{}", decision.key_fingerprint),
        rule_id: Some(SSH_AGENT_SIGN_RULE_ID.to_owned()),
        rule_description: Some(format!("SSH signature requested: {}", decision.reason)),
        ghost_placeholders: Vec::new(),
        headers,
        body: summary.into_bytes(),
        timeout_secs: cfg.escalation_timeout_secs,
    };
    match cfg.coordinator.freeze(req).await {
        // Edit is refused up front for non-HTTP escalations; only Approve signs.
        Ok(outcome) => (
            matches!(outcome.resolution, FreezeResolution::Approve),
            Some((outcome.escalation_id, outcome.status)),
        ),
        Err(err) => {
            warn!(error = %err, "ssh-agent escalation failed closed");
            (false, None)
        }
    }
}

fn audit_sign(
    cfg: &SshAgentProxyConfig,
    decision: &SignDecision,
    allowed: bool,
    forwarded: bool,
    escalation: Option<(String, EscalationStatus)>,
    started: Instant,
) {
    let action = match decision.verdict {
        SignVerdict::AutoApprove => PolicyAction::Allow,
        SignVerdict::Escalate => PolicyAction::Freeze,
        SignVerdict::Deny => PolicyAction::Deny,
    };
    let error = if !allowed {
        Some(format!("signature refused: {}", decision.reason))
    } else if !forwarded {
        Some("real ssh-agent did not produce a signature".to_owned())
    } else {
        None
    };
    let (escalation_id, escalation_status) = escalation.unzip();
    record(
        cfg,
        AuditEvent {
            id: generate_id("ssh"),
            ts_ms: current_time_ms(),
            method: SSH_SIGN_METHOD.to_owned(),
            host: display_host(decision),
            path: format!("/{}", decision.key_fingerprint),
            action,
            rule_id: Some(SSH_AGENT_SIGN_RULE_ID.to_owned()),
            ghost_placeholders: Vec::new(),
            status_code: None,
            escalation_id,
            escalation_status,
            latency_ms: Some(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)),
            error,
            lease_id: None,
        },
    );
}

fn audit_refused(cfg: &SshAgentProxyConfig, reason: &'static str) {
    record(
        cfg,
        AuditEvent {
            id: generate_id("ssh"),
            ts_ms: current_time_ms(),
            method: "SSH-AGENT".to_owned(),
            host: "ssh-agent".to_owned(),
            path: format!("/{reason}"),
            action: PolicyAction::Deny,
            rule_id: Some(SSH_AGENT_DENIED_RULE_ID.to_owned()),
            ghost_placeholders: Vec::new(),
            status_code: None,
            escalation_id: None,
            escalation_status: None,
            latency_ms: None,
            error: Some(format!("ssh-agent request refused: {reason}")),
            lease_id: None,
        },
    );
}

fn record(cfg: &SshAgentProxyConfig, event: AuditEvent) {
    if let Err(err) = cfg.ledger.record_audit_event(&event) {
        error!(error = %err, "failed to record ssh-agent audit event");
    }
    cfg.coordinator.publish_audit_event(event);
}
