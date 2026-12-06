//! End-to-end tests for the per-run ssh-agent proxy against a fake upstream agent.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use hyperion_core::ssh_agent_wire::{
    SSH_AGENT_FAILURE, SSH_AGENT_IDENTITIES_ANSWER, SSH_AGENT_SIGN_RESPONSE, SSH_AGENT_SUCCESS,
    SSH_AGENTC_ADD_IDENTITY, SSH_AGENTC_EXTENSION, SSH_AGENTC_LOCK, SSH_AGENTC_REQUEST_IDENTITIES,
    SSH_AGENTC_SIGN_REQUEST, encode_agent_frame, parse_identities_answer, put_string,
    ssh_key_fingerprint,
};
use hyperion_core::{
    AuditLedger, CapabilityTokenService, DecisionAction, DecisionRequest, KnownHosts, PolicyAction,
    SshAgentConfig, SshAgentPolicy, WsServerEvent,
};
use hyperion_proxy::{
    EscalationCoordinator, SSH_SIGN_METHOD, SshAgentProxyConfig, SshAgentProxyHandle,
    start_ssh_agent_proxy,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

const FAKE_SIGNATURE: &[u8] = b"fake-signature-bytes-never-audited";

fn string(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    put_string(&mut out, b);
    out
}

fn ed_blob(pk: &[u8]) -> Vec<u8> {
    let mut out = string(b"ssh-ed25519");
    out.extend(string(pk));
    out
}

type Seen = Arc<Mutex<Vec<u8>>>;

/// Knobs for the fake real agent: the reply to `session-bind`, and whether it hangs up on the
/// next sign request (simulating a crashed or restarted agent).
#[derive(Clone, Default)]
struct UpstreamMode {
    refuse_bind: Arc<AtomicBool>,
    garbage_bind_reply: Arc<AtomicBool>,
    empty_frame_bind_reply: Arc<AtomicBool>,
    hangup_on_sign: Arc<AtomicBool>,
}

/// A fake real agent: two identities, signs everything, accepts session-bind, records every
/// message type it receives.
async fn fake_upstream(
    dir: &std::path::Path,
    ids: Vec<Vec<u8>>,
    mode: UpstreamMode,
) -> (PathBuf, Seen) {
    let path = dir.join("upstream.sock");
    let listener = UnixListener::bind(&path).expect("bind upstream");
    let seen: Seen = Arc::default();
    let seen_task = Arc::clone(&seen);
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                return;
            };
            let seen = Arc::clone(&seen_task);
            let ids = ids.clone();
            let mode = mode.clone();
            tokio::spawn(async move {
                loop {
                    let mut len = [0u8; 4];
                    if s.read_exact(&mut len).await.is_err() {
                        return;
                    }
                    let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
                    if s.read_exact(&mut body).await.is_err() {
                        return;
                    }
                    seen.lock().expect("lock").push(body[0]);
                    if body[0] == SSH_AGENTC_EXTENSION
                        && mode.empty_frame_bind_reply.load(Ordering::SeqCst)
                    {
                        let _ = s.write_all(&[0, 0, 0, 0]).await;
                        continue;
                    }
                    let reply = match body[0] {
                        SSH_AGENTC_REQUEST_IDENTITIES => {
                            let mut p = (ids.len() as u32).to_be_bytes().to_vec();
                            for id in &ids {
                                p.extend(string(id));
                                p.extend(string(b"comment"));
                            }
                            encode_agent_frame(SSH_AGENT_IDENTITIES_ANSWER, &p)
                        }
                        SSH_AGENTC_SIGN_REQUEST if mode.hangup_on_sign.load(Ordering::SeqCst) => {
                            return;
                        }
                        SSH_AGENTC_EXTENSION if mode.garbage_bind_reply.load(Ordering::SeqCst) => {
                            encode_agent_frame(SSH_AGENT_IDENTITIES_ANSWER, &[0, 0, 0, 0])
                        }
                        SSH_AGENTC_EXTENSION if mode.refuse_bind.load(Ordering::SeqCst) => {
                            encode_agent_frame(SSH_AGENT_FAILURE, &[])
                        }
                        SSH_AGENTC_SIGN_REQUEST => {
                            let mut sig = string(b"ssh-ed25519");
                            sig.extend(string(FAKE_SIGNATURE));
                            encode_agent_frame(SSH_AGENT_SIGN_RESPONSE, &string(&sig))
                        }
                        SSH_AGENTC_EXTENSION => encode_agent_frame(SSH_AGENT_SUCCESS, &[]),
                        _ => encode_agent_frame(SSH_AGENT_FAILURE, &[]),
                    }
                    .expect("encode");
                    if s.write_all(&reply).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (path, seen)
}

struct Harness {
    handle: SshAgentProxyHandle,
    coordinator: Arc<EscalationCoordinator>,
    ledger: Arc<AuditLedger>,
    seen: Seen,
    mode: UpstreamMode,
    _dir: tempfile::TempDir,
}

const CLIENT_KEY_A: [u8; 32] = [0xA1; 32];
const CLIENT_KEY_B: [u8; 32] = [0xB2; 32];

async fn harness(cfg: SshAgentConfig, known_hosts: &str, timeout_secs: u64) -> Harness {
    let dir = tempfile::tempdir().expect("tempdir");
    let mode = UpstreamMode::default();
    let (upstream, seen) = fake_upstream(
        dir.path(),
        vec![ed_blob(&CLIENT_KEY_A), ed_blob(&CLIENT_KEY_B)],
        mode.clone(),
    )
    .await;
    let mut kh = KnownHosts::default();
    kh.parse(known_hosts);
    let ledger = Arc::new(AuditLedger::open_in_memory().expect("ledger"));
    let coordinator = Arc::new(EscalationCoordinator::new(
        Arc::clone(&ledger),
        Arc::new(CapabilityTokenService::generate()),
    ));
    let handle = start_ssh_agent_proxy(SshAgentProxyConfig {
        upstream_socket: upstream,
        policy: SshAgentPolicy::new(&cfg, kh),
        coordinator: Arc::clone(&coordinator),
        ledger: Arc::clone(&ledger),
        escalation_timeout_secs: timeout_secs,
    })
    .await
    .expect("start proxy");
    Harness {
        handle,
        coordinator,
        ledger,
        seen,
        mode,
        _dir: dir,
    }
}

async fn roundtrip(stream: &mut UnixStream, msg_type: u8, payload: &[u8]) -> (u8, Vec<u8>) {
    let frame = encode_agent_frame(msg_type, payload).expect("encode");
    stream.write_all(&frame).await.expect("write");
    read_reply(stream).await
}

async fn read_reply(stream: &mut UnixStream) -> (u8, Vec<u8>) {
    let mut len = [0u8; 4];
    stream.read_exact(&mut len).await.expect("reply len");
    let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
    stream.read_exact(&mut body).await.expect("reply body");
    (body[0], body[1..].to_vec())
}

/// Sign-request payload over userauth data; `hostbound` names the server host key.
fn sign_payload(client_pk: &[u8], session_id: &[u8], hostbound: Option<&[u8]>) -> Vec<u8> {
    let key = ed_blob(client_pk);
    let mut data = string(session_id);
    data.push(50);
    data.extend(string(b"git"));
    data.extend(string(b"ssh-connection"));
    data.extend(string(if hostbound.is_some() {
        b"publickey-hostbound-v00@openssh.com".as_slice()
    } else {
        b"publickey".as_slice()
    }));
    data.push(1);
    data.extend(string(b"ssh-ed25519"));
    data.extend(string(&key));
    if let Some(h) = hostbound {
        data.extend(string(h));
    }
    let mut p = string(&key);
    p.extend(string(&data));
    p.extend(0u32.to_be_bytes());
    p
}

fn known_hosts_line(name: &str, host_key: &[u8]) -> String {
    use base64::Engine as _;
    format!(
        "{name} ssh-ed25519 {}\n",
        base64::engine::general_purpose::STANDARD.encode(host_key)
    )
}

fn github_cfg() -> SshAgentConfig {
    SshAgentConfig {
        enabled: true,
        auto_sign_hosts: vec!["github.com".to_owned()],
        ..SshAgentConfig::default()
    }
}

fn upstream_seen(h: &Harness) -> Vec<u8> {
    h.seen.lock().expect("lock").clone()
}

#[tokio::test]
async fn socket_is_private_and_identities_pass_through() {
    let h = harness(github_cfg(), "", 5).await;
    let path = h.handle.socket_path().to_path_buf();
    let mode = std::fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let dir_mode = std::fs::metadata(path.parent().expect("parent"))
        .expect("meta")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(dir_mode, 0o700);

    let mut c = UnixStream::connect(&path).await.expect("connect");
    let (t, body) = roundtrip(&mut c, SSH_AGENTC_REQUEST_IDENTITIES, &[]).await;
    assert_eq!(t, SSH_AGENT_IDENTITIES_ANSWER);
    assert_eq!(parse_identities_answer(&body).expect("ids").len(), 2);

    h.handle.shutdown().await;
    assert!(!path.exists(), "socket directory is removed on shutdown");
}

#[tokio::test]
async fn identities_are_filtered_and_unlisted_keys_cannot_sign() {
    let host = ed_blob(&[0x11; 32]);
    let cfg = SshAgentConfig {
        allowed_keys: vec![ssh_key_fingerprint(&ed_blob(&CLIENT_KEY_A))],
        ..github_cfg()
    };
    let h = harness(cfg, &known_hosts_line("github.com", &host), 5).await;
    let mut c = UnixStream::connect(h.handle.socket_path())
        .await
        .expect("connect");
    let (_, body) = roundtrip(&mut c, SSH_AGENTC_REQUEST_IDENTITIES, &[]).await;
    let ids = parse_identities_answer(&body).expect("ids");
    assert_eq!(ids.len(), 1);
    assert_eq!(ids[0].key_blob, ed_blob(&CLIENT_KEY_A));

    let (t, _) = roundtrip(
        &mut c,
        SSH_AGENTC_SIGN_REQUEST,
        &sign_payload(&CLIENT_KEY_B, &[1; 32], Some(&host)),
    )
    .await;
    assert_eq!(t, SSH_AGENT_FAILURE);
    assert!(!upstream_seen(&h).contains(&SSH_AGENTC_SIGN_REQUEST));
}

/// A real host key plus helpers to build signed `session-bind` payloads for it.
struct Host {
    kp: Ed25519KeyPair,
    blob: Vec<u8>,
}

impl Host {
    fn new() -> Self {
        let kp = Ed25519KeyPair::generate().expect("keypair");
        let blob = ed_blob(kp.public_key().as_ref());
        Self { kp, blob }
    }

    fn bind(&self, session_id: &[u8], forwarding: bool) -> Vec<u8> {
        let mut sig = string(b"ssh-ed25519");
        sig.extend(string(self.kp.sign(session_id).as_ref()));
        bind_payload(&self.blob, session_id, &sig, forwarding)
    }
}

fn bind_payload(host: &[u8], session_id: &[u8], sig: &[u8], forwarding: bool) -> Vec<u8> {
    let mut p = string(b"session-bind@openssh.com");
    p.extend(string(host));
    p.extend(string(session_id));
    p.extend(string(sig));
    p.push(u8::from(forwarding));
    p
}

async fn connect(h: &Harness) -> UnixStream {
    UnixStream::connect(h.handle.socket_path())
        .await
        .expect("connect")
}

/// Like ssh: list identities first, so the signing key is one the real agent offered.
async fn list_ids(c: &mut UnixStream) {
    let (t, _) = roundtrip(c, SSH_AGENTC_REQUEST_IDENTITIES, &[]).await;
    assert_eq!(t, SSH_AGENT_IDENTITIES_ANSWER);
}

#[tokio::test]
async fn hostbound_userauth_alone_never_auto_signs() {
    // The client writes the hostbound key itself, so it can name any host: without a verified
    // KEX binding the sign escalates (and is denied on timeout).
    let host = Host::new();
    let h = harness(github_cfg(), &known_hosts_line("github.com", &host.blob), 1).await;
    let mut c = connect(&h).await;
    let (t, _) = roundtrip(
        &mut c,
        SSH_AGENTC_SIGN_REQUEST,
        &sign_payload(&CLIENT_KEY_A, &[1; 32], Some(&host.blob)),
    )
    .await;
    assert_eq!(t, SSH_AGENT_FAILURE);
    assert!(!upstream_seen(&h).contains(&SSH_AGENTC_SIGN_REQUEST));
}

#[tokio::test]
async fn verified_binding_auto_signs_for_allowlisted_host_and_is_audited() {
    let host = Host::new();
    let sid = [7u8; 32];
    let h = harness(github_cfg(), &known_hosts_line("github.com", &host.blob), 1).await;
    let mut c = connect(&h).await;
    list_ids(&mut c).await;
    let (t, _) = roundtrip(&mut c, SSH_AGENTC_EXTENSION, &host.bind(&sid, false)).await;
    assert_eq!(t, SSH_AGENT_SUCCESS);
    // Plain publickey and a consistent hostbound request both auto-sign.
    for hb in [None, Some(host.blob.as_slice())] {
        let (t, body) = roundtrip(
            &mut c,
            SSH_AGENTC_SIGN_REQUEST,
            &sign_payload(&CLIENT_KEY_A, &sid, hb),
        )
        .await;
        assert_eq!(t, SSH_AGENT_SIGN_RESPONSE);
        assert!(
            body.windows(FAKE_SIGNATURE.len())
                .any(|w| w == FAKE_SIGNATURE)
        );
    }
    assert_eq!(h.coordinator.pending_count(), 0);
    let events = h.ledger.list_audit_events(10).expect("audit");
    let row = events
        .iter()
        .find(|e| e.method == SSH_SIGN_METHOD)
        .expect("sign audit row");
    assert_eq!(row.action, PolicyAction::Allow);
    assert_eq!(row.host, "github.com");
    assert!(
        row.path
            .contains(&ssh_key_fingerprint(&ed_blob(&CLIENT_KEY_A)))
    );
    let dump = format!("{events:?}");
    assert!(
        !dump.contains("fake-signature"),
        "signature bytes never audited"
    );

    // A hostbound key that disagrees with the bound key escalates.
    let other = Host::new();
    let (t, _) = roundtrip(
        &mut c,
        SSH_AGENTC_SIGN_REQUEST,
        &sign_payload(&CLIENT_KEY_A, &sid, Some(&other.blob)),
    )
    .await;
    assert_eq!(t, SSH_AGENT_FAILURE);
    // A different session id is not covered by the binding.
    let (t, _) = roundtrip(
        &mut c,
        SSH_AGENTC_SIGN_REQUEST,
        &sign_payload(&CLIENT_KEY_A, &[8u8; 32], None),
    )
    .await;
    assert_eq!(t, SSH_AGENT_FAILURE);
}

#[tokio::test]
async fn forged_bind_is_refused_audited_and_never_forwarded() {
    let host = Host::new();
    let sid = [7u8; 32];
    let mut bad_sig = string(b"ssh-ed25519");
    bad_sig.extend(string(&[0u8; 64]));
    let h = harness(github_cfg(), &known_hosts_line("github.com", &host.blob), 1).await;
    let mut c = connect(&h).await;
    let (t, _) = roundtrip(
        &mut c,
        SSH_AGENTC_EXTENSION,
        &bind_payload(&host.blob, &sid, &bad_sig, false),
    )
    .await;
    assert_eq!(t, SSH_AGENT_FAILURE);
    assert!(!upstream_seen(&h).contains(&SSH_AGENTC_EXTENSION));
    let (t, _) = roundtrip(
        &mut c,
        SSH_AGENTC_SIGN_REQUEST,
        &sign_payload(&CLIENT_KEY_A, &sid, None),
    )
    .await;
    assert_eq!(t, SSH_AGENT_FAILURE);
    let events = h.ledger.list_audit_events(10).expect("audit");
    assert!(events.iter().any(|e| e.path == "/session-bind-unverified"));
    assert!(!format!("{events:?}").contains("0, 0, 0, 0"));
}

#[tokio::test]
async fn binding_rules_follow_openssh() {
    let host = Host::new();
    let other = Host::new();
    let h = harness(github_cfg(), &known_hosts_line("github.com", &host.blob), 1).await;

    // A forwarding binding never qualifies a sign for auto-approval.
    let mut c = connect(&h).await;
    list_ids(&mut c).await;
    let (t, _) = roundtrip(&mut c, SSH_AGENTC_EXTENSION, &host.bind(&[1; 32], true)).await;
    assert_eq!(t, SSH_AGENT_SUCCESS);
    let (t, _) = roundtrip(
        &mut c,
        SSH_AGENTC_SIGN_REQUEST,
        &sign_payload(&CLIENT_KEY_A, &[1; 32], None),
    )
    .await;
    assert_eq!(t, SSH_AGENT_FAILURE);
    // The same session id re-bound to a different key is refused.
    let (t, _) = roundtrip(&mut c, SSH_AGENTC_EXTENSION, &other.bind(&[1; 32], true)).await;
    assert_eq!(t, SSH_AGENT_FAILURE);
    // Once bound for authentication, no further binding is accepted.
    let (t, _) = roundtrip(&mut c, SSH_AGENTC_EXTENSION, &host.bind(&[2; 32], false)).await;
    assert_eq!(t, SSH_AGENT_SUCCESS);
    let (t, _) = roundtrip(&mut c, SSH_AGENTC_EXTENSION, &host.bind(&[3; 32], false)).await;
    assert_eq!(t, SSH_AGENT_FAILURE);
    // The auth binding is the last one, so its session signs; the earlier one does not.
    let (t, _) = roundtrip(
        &mut c,
        SSH_AGENTC_SIGN_REQUEST,
        &sign_payload(&CLIENT_KEY_A, &[2; 32], None),
    )
    .await;
    assert_eq!(t, SSH_AGENT_SIGN_RESPONSE);

    // A binding the real agent refuses is not recorded.
    h.mode.refuse_bind.store(true, Ordering::SeqCst);
    let mut c2 = connect(&h).await;
    let (t, _) = roundtrip(&mut c2, SSH_AGENTC_EXTENSION, &host.bind(&[4; 32], false)).await;
    assert_eq!(t, SSH_AGENT_FAILURE);
    let (t, _) = roundtrip(
        &mut c2,
        SSH_AGENTC_SIGN_REQUEST,
        &sign_payload(&CLIENT_KEY_A, &[4; 32], None),
    )
    .await;
    assert_eq!(t, SSH_AGENT_FAILURE);
    let events = h.ledger.list_audit_events(20).expect("audit");
    for code in [
        "/session-bind-conflict",
        "/session-bind-after-auth",
        "/session-bind-upstream-refused",
    ] {
        assert!(events.iter().any(|e| e.path == code), "{code}");
    }
}

#[tokio::test]
async fn losing_the_real_agent_closes_the_client_connection() {
    let host = Host::new();
    let sid = [7u8; 32];
    let h = harness(github_cfg(), &known_hosts_line("github.com", &host.blob), 1).await;
    let mut c = connect(&h).await;
    list_ids(&mut c).await;
    let (t, _) = roundtrip(&mut c, SSH_AGENTC_EXTENSION, &host.bind(&sid, false)).await;
    assert_eq!(t, SSH_AGENT_SUCCESS);
    h.mode.hangup_on_sign.store(true, Ordering::SeqCst);
    let frame = encode_agent_frame(
        SSH_AGENTC_SIGN_REQUEST,
        &sign_payload(&CLIENT_KEY_A, &sid, None),
    )
    .expect("encode");
    c.write_all(&frame).await.expect("write");
    let mut buf = [0u8; 8];
    let n = c.read(&mut buf).await.unwrap_or(0);
    assert_eq!(
        n, 0,
        "client is disconnected, not continued against a fresh upstream"
    );
}

#[tokio::test]
async fn sign_for_unknown_host_escalates_and_is_denied_on_timeout() {
    let h = harness(github_cfg(), "", 1).await;
    let mut events = h.coordinator.subscribe();
    let mut c = UnixStream::connect(h.handle.socket_path())
        .await
        .expect("connect");
    let unknown_host = ed_blob(&[0x22; 32]);
    let (t, _) = roundtrip(
        &mut c,
        SSH_AGENTC_SIGN_REQUEST,
        &sign_payload(&CLIENT_KEY_A, &[1; 32], Some(&unknown_host)),
    )
    .await;
    assert_eq!(t, SSH_AGENT_FAILURE);
    assert!(!upstream_seen(&h).contains(&SSH_AGENTC_SIGN_REQUEST));

    let mut escalated = false;
    while let Ok(ev) = events.try_recv() {
        if let WsServerEvent::EscalationCreated { escalation } = ev {
            assert_eq!(escalation.method, SSH_SIGN_METHOD);
            escalated = true;
        }
    }
    assert!(escalated, "unknown host must Freeze-and-Escalate");
    let row = h
        .ledger
        .list_audit_events(10)
        .expect("audit")
        .into_iter()
        .find(|e| e.method == SSH_SIGN_METHOD)
        .expect("row");
    assert_eq!(row.action, PolicyAction::Freeze);
    assert!(row.escalation_id.is_some());
    assert!(row.error.is_some());
}

#[tokio::test]
async fn non_userauth_sign_escalates_and_operator_approval_forwards() {
    let h = harness(github_cfg(), "", 30).await;
    let mut rx = h.coordinator.subscribe();
    let coordinator = Arc::clone(&h.coordinator);
    tokio::spawn(async move {
        while let Ok(ev) = rx.recv().await {
            if let WsServerEvent::EscalationCreated { escalation } = ev {
                let _ = coordinator
                    .decide_as_operator(
                        &escalation.id,
                        DecisionRequest {
                            action: DecisionAction::Approve,
                            edited_headers: None,
                            edited_body: None,
                            reason: None,
                            remember_session: false,
                        },
                        0,
                    )
                    .await;
            }
        }
    });
    let mut c = UnixStream::connect(h.handle.socket_path())
        .await
        .expect("connect");
    // Git commit signing (SSHSIG) data: no destination host can be learned from it.
    let key = ed_blob(&CLIENT_KEY_A);
    let mut p = string(&key);
    p.extend(string(b"SSHSIG\0\0\0\x03git"));
    p.extend(0u32.to_be_bytes());
    let (t, _) = roundtrip(&mut c, SSH_AGENTC_SIGN_REQUEST, &p).await;
    assert_eq!(t, SSH_AGENT_SIGN_RESPONSE);
}

#[tokio::test]
async fn management_messages_are_denied_and_never_reach_the_real_agent() {
    let h = harness(github_cfg(), "", 5).await;
    let mut c = UnixStream::connect(h.handle.socket_path())
        .await
        .expect("connect");
    let mut add = string(b"ssh-ed25519");
    add.extend(string(&[1u8; 32]));
    for (t, payload) in [
        (SSH_AGENTC_ADD_IDENTITY, add),
        (SSH_AGENTC_LOCK, string(b"pass")),
        (SSH_AGENTC_EXTENSION, string(b"query")),
        (200u8, Vec::new()),
        // Malformed forwarded type: trailing bytes on REQUEST_IDENTITIES.
        (SSH_AGENTC_REQUEST_IDENTITIES, vec![0]),
    ] {
        let (reply, _) = roundtrip(&mut c, t, &payload).await;
        assert_eq!(reply, SSH_AGENT_FAILURE, "type {t}");
    }
    assert!(
        upstream_seen(&h).is_empty(),
        "nothing reached the real agent"
    );
    let denied = h
        .ledger
        .list_audit_events(10)
        .expect("audit")
        .into_iter()
        .filter(|e| e.action == PolicyAction::Deny)
        .count();
    assert_eq!(denied, 5, "four refused types plus one malformed request");
    let events = h.ledger.list_audit_events(10).expect("audit");
    assert!(events.iter().any(|e| e.path == "/malformed-request"));
}

#[tokio::test]
async fn oversized_frame_closes_the_connection() {
    let h = harness(github_cfg(), "", 5).await;
    let mut c = UnixStream::connect(h.handle.socket_path())
        .await
        .expect("connect");
    c.write_all(&u32::MAX.to_be_bytes()).await.expect("write");
    let mut buf = [0u8; 8];
    let n = c.read(&mut buf).await.unwrap_or(0);
    assert_eq!(n, 0, "connection closed without a reply");
}

#[tokio::test]
async fn unreachable_upstream_fails_closed_at_start() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ledger = Arc::new(AuditLedger::open_in_memory().expect("ledger"));
    let coordinator = Arc::new(EscalationCoordinator::new(
        Arc::clone(&ledger),
        Arc::new(CapabilityTokenService::generate()),
    ));
    let res = start_ssh_agent_proxy(SshAgentProxyConfig {
        upstream_socket: dir.path().join("missing.sock"),
        policy: SshAgentPolicy::default(),
        coordinator,
        ledger,
        escalation_timeout_secs: 5,
    })
    .await;
    assert!(res.is_err());
}

#[tokio::test]
async fn zero_length_frame_is_audited_as_malformed() {
    let h = harness(github_cfg(), "", 5).await;
    let mut c = connect(&h).await;
    c.write_all(&[0, 0, 0, 0]).await.expect("write");
    let mut buf = [0u8; 8];
    assert_eq!(c.read(&mut buf).await.unwrap_or(0), 0, "connection closed");
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let events = h.ledger.list_audit_events(10).expect("audit");
    assert!(events.iter().any(|e| e.path == "/malformed-request"));
    assert!(!events.iter().any(|e| e.path == "/oversized-frame"));
}

#[tokio::test]
async fn unexpected_upstream_bind_reply_is_audited_then_closes() {
    let host = Host::new();
    let h = harness(github_cfg(), "", 5).await;
    h.mode.garbage_bind_reply.store(true, Ordering::SeqCst);
    let mut c = connect(&h).await;
    let frame =
        encode_agent_frame(SSH_AGENTC_EXTENSION, &host.bind(&[1; 32], false)).expect("encode");
    c.write_all(&frame).await.expect("write");
    let mut buf = [0u8; 8];
    assert_eq!(c.read(&mut buf).await.unwrap_or(0), 0, "connection closed");
    let events = h.ledger.list_audit_events(10).expect("audit");
    assert!(
        events
            .iter()
            .any(|e| e.path == "/session-bind-upstream-unexpected")
    );
}

#[tokio::test]
async fn keys_the_real_agent_never_listed_do_not_auto_sign() {
    let host = Host::new();
    let sid = [7u8; 32];
    let h = harness(github_cfg(), &known_hosts_line("github.com", &host.blob), 1).await;
    let mut c = connect(&h).await;
    let (t, _) = roundtrip(&mut c, SSH_AGENTC_EXTENSION, &host.bind(&sid, false)).await;
    assert_eq!(t, SSH_AGENT_SUCCESS);
    // Verified binding, allow-listed host, but no identities listing on this connection.
    let (t, _) = roundtrip(
        &mut c,
        SSH_AGENTC_SIGN_REQUEST,
        &sign_payload(&CLIENT_KEY_A, &sid, None),
    )
    .await;
    assert_eq!(t, SSH_AGENT_FAILURE);
    assert!(!upstream_seen(&h).contains(&SSH_AGENTC_SIGN_REQUEST));
}

#[tokio::test]
async fn malformed_upstream_frame_is_audited_then_closes() {
    let host = Host::new();
    let h = harness(github_cfg(), "", 5).await;
    h.mode.empty_frame_bind_reply.store(true, Ordering::SeqCst);
    let mut c = connect(&h).await;
    let frame =
        encode_agent_frame(SSH_AGENTC_EXTENSION, &host.bind(&[1; 32], false)).expect("encode");
    c.write_all(&frame).await.expect("write");
    let mut buf = [0u8; 8];
    assert_eq!(c.read(&mut buf).await.unwrap_or(0), 0, "connection closed");
    let events = h.ledger.list_audit_events(10).expect("audit");
    assert!(events.iter().any(|e| e.path == "/upstream-malformed-frame"));
}
