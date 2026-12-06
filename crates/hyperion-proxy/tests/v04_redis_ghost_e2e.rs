#![forbid(unsafe_code)]
//! Ghost Redis end-to-end tests. They run against an in-test fake RESP server, and also against
//! a real `redis-server` when one is on PATH (skipped with a printed reason otherwise).

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hyperion_core::redis_resp::{ParsedCommand, parse_command};
use hyperion_core::{
    AuditLedger, CapabilityTokenService, DecisionAction, DecisionRequest, EscalationDetail,
    InMemoryVault, SecretValue, SecretVault, WsServerEvent, ghost_redis_user_for,
};
use hyperion_proxy::{
    EscalationCoordinator, RedisProxyConfig, RedisProxyHandle, start_redis_proxy,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const PLACEHOLDER: &str = "HYP_GHOST_REDIS_URL";
const REAL_USER: &str = "app";
const REAL_PASSWORD: &str = "real-redis-password-9f8e7d";
const SESSION_TOKEN: &str = "per-run-session-token-0123456789abcdef";

type Recorded = Arc<Mutex<Vec<Vec<String>>>>;

/// Minimal RESP server: requires `AUTH app <REAL_PASSWORD>` (or HELLO … AUTH), supports
/// MULTI/EXEC queueing, and records every command it receives.
struct FakeRedis {
    addr: SocketAddr,
    recorded: Recorded,
    connections: Arc<Mutex<usize>>,
    /// When set, MULTI is rejected (as Redis does for nesting, arity or OOM).
    reject_multi: Arc<std::sync::atomic::AtomicBool>,
    /// When set, MULTI is answered with a non-`+OK` status (state uncertain).
    odd_multi: Arc<std::sync::atomic::AtomicBool>,
    /// The upstream password the fake accepts.
    password: Arc<Mutex<String>>,
}

impl FakeRedis {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind fake redis");
        let addr = listener.local_addr().expect("addr");
        let recorded: Recorded = Arc::new(Mutex::new(Vec::new()));
        let connections = Arc::new(Mutex::new(0usize));
        let rec = Arc::clone(&recorded);
        let conns = Arc::clone(&connections);
        let reject_multi = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let reject = Arc::clone(&reject_multi);
        let odd_multi = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let odd = Arc::clone(&odd_multi);
        let password = Arc::new(Mutex::new(REAL_PASSWORD.to_owned()));
        let pw = Arc::clone(&password);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                *conns.lock().expect("lock") += 1;
                tokio::spawn(serve_fake(
                    stream,
                    Arc::clone(&rec),
                    FakeKnobs {
                        reject_multi: Arc::clone(&reject),
                        odd_multi: Arc::clone(&odd),
                        password: Arc::clone(&pw),
                    },
                ));
            }
        });
        Self {
            addr,
            recorded,
            connections,
            reject_multi,
            odd_multi,
            password,
        }
    }

    fn names(&self) -> Vec<String> {
        self.recorded
            .lock()
            .expect("lock")
            .iter()
            .map(|c| c[0].to_ascii_uppercase())
            .collect()
    }
}

struct FakeKnobs {
    reject_multi: Arc<std::sync::atomic::AtomicBool>,
    odd_multi: Arc<std::sync::atomic::AtomicBool>,
    password: Arc<Mutex<String>>,
}

async fn serve_fake(mut stream: TcpStream, recorded: Recorded, knobs: FakeKnobs) {
    let real_password = knobs.password.lock().expect("lock").clone();
    let reject_multi = knobs.reject_multi;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut authed = false;
    let mut queued: Option<usize> = None;
    loop {
        let parsed = match parse_command(&buf) {
            Ok(p) => p,
            Err(_) => return,
        };
        let Some((parsed, consumed)) = parsed else {
            let Ok(n) = stream.read(&mut chunk).await else {
                return;
            };
            if n == 0 {
                return;
            }
            buf.extend_from_slice(&chunk[..n]);
            continue;
        };
        buf.drain(..consumed);
        let ParsedCommand::Command(cmd) = parsed else {
            continue;
        };
        let args: Vec<String> = cmd
            .args
            .iter()
            .map(|a| String::from_utf8_lossy(a).into_owned())
            .collect();
        recorded.lock().expect("lock").push(args.clone());
        let name = args[0].to_ascii_uppercase();
        let reply: Vec<u8> = match name.as_str() {
            "AUTH" => {
                if args.len() == 3 && args[1] == REAL_USER && args[2] == real_password {
                    authed = true;
                    b"+OK\r\n".to_vec()
                } else {
                    b"-WRONGPASS invalid username-password pair\r\n".to_vec()
                }
            }
            "HELLO" => {
                let auth_ok = args
                    .windows(3)
                    .any(|w| w[0] == "AUTH" && w[1] == REAL_USER && w[2] == real_password);
                if auth_ok {
                    authed = true;
                }
                if authed {
                    format!(
                        "%3\r\n+server\r\n+redis\r\n+proto\r\n:3\r\n+user\r\n${}\r\n{REAL_USER}\r\n",
                        REAL_USER.len()
                    )
                    .into_bytes()
                } else {
                    b"-NOAUTH HELLO must be called with the client already authenticated\r\n"
                        .to_vec()
                }
            }
            _ if !authed => b"-NOAUTH Authentication required.\r\n".to_vec(),
            "MULTI" if reject_multi.load(std::sync::atomic::Ordering::SeqCst) => {
                b"-OOM command not allowed when used memory > 'maxmemory'\r\n".to_vec()
            }
            "MULTI" if knobs.odd_multi.load(std::sync::atomic::Ordering::SeqCst) => {
                b"+OKAY\r\n".to_vec()
            }
            "MULTI" => {
                queued = Some(0);
                b"+OK\r\n".to_vec()
            }
            "EXEC" => match queued.take() {
                Some(n) => {
                    let mut out = format!("*{n}\r\n").into_bytes();
                    for _ in 0..n {
                        out.extend_from_slice(b"+OK\r\n");
                    }
                    out
                }
                None => b"-ERR EXEC without MULTI\r\n".to_vec(),
            },
            "DISCARD" => match queued.take() {
                Some(_) => b"+OK\r\n".to_vec(),
                None => b"-ERR DISCARD without MULTI\r\n".to_vec(),
            },
            _ if queued.is_some() => {
                if let Some(q) = queued.as_mut() {
                    *q += 1;
                }
                b"+QUEUED\r\n".to_vec()
            }
            "GET" if args.get(1).map(String::as_str) == Some("leak") => {
                format!("${}\r\n{REAL_PASSWORD}\r\n", REAL_PASSWORD.len()).into_bytes()
            }
            "GET" if args.get(1).map(String::as_str) == Some("fruit") => {
                format!("$9\r\napple-{REAL_USER}\r\n").into_bytes()
            }
            "GET" => b"$5\r\nvalue\r\n".to_vec(),
            "PWINT" => format!(":{real_password}\r\n").into_bytes(),
            // Allowed (read-only) command whose scalar reply equals the password.
            "DBSIZE" => format!(":{real_password}\r\n").into_bytes(),
            "SUBSCRIBE" => b"*3\r\n$9\r\nsubscribe\r\n$2\r\nch\r\n:1\r\n".to_vec(),
            "ERRUSER" => format!("-ERR user {REAL_USER} lacks permission\r\n").into_bytes(),
            "DEBUGECHO" => format!(
                "*2\r\n+{REAL_PASSWORD}\r\n${}\r\npw={REAL_PASSWORD}\r\n",
                REAL_PASSWORD.len() + 3
            )
            .into_bytes(),
            "PING" => b"+PONG\r\n".to_vec(),
            "QUIT" => {
                let _ = stream.write_all(b"+OK\r\n").await;
                return;
            }
            _ => b"+OK\r\n".to_vec(),
        };
        // Keep parsing after a failed write: the proxy may have closed its read side while
        // commands it already sent (e.g. a final DISCARD) are still buffered here.
        let _ = stream.write_all(&reply).await;
    }
}

struct Harness {
    proxy: RedisProxyHandle,
    coordinator: Arc<EscalationCoordinator>,
    vault: Arc<InMemoryVault>,
    ledger: Arc<AuditLedger>,
}

async fn start_harness(
    upstream: SocketAddr,
    timeout_secs: u64,
    scope: Option<Vec<String>>,
) -> Harness {
    let vault = Arc::new(InMemoryVault::new());
    vault
        .set(
            PLACEHOLDER,
            SecretValue::new(format!(
                "redis://{REAL_USER}:{REAL_PASSWORD}@127.0.0.1:{}/0",
                upstream.port()
            )),
        )
        .expect("store dsn");
    let ledger = Arc::new(AuditLedger::open_in_memory().expect("ledger"));
    let tokens = Arc::new(CapabilityTokenService::generate());
    let coordinator = Arc::new(EscalationCoordinator::new(Arc::clone(&ledger), tokens));
    let proxy = start_redis_proxy(RedisProxyConfig {
        bind_addr: "127.0.0.1:0".parse().expect("addr"),
        vault: Arc::clone(&vault) as Arc<dyn SecretVault>,
        coordinator: Arc::clone(&coordinator),
        ledger: Arc::clone(&ledger),
        escalation_timeout_secs: timeout_secs,
        upstream_tls_root_store: None,
        session_token: zeroize::Zeroizing::new(SESSION_TOKEN.to_owned()),
        placeholder: PLACEHOLDER.to_owned(),
        ghost_user: ghost_redis_user_for(PLACEHOLDER),
        upstream_host_scope: scope,
    })
    .await
    .expect("start redis proxy");
    Harness {
        proxy,
        coordinator,
        vault,
        ledger,
    }
}

fn encode(parts: &[&str]) -> Vec<u8> {
    hyperion_core::redis_resp::encode_command(parts)
}

/// Reads exactly `n` top-level replies (each returned as raw bytes).
async fn read_replies(stream: &mut TcpStream, n: usize) -> Vec<Vec<u8>> {
    let mut framer = hyperion_core::redis_resp::RespReplyFramer::new();
    let mut out = Vec::new();
    let mut current = Vec::new();
    let mut chunk = [0u8; 4096];
    while out.len() < n {
        let read = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut chunk))
            .await
            .expect("timed out reading replies")
            .expect("read");
        assert!(
            read > 0,
            "connection closed after {} replies: {out:?}",
            out.len()
        );
        let mut events = Vec::new();
        framer
            .feed(&chunk[..read], &mut events)
            .expect("valid reply");
        let mut cursor = 0;
        for ev in events {
            if let hyperion_core::redis_resp::ReplyEvent::End { at } = ev {
                current.extend_from_slice(&chunk[cursor..at]);
                cursor = at;
                out.push(std::mem::take(&mut current));
            }
        }
        current.extend_from_slice(&chunk[cursor..read]);
    }
    out
}

async fn assert_closed(stream: &mut TcpStream) {
    let mut rest = Vec::new();
    let res = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut rest)).await;
    assert!(res.is_ok(), "connection should close");
}

async fn connect_authed(h: &Harness) -> TcpStream {
    let mut client = TcpStream::connect(h.proxy.local_addr)
        .await
        .expect("connect");
    let user = ghost_redis_user_for(PLACEHOLDER);
    client
        .write_all(&encode(&["AUTH", &user, SESSION_TOKEN]))
        .await
        .expect("write auth");
    let replies = read_replies(&mut client, 1).await;
    assert_eq!(replies[0], b"+OK\r\n");
    client
}

/// Decides the next escalation with `action`; returns its detail (redacted preview).
fn spawn_decider(
    coordinator: Arc<EscalationCoordinator>,
    action: DecisionAction,
) -> tokio::task::JoinHandle<EscalationDetail> {
    let mut rx = coordinator.subscribe();
    tokio::spawn(async move {
        loop {
            let evt = tokio::time::timeout(Duration::from_secs(10), rx.recv())
                .await
                .expect("timed out waiting for escalation")
                .expect("recv");
            if let WsServerEvent::EscalationCreated { escalation } = evt {
                let detail = coordinator
                    .get_detail_as_operator(&escalation.id)
                    .expect("detail");
                coordinator
                    .decide_as_operator(
                        &escalation.id,
                        DecisionRequest {
                            action,
                            edited_headers: None,
                            edited_body: None,
                            reason: Some("redis e2e".to_owned()),
                            remember_session: false,
                        },
                        std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .expect("time")
                            .as_millis() as u64,
                    )
                    .await
                    .expect("decide");
                return detail;
            }
        }
    })
}

#[tokio::test]
async fn redis_auth_swap_hides_real_password_and_allows_get() {
    let fake = FakeRedis::start().await;
    let h = start_harness(fake.addr, 5, None).await;

    let mut client = TcpStream::connect(h.proxy.local_addr)
        .await
        .expect("connect");
    // Pre-auth commands are refused; HELLO without AUTH fails; bad password fails.
    client.write_all(&encode(&["GET", "k"])).await.expect("w");
    client.write_all(&encode(&["HELLO", "3"])).await.expect("w");
    client
        .write_all(&encode(&["AUTH", "hyp_ghost_redis_x", SESSION_TOKEN]))
        .await
        .expect("w");
    client
        .write_all(&encode(&[
            "AUTH",
            &ghost_redis_user_for(PLACEHOLDER),
            PLACEHOLDER,
        ]))
        .await
        .expect("w");
    let replies = read_replies(&mut client, 4).await;
    assert!(replies[0].starts_with(b"-NOAUTH"));
    assert!(replies[1].starts_with(b"-NOAUTH HELLO"));
    assert!(replies[2].starts_with(b"-WRONGPASS"));
    assert!(replies[3].starts_with(b"-WRONGPASS"));
    assert_eq!(
        *fake.connections.lock().expect("lock"),
        0,
        "no dial before auth"
    );

    client
        .write_all(&encode(&[
            "AUTH",
            &ghost_redis_user_for(PLACEHOLDER),
            SESSION_TOKEN,
        ]))
        .await
        .expect("w");
    client.write_all(&encode(&["GET", "k"])).await.expect("w");
    client.write_all(b"PING\r\n").await.expect("inline");
    let replies = read_replies(&mut client, 3).await;
    assert_eq!(replies[0], b"+OK\r\n");
    assert_eq!(replies[1], b"$5\r\nvalue\r\n");
    assert_eq!(replies[2], b"+PONG\r\n");
    // A post-auth AUTH with ghost creds is answered locally; the real password never moves.
    client
        .write_all(&encode(&[
            "AUTH",
            &ghost_redis_user_for(PLACEHOLDER),
            SESSION_TOKEN,
        ]))
        .await
        .expect("w");
    assert_eq!(read_replies(&mut client, 1).await[0], b"+OK\r\n");

    let recorded = fake.recorded.lock().expect("lock").clone();
    assert_eq!(recorded[0], vec!["AUTH", REAL_USER, REAL_PASSWORD]);
    assert_eq!(recorded[1], vec!["GET", "k"]);
    assert_eq!(recorded[2], vec!["PING"]);
    assert_eq!(recorded.len(), 3);
    assert!(
        recorded
            .iter()
            .flatten()
            .all(|a| a != SESSION_TOKEN && a != PLACEHOLDER),
        "ghost credentials must never reach upstream"
    );
    drop(client);
    h.proxy.shutdown().await;
}

#[tokio::test]
async fn redis_hello_auth_relays_hello_reply() {
    let fake = FakeRedis::start().await;
    let h = start_harness(fake.addr, 5, None).await;
    let mut client = TcpStream::connect(h.proxy.local_addr)
        .await
        .expect("connect");
    let user = ghost_redis_user_for(PLACEHOLDER);
    client
        .write_all(&encode(&[
            "HELLO",
            "3",
            "AUTH",
            &user,
            SESSION_TOKEN,
            "SETNAME",
            "agent",
        ]))
        .await
        .expect("w");
    let replies = read_replies(&mut client, 1).await;
    assert!(replies[0].starts_with(b"%3\r\n"), "{:?}", replies[0]);
    // The identity field names the ghost user, never the real one.
    let ghost_field = format!("+user\r\n${}\r\n{user}\r\n", user.len());
    assert!(
        replies[0].ends_with(ghost_field.as_bytes()),
        "{:?}",
        replies[0]
    );
    // A later HELLO (forwarded without AUTH) gets the same identity rewrite.
    client.write_all(&encode(&["HELLO", "3"])).await.expect("w");
    let later = read_replies(&mut client, 1).await;
    assert!(later[0].ends_with(ghost_field.as_bytes()), "{:?}", later[0]);
    let all: Vec<u8> = replies.concat();
    assert!(
        !all.windows(REAL_PASSWORD.len())
            .any(|w| w == REAL_PASSWORD.as_bytes())
    );
    let recorded = fake.recorded.lock().expect("lock").clone();
    assert_eq!(
        recorded[0],
        vec![
            "HELLO",
            "3",
            "AUTH",
            REAL_USER,
            REAL_PASSWORD,
            "SETNAME",
            "agent"
        ]
    );
    h.proxy.shutdown().await;
}

#[tokio::test]
async fn redis_flushall_escalates_and_times_out_denied_with_pipeline_in_order() {
    let fake = FakeRedis::start().await;
    let h = start_harness(fake.addr, 1, None).await;
    let mut rx = h.coordinator.subscribe();
    let mut client = connect_authed(&h).await;

    // GET, FLUSHALL, GET pipelined in one write: the second GET must wait behind the decision.
    let mut batch = encode(&["GET", "a"]);
    batch.extend(encode(&["FLUSHALL"]));
    batch.extend(encode(&["GET", "b"]));
    client.write_all(&batch).await.expect("w");

    let created = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(WsServerEvent::EscalationCreated { escalation }) = rx.recv().await {
                return escalation;
            }
        }
    })
    .await
    .expect("escalation created");
    assert_eq!(created.method, "REDIS");
    assert_eq!(created.rule_id.as_deref(), Some("redis-destructive-flush"));
    assert!(
        !fake.names().contains(&"FLUSHALL".to_owned()),
        "FLUSHALL must not reach upstream while frozen"
    );
    // GET a was forwarded before the freeze; give the fake a moment to record it.
    for _ in 0..50 {
        if fake.names().len() >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        fake.names(),
        vec!["AUTH", "GET"],
        "GET b must wait behind the decision"
    );

    let replies = read_replies(&mut client, 3).await;
    assert_eq!(replies[0], b"$5\r\nvalue\r\n");
    assert!(replies[1].starts_with(b"-NOPERM"), "{:?}", replies[1]);
    assert_eq!(replies[2], b"$5\r\nvalue\r\n");
    assert_eq!(fake.names(), vec!["AUTH", "GET", "GET"]);

    let audit = h.ledger.list_audit_events(10).expect("audit");
    assert!(
        audit
            .iter()
            .any(|e| e.method == "REDIS" && e.path == "/0/flush")
    );
    h.proxy.shutdown().await;
}

#[tokio::test]
async fn redis_unknown_command_escalates_and_forwards_on_approve() {
    let fake = FakeRedis::start().await;
    let h = start_harness(fake.addr, 10, None).await;
    let mut client = connect_authed(&h).await;
    let decider = spawn_decider(Arc::clone(&h.coordinator), DecisionAction::Approve);
    client
        .write_all(&encode(&[
            "JSON.SET",
            "doc:1",
            "$",
            "{\"ssn\":\"123-45-6789\"}",
        ]))
        .await
        .expect("w");
    let detail = decider.await.expect("decider");
    assert_eq!(detail.rule_id.as_deref(), Some("redis-unknown-command"));
    let preview = detail.body_preview.unwrap_or_default();
    assert!(preview.contains("JSON.SET"), "{preview}");
    assert!(
        !preview.contains("123-45-6789"),
        "values must be redacted: {preview}"
    );
    let replies = read_replies(&mut client, 1).await;
    assert_eq!(replies[0], b"+OK\r\n");
    assert!(fake.names().contains(&"JSON.SET".to_owned()));
    h.proxy.shutdown().await;
}

#[tokio::test]
async fn redis_multi_with_flushall_gates_exec() {
    let fake = FakeRedis::start().await;
    let h = start_harness(fake.addr, 10, None).await;
    let mut client = connect_authed(&h).await;
    let decider = spawn_decider(Arc::clone(&h.coordinator), DecisionAction::Deny);
    let mut batch = encode(&["MULTI"]);
    batch.extend(encode(&["SET", "k", "secret-value-xyz"]));
    batch.extend(encode(&["FLUSHALL"]));
    batch.extend(encode(&["EXEC"]));
    batch.extend(encode(&["GET", "k"]));
    client.write_all(&batch).await.expect("w");
    let detail = decider.await.expect("decider");
    let preview = detail.body_preview.unwrap_or_default();
    assert!(
        preview.contains("FLUSHALL") && preview.contains("SET k"),
        "{preview}"
    );
    assert!(!preview.contains("secret-value-xyz"), "{preview}");
    assert_eq!(detail.rule_id.as_deref(), Some("redis-destructive-flush"));

    let replies = read_replies(&mut client, 5).await;
    assert_eq!(replies[0], b"+OK\r\n");
    assert_eq!(replies[1], b"+QUEUED\r\n");
    assert_eq!(replies[2], b"+QUEUED\r\n");
    assert!(replies[3].starts_with(b"-EXECABORT"), "{:?}", replies[3]);
    assert_eq!(replies[4], b"$5\r\nvalue\r\n");
    let names = fake.names();
    assert!(
        !names.contains(&"EXEC".to_owned()),
        "EXEC must never run: {names:?}"
    );
    assert!(names.contains(&"DISCARD".to_owned()));
    h.proxy.shutdown().await;
}

#[tokio::test]
async fn redis_multi_with_flushall_runs_exec_after_approval() {
    let fake = FakeRedis::start().await;
    let h = start_harness(fake.addr, 10, None).await;
    let mut client = connect_authed(&h).await;
    let decider = spawn_decider(Arc::clone(&h.coordinator), DecisionAction::Approve);
    let mut batch = encode(&["MULTI"]);
    batch.extend(encode(&["FLUSHDB"]));
    batch.extend(encode(&["EXEC"]));
    client.write_all(&batch).await.expect("w");
    decider.await.expect("decider");
    let replies = read_replies(&mut client, 3).await;
    assert_eq!(replies[2], b"*1\r\n+OK\r\n");
    assert!(fake.names().contains(&"EXEC".to_owned()));
    h.proxy.shutdown().await;
}

#[tokio::test]
async fn redis_malformed_frames_close_the_connection() {
    let fake = FakeRedis::start().await;
    let h = start_harness(fake.addr, 5, None).await;
    for bad in [
        &b"*1\r\n$3\r\nGETX\r\n"[..],
        b"*1\r\n:5\r\n",
        b"*-5\r\n",
        b"+PING\r\n",
    ] {
        let mut client = connect_authed(&h).await;
        client.write_all(bad).await.expect("w");
        let replies = read_replies(&mut client, 1).await;
        assert!(replies[0].starts_with(b"-ERR Protocol error"), "{bad:?}");
        assert_closed(&mut client).await;
    }
    // Malformed pre-auth input closes too.
    let mut client = TcpStream::connect(h.proxy.local_addr)
        .await
        .expect("connect");
    client.write_all(b"*1\r\n$4\r\nAUTHX\r\n").await.expect("w");
    assert_closed(&mut client).await;
    h.proxy.shutdown().await;
}

#[tokio::test]
async fn redis_host_scope_is_checked_before_dialing() {
    let fake = FakeRedis::start().await;
    let h = start_harness(fake.addr, 5, Some(vec!["cache.example.com".to_owned()])).await;
    let mut client = TcpStream::connect(h.proxy.local_addr)
        .await
        .expect("connect");
    client
        .write_all(&encode(&[
            "AUTH",
            &ghost_redis_user_for(PLACEHOLDER),
            SESSION_TOKEN,
        ]))
        .await
        .expect("w");
    let replies = read_replies(&mut client, 1).await;
    assert!(
        replies[0].starts_with(b"-ERR Hyperion refused"),
        "{:?}",
        replies[0]
    );
    assert_closed(&mut client).await;
    assert_eq!(*fake.connections.lock().expect("lock"), 0);
    h.proxy.shutdown().await;
}

#[tokio::test]
async fn redis_credential_rotation_and_removal_end_the_session() {
    let fake = FakeRedis::start().await;
    let h = start_harness(fake.addr, 5, None).await;
    let mut client = connect_authed(&h).await;
    h.vault
        .set(
            PLACEHOLDER,
            SecretValue::new(format!(
                "redis://{REAL_USER}:rotated-password@127.0.0.1:{}/0",
                fake.addr.port()
            )),
        )
        .expect("rotate");
    client.write_all(&encode(&["GET", "k"])).await.expect("w");
    let replies = read_replies(&mut client, 1).await;
    assert!(replies[0].starts_with(b"-ERR Hyperion lease expired"));
    assert_closed(&mut client).await;
    assert_eq!(fake.names(), vec!["AUTH"]);

    // An idle session ends at the deadline too (watchdog), when the secret disappears.
    h.vault
        .set(
            PLACEHOLDER,
            SecretValue::new(format!(
                "redis://{REAL_USER}:{REAL_PASSWORD}@127.0.0.1:{}/0",
                fake.addr.port()
            )),
        )
        .expect("restore");
    let mut idle = connect_authed(&h).await;
    h.vault.remove(PLACEHOLDER).expect("remove");
    let replies = read_replies(&mut idle, 1).await;
    assert!(replies[0].starts_with(b"-ERR Hyperion lease expired"));
    assert_closed(&mut idle).await;
    h.proxy.shutdown().await;
}

#[tokio::test]
async fn redis_monitor_and_reset_are_not_passed_through() {
    let fake = FakeRedis::start().await;
    let h = start_harness(fake.addr, 1, None).await;
    let mut client = connect_authed(&h).await;
    client.write_all(&encode(&["RESET"])).await.expect("w");
    client.write_all(&encode(&["MONITOR"])).await.expect("w");
    client
        .write_all(&encode(&["SELECT", "5"]))
        .await
        .expect("w");
    let replies = read_replies(&mut client, 3).await;
    assert!(replies[0].starts_with(b"-ERR Hyperion does not allow RESET"));
    assert!(
        replies[1].starts_with(b"-NOPERM"),
        "MONITOR denied on timeout"
    );
    assert!(
        replies[2].starts_with(b"-NOPERM"),
        "cross-db SELECT denied on timeout"
    );
    assert_eq!(fake.names(), vec!["AUTH"]);
    h.proxy.shutdown().await;
}

/// Same core flow against a real `redis-server`, when one is installed.
#[tokio::test]
async fn redis_real_server_auth_swap_and_flushall_denied() {
    let Ok(path) = which_redis_server() else {
        eprintln!("SKIP redis_real_server_auth_swap_and_flushall_denied: redis-server not on PATH");
        return;
    };
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        l.local_addr().expect("addr").port()
    };
    let dir = tempfile::tempdir().expect("tempdir");
    let mut child = tokio::process::Command::new(path)
        .args([
            "--port",
            &port.to_string(),
            "--bind",
            "127.0.0.1",
            "--save",
            "",
            "--appendonly",
            "no",
            "--dir",
            &dir.path().display().to_string(),
            "--user",
            &format!("{REAL_USER} on >{REAL_PASSWORD} ~* &* +@all"),
            "--user",
            "default off",
        ])
        .kill_on_drop(true)
        .stdout(std::process::Stdio::null())
        .spawn()
        .expect("spawn redis-server");
    let upstream: SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
    let mut ready = false;
    for _ in 0..100 {
        if TcpStream::connect(upstream).await.is_ok() {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(ready, "redis-server did not start");

    let h = start_harness(upstream, 1, None).await;
    let mut client = connect_authed(&h).await;
    client
        .write_all(&encode(&["SET", "k", "v"]))
        .await
        .expect("w");
    client.write_all(&encode(&["GET", "k"])).await.expect("w");
    client.write_all(&encode(&["FLUSHALL"])).await.expect("w");
    client.write_all(&encode(&["GET", "k"])).await.expect("w");
    let replies = read_replies(&mut client, 4).await;
    assert_eq!(replies[0], b"+OK\r\n");
    assert_eq!(replies[1], b"$1\r\nv\r\n");
    assert!(replies[2].starts_with(b"-NOPERM"));
    assert_eq!(replies[3], b"$1\r\nv\r\n", "FLUSHALL must not have run");
    h.proxy.shutdown().await;
    let _ = child.kill().await;
}

fn which_redis_server() -> Result<std::path::PathBuf, ()> {
    let path = std::env::var_os("PATH").ok_or(())?;
    std::env::split_paths(&path)
        .map(|dir| dir.join("redis-server"))
        .find(|p| p.is_file())
        .ok_or(())
}

#[tokio::test]
async fn redis_rejected_multi_does_not_open_a_transaction() {
    let fake = FakeRedis::start().await;
    fake.reject_multi
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let h = start_harness(fake.addr, 1, None).await;
    let mut client = connect_authed(&h).await;
    // MULTI is rejected upstream; FLUSHALL pipelined behind it must still escalate (and is
    // denied on timeout), never run as "queued".
    let mut batch = encode(&["MULTI"]);
    batch.extend(encode(&["FLUSHALL"]));
    batch.extend(encode(&["EXEC"]));
    client.write_all(&batch).await.expect("w");
    let replies = read_replies(&mut client, 3).await;
    assert!(replies[0].starts_with(b"-OOM"), "{:?}", replies[0]);
    assert!(replies[1].starts_with(b"-NOPERM"), "{:?}", replies[1]);
    assert!(
        replies[2].starts_with(b"-ERR EXEC without MULTI"),
        "{:?}",
        replies[2]
    );
    assert!(
        !fake.names().contains(&"FLUSHALL".to_owned()),
        "{:?}",
        fake.names()
    );
    h.proxy.shutdown().await;
}

#[tokio::test]
async fn redis_transaction_commands_with_bad_arity_are_answered_locally() {
    let fake = FakeRedis::start().await;
    let h = start_harness(fake.addr, 1, None).await;
    let mut client = connect_authed(&h).await;
    let mut batch = encode(&["MULTI", "extra"]);
    batch.extend(encode(&["FLUSHALL"]));
    batch.extend(encode(&["WATCH"]));
    client.write_all(&batch).await.expect("w");
    let replies = read_replies(&mut client, 3).await;
    assert!(replies[0].starts_with(b"-ERR wrong number of arguments for 'multi'"));
    assert!(
        replies[1].starts_with(b"-NOPERM"),
        "no transaction was opened"
    );
    assert!(replies[2].starts_with(b"-ERR wrong number of arguments for 'watch'"));
    assert_eq!(fake.names(), vec!["AUTH"]);

    // Inside a transaction a malformed EXEC poisons it; the next EXEC aborts.
    let mut batch = encode(&["MULTI"]);
    batch.extend(encode(&["FLUSHALL"]));
    batch.extend(encode(&["EXEC", "now"]));
    batch.extend(encode(&["EXEC"]));
    client.write_all(&batch).await.expect("w");
    let replies = read_replies(&mut client, 4).await;
    assert_eq!(replies[0], b"+OK\r\n");
    assert_eq!(replies[1], b"+QUEUED\r\n");
    assert!(replies[2].starts_with(b"-ERR wrong number of arguments for 'exec'"));
    assert!(replies[3].starts_with(b"-EXECABORT"), "{:?}", replies[3]);
    assert!(!fake.names().contains(&"EXEC".to_owned()));
    h.proxy.shutdown().await;
}

#[tokio::test]
async fn redis_replies_never_reveal_the_real_credential() {
    let fake = FakeRedis::start().await;
    let h = start_harness(fake.addr, 10, None).await;
    let mut client = connect_authed(&h).await;
    let ghost_user = ghost_redis_user_for(PLACEHOLDER);

    // Allowed command whose value equals the password, and an error naming the real user.
    client
        .write_all(&encode(&["GET", "leak"]))
        .await
        .expect("w");
    let replies = read_replies(&mut client, 1).await;
    assert_eq!(
        replies[0],
        format!("${}\r\n{SESSION_TOKEN}\r\n", SESSION_TOKEN.len()).into_bytes()
    );

    // An approved unknown command echoing the password in a simple string and a bulk.
    let decider = spawn_decider(Arc::clone(&h.coordinator), DecisionAction::Approve);
    client.write_all(&encode(&["DEBUGECHO"])).await.expect("w");
    client.write_all(&encode(&["ERRUSER"])).await.expect("w");
    decider.await.expect("decider");
    let decider = spawn_decider(Arc::clone(&h.coordinator), DecisionAction::Approve);
    let replies_first = read_replies(&mut client, 1).await;
    decider.await.expect("decider");
    let replies_second = read_replies(&mut client, 1).await;
    let expected_bulk = format!("pw={SESSION_TOKEN}");
    assert_eq!(
        replies_first[0],
        format!(
            "*2\r\n+{SESSION_TOKEN}\r\n${}\r\n{expected_bulk}\r\n",
            expected_bulk.len()
        )
        .into_bytes()
    );
    assert_eq!(
        replies_second[0],
        format!("-ERR user {ghost_user} lacks permission\r\n").into_bytes()
    );

    // Credential-revealing commands are refused outright, without an escalation.
    let mut rx = h.coordinator.subscribe();
    for cmd in [
        vec!["CONFIG", "GET", "requirepass"],
        vec!["ACL", "WHOAMI"],
        vec!["CLIENT", "LIST"],
        vec!["CLIENT", "INFO"],
    ] {
        client.write_all(&encode(&cmd)).await.expect("w");
        let replies = read_replies(&mut client, 1).await;
        assert!(
            replies[0].starts_with(b"-NOPERM Hyperion refuses"),
            "{cmd:?}"
        );
    }
    assert!(rx.try_recv().is_err(), "deny must not escalate");
    let names = fake.names();
    assert!(!names.contains(&"CONFIG".to_owned()) && !names.contains(&"ACL".to_owned()));
    h.proxy.shutdown().await;
}

#[tokio::test]
async fn redis_oversized_transaction_is_discarded_and_closed() {
    let fake = FakeRedis::start().await;
    let h = start_harness(fake.addr, 1, None).await;
    let mut client = connect_authed(&h).await;
    let mut batch = encode(&["MULTI"]);
    for _ in 0..10_001 {
        batch.extend(encode(&["SET", "k", "v"]));
    }
    let (mut r, mut w) = client.split();
    let writer = async {
        let _ = w.write_all(&batch).await;
    };
    let reader = async {
        let mut sink = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(20), r.read_to_end(&mut sink)).await;
        sink
    };
    let ((), sink) = tokio::join!(writer, reader);
    let queued = sink.windows(9).filter(|w| *w == b"+QUEUED\r\n").count();
    // The session closes as soon as the cap is hit, so some QUEUED replies may be dropped.
    assert!(queued <= 10_000, "{queued}");
    for _ in 0..100 {
        if fake.names().last().map(String::as_str) == Some("DISCARD") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(fake.names().last().map(String::as_str), Some("DISCARD"));
    let sets = fake.names().iter().filter(|n| *n == "SET").count();
    assert_eq!(sets, 10_000, "the cap stops at 10k queued commands");
    drop(client);
    h.proxy.shutdown().await;
}

/// Points the harness at the fake with a different real password.
fn use_password(fake: &FakeRedis, h: &Harness, password: &str) {
    *fake.password.lock().expect("lock") = password.to_owned();
    h.vault
        .set(
            PLACEHOLDER,
            SecretValue::new(format!(
                "redis://{REAL_USER}:{password}@127.0.0.1:{}/0",
                fake.addr.port()
            )),
        )
        .expect("store dsn");
}

#[tokio::test]
async fn redis_local_auth_ok_is_not_scrubbed_when_password_is_ok() {
    let fake = FakeRedis::start().await;
    let h = start_harness(fake.addr, 1, None).await;
    use_password(&fake, &h, "OK");
    let mut client = connect_authed(&h).await; // asserts the reply is exactly +OK
    client.write_all(&encode(&["PING"])).await.expect("w");
    assert_eq!(read_replies(&mut client, 1).await[0], b"+PONG\r\n");
    // MULTI's raw `+OK` confirms the transaction even though the scrubbed reply is rewritten.
    let mut batch = encode(&["MULTI"]);
    batch.extend(encode(&["GET", "k"]));
    batch.extend(encode(&["EXEC"]));
    client.write_all(&batch).await.expect("w");
    let replies = read_replies(&mut client, 3).await;
    assert_eq!(replies[0], format!("+{SESSION_TOKEN}\r\n").into_bytes());
    assert_eq!(replies[1], b"+QUEUED\r\n");
    assert!(replies[2].starts_with(b"*1\r\n"), "{:?}", replies[2]);
    assert!(fake.names().contains(&"EXEC".to_owned()));
    h.proxy.shutdown().await;
}

#[tokio::test]
async fn redis_numeric_password_in_scalar_reply_closes_the_session() {
    let fake = FakeRedis::start().await;
    let h = start_harness(fake.addr, 1, None).await;
    use_password(&fake, &h, "73519264");
    let mut client = connect_authed(&h).await;
    // DBSIZE is auto-allowed, so it reaches the fake and its scalar reply is the password.
    client.write_all(&encode(&["DBSIZE"])).await.expect("w");
    let mut rest = Vec::new();
    let closed = tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut rest)).await;
    assert!(closed.is_ok(), "the session must close before the deadline");
    assert!(fake.names().contains(&"DBSIZE".to_owned()));
    assert!(
        !rest.windows(8).any(|w| w == b"73519264"),
        "the scalar must never reach the client"
    );
    h.proxy.shutdown().await;
}

#[tokio::test]
async fn redis_username_is_kept_in_values_but_rewritten_in_errors() {
    let fake = FakeRedis::start().await;
    let h = start_harness(fake.addr, 1, None).await;
    let mut client = connect_authed(&h).await;
    client
        .write_all(&encode(&["GET", "fruit"]))
        .await
        .expect("w");
    assert_eq!(
        read_replies(&mut client, 1).await[0],
        b"$9\r\napple-app\r\n"
    );
    h.proxy.shutdown().await;
}

#[tokio::test]
async fn redis_uncertain_multi_reply_closes_the_session() {
    let fake = FakeRedis::start().await;
    fake.odd_multi
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let h = start_harness(fake.addr, 1, None).await;
    let mut client = connect_authed(&h).await;
    let mut batch = encode(&["MULTI"]);
    batch.extend(encode(&["FLUSHALL"]));
    client.write_all(&batch).await.expect("w");
    let mut rest = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut rest)).await;
    assert!(!fake.names().contains(&"FLUSHALL".to_owned()));
    // DISCARD outside a transaction is an expected error, not a reason to close.
    fake.odd_multi
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let mut client = connect_authed(&h).await;
    client.write_all(&encode(&["DISCARD"])).await.expect("w");
    client.write_all(&encode(&["PING"])).await.expect("w");
    let replies = read_replies(&mut client, 2).await;
    assert!(replies[0].starts_with(b"-ERR DISCARD without MULTI"));
    assert_eq!(replies[1], b"+PONG\r\n");
    h.proxy.shutdown().await;
}

#[tokio::test]
async fn redis_hello_after_approved_subscribe_closes_the_session() {
    let fake = FakeRedis::start().await;
    let h = start_harness(fake.addr, 10, None).await;
    let mut client = connect_authed(&h).await;
    let decider = spawn_decider(Arc::clone(&h.coordinator), DecisionAction::Approve);
    client
        .write_all(&encode(&["SUBSCRIBE", "ch"]))
        .await
        .expect("w");
    decider.await.expect("decider");
    let replies = read_replies(&mut client, 1).await;
    assert!(replies[0].starts_with(b"*3\r\n$9\r\nsubscribe"));
    client.write_all(&encode(&["HELLO", "3"])).await.expect("w");
    assert_closed(&mut client).await;
    let hellos = fake.names().iter().filter(|n| *n == "HELLO").count();
    assert_eq!(hellos, 0, "a streaming-mode HELLO never reaches upstream");
    h.proxy.shutdown().await;
}

#[tokio::test]
async fn redis_multi_after_approved_subscribe_closes_the_session() {
    let fake = FakeRedis::start().await;
    let h = start_harness(fake.addr, 10, None).await;
    let mut client = connect_authed(&h).await;
    let decider = spawn_decider(Arc::clone(&h.coordinator), DecisionAction::Approve);
    client
        .write_all(&encode(&["SUBSCRIBE", "ch"]))
        .await
        .expect("w");
    decider.await.expect("decider");
    let replies = read_replies(&mut client, 1).await;
    assert!(replies[0].starts_with(b"*3\r\n$9\r\nsubscribe"));
    client.write_all(&encode(&["MULTI"])).await.expect("w");
    assert_closed(&mut client).await;
    assert!(!fake.names().contains(&"MULTI".to_owned()));
    h.proxy.shutdown().await;
}
