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
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                *conns.lock().expect("lock") += 1;
                tokio::spawn(serve_fake(stream, Arc::clone(&rec)));
            }
        });
        Self {
            addr,
            recorded,
            connections,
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

async fn serve_fake(mut stream: TcpStream, recorded: Recorded) {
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
                if args.len() == 3 && args[1] == REAL_USER && args[2] == REAL_PASSWORD {
                    authed = true;
                    b"+OK\r\n".to_vec()
                } else {
                    b"-WRONGPASS invalid username-password pair\r\n".to_vec()
                }
            }
            "HELLO" => {
                let auth_ok = args
                    .windows(3)
                    .any(|w| w[0] == "AUTH" && w[1] == REAL_USER && w[2] == REAL_PASSWORD);
                if auth_ok {
                    authed = true;
                }
                if authed {
                    b"%2\r\n+server\r\n+redis\r\n+proto\r\n:3\r\n".to_vec()
                } else {
                    b"-NOAUTH HELLO must be called with the client already authenticated\r\n"
                        .to_vec()
                }
            }
            _ if !authed => b"-NOAUTH Authentication required.\r\n".to_vec(),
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
            "DISCARD" => {
                queued = None;
                b"+OK\r\n".to_vec()
            }
            _ if queued.is_some() => {
                if let Some(q) = queued.as_mut() {
                    *q += 1;
                }
                b"+QUEUED\r\n".to_vec()
            }
            "GET" => b"$5\r\nvalue\r\n".to_vec(),
            "PING" => b"+PONG\r\n".to_vec(),
            "QUIT" => {
                let _ = stream.write_all(b"+OK\r\n").await;
                return;
            }
            _ => b"+OK\r\n".to_vec(),
        };
        if stream.write_all(&reply).await.is_err() {
            return;
        }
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
    assert!(replies[0].starts_with(b"%2\r\n"), "{:?}", replies[0]);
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
