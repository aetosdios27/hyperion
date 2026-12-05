//! Differential tests against a real Redis server (run with `cargo test -- --ignored`).
//!
//! Random command streams (RESP arrays, inline commands with quoting, empty lines, MULTI/EXEC,
//! malformed framing) are sent both to Hyperion's command framer and to a real server.
//! Every command Hyperion frames must get exactly one reply from Redis, `ECHO` replies must
//! echo the argument Hyperion parsed, and Hyperion's reply framer must find the same reply
//! boundaries as an independent RESP2 reader on the real server's output.
//!
//! Server: `HYP_DIFF_REDIS_ADDR=host:port` (e.g. a CI service), else a `redis-server` on
//! `PATH` is started on a free port; skipped when neither is available.

mod diff_support;

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use diff_support::{Tally, cases, have, rng, skip};
use hyperion_core::redis_resp::{
    ParsedCommand, ReplyEvent, RespReplyFramer, encode_command, parse_command,
};
use rand::Rng;
use rand::rngs::StdRng;
use rand::seq::SliceRandom;

struct Server {
    addr: String,
    child: Option<Child>,
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Some(c) = self.child.as_mut() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn server() -> Option<Server> {
    if let Ok(addr) = std::env::var("HYP_DIFF_REDIS_ADDR") {
        return Some(Server { addr, child: None });
    }
    if !have("redis-server") {
        return None;
    }
    let port = TcpListener::bind("127.0.0.1:0")
        .ok()?
        .local_addr()
        .ok()?
        .port();
    let child = Command::new("redis-server")
        .args(["--port", &port.to_string(), "--bind", "127.0.0.1"])
        .args(["--save", "", "--appendonly", "no", "--protected-mode", "no"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let server = Server {
        addr: format!("127.0.0.1:{port}"),
        child: Some(child),
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    while TcpStream::connect(&server.addr).is_err() {
        if Instant::now() > deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Some(server)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Reply {
    Simple(Vec<u8>),
    Error(Vec<u8>),
    Int(i64),
    Bulk(Option<Vec<u8>>),
    Array(Option<Vec<Reply>>),
}

/// Independent RESP2 reply reader (the oracle side for reply framing).
fn read_reply(buf: &[u8], pos: usize) -> Option<(Reply, usize)> {
    let nl = buf.get(pos..)?.windows(2).position(|w| w == b"\r\n")? + pos;
    let line = &buf[pos + 1..nl];
    let next = nl + 2;
    let int = || std::str::from_utf8(line).ok()?.parse::<i64>().ok();
    match buf.get(pos)? {
        b'+' => Some((Reply::Simple(line.to_vec()), next)),
        b'-' => Some((Reply::Error(line.to_vec()), next)),
        b':' => Some((Reply::Int(int()?), next)),
        b'$' => {
            let n = int()?;
            if n < 0 {
                return Some((Reply::Bulk(None), next));
            }
            let end = next + usize::try_from(n).ok()?;
            (buf.get(end..end + 2)? == b"\r\n")
                .then(|| (Reply::Bulk(Some(buf[next..end].to_vec())), end + 2))
        }
        b'*' => {
            let n = int()?;
            if n < 0 {
                return Some((Reply::Array(None), next));
            }
            let mut items = Vec::new();
            let mut at = next;
            for _ in 0..n {
                let (r, a) = read_reply(buf, at)?;
                items.push(r);
                at = a;
            }
            Some((Reply::Array(Some(items)), at))
        }
        _ => None,
    }
}

fn exchange(addr: &str, stream: &[u8]) -> Vec<u8> {
    let mut conn = TcpStream::connect(addr).expect("connect redis");
    conn.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    // Start from a clean, RESP2, database-0 connection state.
    conn.write_all(stream).expect("write");
    let _ = conn.shutdown(Shutdown::Write);
    let mut out = Vec::new();
    let _ = conn.read_to_end(&mut out);
    out
}

fn random_word(rng: &mut StdRng) -> Vec<u8> {
    let n = rng.gen_range(0..12);
    (0..n)
        .map(|_| {
            if rng.gen_bool(0.9) {
                *b"abcxyzABC0189_-.:".choose(rng).expect("alphabet")
            } else {
                rng.r#gen::<u8>()
            }
        })
        .collect()
}

/// One generated chunk of client bytes.
fn random_chunk(rng: &mut StdRng) -> Vec<u8> {
    let key = format!("k{}", rng.gen_range(0..4));
    match rng.gen_range(0..20) {
        0..=4 => encode_command(&[b"ECHO".to_vec(), random_word(rng)]),
        5 => encode_command(&[b"SET".to_vec(), key.into_bytes(), random_word(rng)]),
        6 => encode_command(&[b"GET".to_vec(), key.into_bytes()]),
        7 => encode_command(&[b"INCR".to_vec(), key.into_bytes()]),
        8 => encode_command(&[b"MULTI".to_vec()]),
        9 => encode_command(&[b"EXEC".to_vec()]),
        10 => b"PING\r\n".to_vec(),
        11 => b"\r\n".to_vec(),
        12 => {
            // Inline ECHO with Redis' sdssplitargs quoting rules.
            let arg = *[
                "plain",
                "\"a b\"",
                "'c d'",
                "\"\\x41\\n\"",
                "'it\\'s'",
                "\"unbalanced",
                "\"a\"b",
                "''",
                "\"\"",
                "\"\\t\"",
            ]
            .choose(rng)
            .expect("inline arg");
            let sep = *[" ", "  ", "\t"].choose(rng).expect("sep");
            format!("ECHO{sep}{arg}\r\n").into_bytes()
        }
        13 => format!("echo {}\n", "x").into_bytes(),
        14 => b"*1\r\n$4\r\nPING\r\n".to_vec(),
        15 => b"*2\r\n$4\r\nECHO\r\n$3\r\nabcd\r\n".to_vec(),
        16 => b"*0\r\n".to_vec(),
        17 => b"*-1\r\n".to_vec(),
        18 => format!("*2\r\n$4\r\nECHO\r\n${}\r\n", rng.gen_range(0..3)).into_bytes(),
        _ => b"*1\r\n:1\r\n".to_vec(),
    }
}

#[test]
#[ignore = "differential: needs redis-server or HYP_DIFF_REDIS_ADDR (cargo test -- --ignored)"]
fn command_framing_matches_redis() {
    let name = "redis-framing";
    let Some(server) = server() else {
        return skip(
            name,
            "no redis-server on PATH and HYP_DIFF_REDIS_ADDR unset",
        );
    };
    let mut rng = rng(name);
    let mut tally = Tally::default();
    for case in 0..cases() {
        let mut stream = Vec::new();
        for _ in 0..rng.gen_range(1..8) {
            stream.extend(random_chunk(&mut rng));
        }
        // Hyperion's view: the commands it frames before stopping.
        let mut commands = Vec::new();
        let mut rest = stream.as_slice();
        let clean;
        loop {
            match parse_command(rest) {
                Ok(Some((ParsedCommand::Command(c), used))) => {
                    commands.push(c.args);
                    rest = &rest[used..];
                }
                Ok(Some((ParsedCommand::Empty, used))) => rest = &rest[used..],
                Ok(None) => {
                    clean = rest.is_empty();
                    break;
                }
                Err(_) => {
                    clean = false;
                    break;
                }
            }
        }
        // Discard any transaction state the stream leaves behind; the connection closes.
        let raw = exchange(&server.addr, &stream);
        let mut replies = Vec::new();
        let mut at = 0;
        while let Some((r, next)) = read_reply(&raw, at) {
            replies.push(r);
            at = next;
        }
        assert_eq!(
            at,
            raw.len(),
            "case {case}: oracle could not read all replies"
        );

        // Hyperion's reply framer agrees with the oracle reader on the real server output.
        let mut events = Vec::new();
        RespReplyFramer::new()
            .feed(&raw, &mut events)
            .expect("real Redis reply stream frames");
        let ends = events
            .iter()
            .filter(|e| matches!(e, ReplyEvent::End { .. }))
            .count();
        assert_eq!(ends, replies.len(), "case {case}: reply boundaries differ");

        let shown = String::from_utf8_lossy(&stream);
        let protocol_error = replies
            .last()
            .is_some_and(|r| matches!(r, Reply::Error(e) if e.starts_with(b"ERR Protocol error")));
        let served = replies.len() - usize::from(protocol_error);
        // Redis must answer every command Hyperion framed, in order, before any divergence.
        assert!(
            served >= commands.len(),
            "case {case}: Hyperion framed {} commands, Redis answered {served}: {shown:?}",
            commands.len()
        );
        for (i, args) in commands.iter().enumerate() {
            if args.len() == 2 && args[0].eq_ignore_ascii_case(b"ECHO") {
                let echoed = match &replies[i] {
                    Reply::Bulk(Some(b)) => Some(b.clone()),
                    Reply::Simple(s) if s == b"QUEUED" => None,
                    other => panic!("case {case}: ECHO #{i} got {other:?}: {shown:?}"),
                };
                if let Some(echoed) = echoed {
                    assert_eq!(
                        echoed, args[1],
                        "case {case}: ECHO #{i} argument: {shown:?}"
                    );
                }
            }
        }
        if clean {
            assert!(
                !protocol_error,
                "case {case}: Redis rejected a stream Hyperion accepted: {shown:?}"
            );
            assert_eq!(
                served,
                commands.len(),
                "case {case}: extra replies: {shown:?}"
            );
            tally.agree += 1;
        } else if protocol_error {
            tally.both_reject += 1;
        } else {
            if std::env::var_os("HYP_DIFF_VERBOSE").is_some() {
                eprintln!("stricter: stopped at {:?}", String::from_utf8_lossy(rest));
            }
            tally.stricter += 1;
        }
    }
    tally.report(name);
    assert!(tally.agree > 0);
}
