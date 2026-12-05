//! Deterministic instruction-count baseline (iai-callgrind / Valgrind Callgrind) for the hot
//! parsing paths: policy evaluation over a realistic 50-rule config, TLS SNI peeking, RESP
//! command and reply framing, and AWS request classification + `[aws]` evaluation.
//!
//! ```text
//! cargo install iai-callgrind-runner --version 0.16.2
//! cargo bench -p hyperion-core --bench parsers
//! ```

#[cfg(target_os = "linux")]
mod benches {
    use std::collections::BTreeMap;
    use std::hint::black_box;

    use hyperion_core::aws::{AwsConfig, AwsOperation, AwsVerdict, classify_aws_request};
    use hyperion_core::policy::{PolicyEngine, PolicyMatch, RequestMeta};
    use hyperion_core::redis_resp::{ReplyEvent, RespReplyFramer, encode_command, parse_command};
    use hyperion_core::sni::{SniParseStatus, parse_client_hello_sni};
    use iai_callgrind::{library_benchmark, library_benchmark_group};

    /// A realistic config: 50 rules over common SaaS / cloud APIs, mixing host globs, method
    /// lists, path globs, header and body conditions.
    pub fn policy_engine() -> PolicyEngine {
        let mut toml = String::from(
            "version = 1\n[defaults]\nunmatched_action = \"freeze\"\nescalation_timeout_secs = 30\n",
        );
        let hosts = [
            "api.github.com",
            "*.githubusercontent.com",
            "api.openai.com",
            "api.anthropic.com",
            "*.amazonaws.com",
            "api.stripe.com",
            "hooks.slack.com",
            "*.googleapis.com",
            "registry.npmjs.org",
            "pypi.org",
        ];
        for i in 0..50 {
            let host = hosts[i % hosts.len()];
            let action = ["allow", "deny", "freeze"][i % 3];
            toml.push_str(&format!(
                "[[rules]]\nid = \"rule-{i}\"\naction = \"{action}\"\nhosts = [\"{host}\"]\n"
            ));
            match i % 5 {
                0 => toml.push_str("methods = [\"DELETE\"]\n"),
                1 => toml.push_str(&format!(
                    "paths = [\"/v{i}/**\"]\nmethods = [\"POST\", \"PUT\"]\n"
                )),
                2 => toml.push_str("header_present = [\"x-danger\"]\n"),
                3 => toml.push_str(&format!("body_contains = [\"drop-{i}\"]\n")),
                _ => toml.push_str(&format!("paths = [\"/repos/*/settings/{i}\"]\n")),
            }
        }
        PolicyEngine::from_toml(&toml).expect("benchmark policy compiles")
    }

    fn request(method: &str, host: &str, path: &str) -> RequestMeta {
        let mut headers = BTreeMap::new();
        headers.insert("content-type".to_owned(), "application/json".to_owned());
        headers.insert("authorization".to_owned(), "Bearer HYP_GHOST_X".to_owned());
        RequestMeta {
            method: method.to_owned(),
            host: host.to_owned(),
            path: path.to_owned(),
            headers,
            body_text: Some("{\"name\":\"hyperion\"}".to_owned()),
            scheme: Some("https".to_owned()),
            port: Some(443),
        }
    }

    fn policy_case(method: &str, host: &str, path: &str) -> (PolicyEngine, RequestMeta) {
        (policy_engine(), request(method, host, path))
    }

    #[library_benchmark]
    #[bench::first_rule(policy_case("DELETE", "api.github.com", "/repos/o/r"))]
    #[bench::late_rule(policy_case("GET", "pypi.org", "/repos/o/settings/49"))]
    #[bench::no_match(policy_case("GET", "example.org", "/index.html"))]
    fn policy_evaluate(input: (PolicyEngine, RequestMeta)) -> (PolicyMatch, PolicyEngine) {
        // The engine is handed back so dropping its compiled globs is not measured.
        let (engine, req) = input;
        let verdict = black_box(engine.evaluate(black_box(&req)));
        (verdict, engine)
    }

    fn u16be(n: usize) -> [u8; 2] {
        u16::try_from(n).expect("u16").to_be_bytes()
    }

    /// A TLS 1.3-style ClientHello carrying SNI, ALPN and padding-like extensions.
    pub fn client_hello(host: &str) -> Vec<u8> {
        let mut exts = Vec::new();
        let name = host.as_bytes();
        let mut entry = vec![0u8];
        entry.extend(u16be(name.len()));
        entry.extend(name);
        let mut sni = u16be(entry.len()).to_vec();
        sni.extend(entry);
        // A few unrelated extensions before SNI, as real clients send.
        for (ty, body) in [
            (0x000a_usize, vec![0, 4, 0, 0x1d, 0, 0x17]),
            (0x0010, b"\x00\x03\x02h2".to_vec()),
        ] {
            exts.extend(u16be(ty));
            exts.extend(u16be(body.len()));
            exts.extend(body);
        }
        exts.extend([0, 0]);
        exts.extend(u16be(sni.len()));
        exts.extend(sni);
        let mut body = vec![3, 3];
        body.extend([0u8; 32]);
        body.push(32);
        body.extend([7u8; 32]);
        body.extend([0, 6, 0x13, 1, 0x13, 2, 0x13, 3]);
        body.extend([1, 0]);
        body.extend(u16be(exts.len()));
        body.extend(exts);
        let mut hs = vec![1];
        hs.extend(&u32::try_from(body.len()).expect("len").to_be_bytes()[1..]);
        hs.extend(body);
        let mut rec = vec![0x16, 3, 1];
        rec.extend(u16be(hs.len()));
        rec.extend(hs);
        rec
    }

    #[library_benchmark]
    #[bench::github(client_hello("api.github.com"))]
    fn sni_parse(hello: Vec<u8>) -> SniParseStatus {
        black_box(parse_client_hello_sni(black_box(&hello)))
    }

    /// A 16-command pipeline (what a busy client writes in one TCP segment).
    pub fn pipeline() -> Vec<u8> {
        let mut out = Vec::new();
        for i in 0..16 {
            let key = format!("session:{i}");
            match i % 4 {
                0 => out.extend(encode_command(&["GET", key.as_str()])),
                1 => out.extend(encode_command(&[
                    "SET",
                    key.as_str(),
                    "value-value-value",
                    "EX",
                    "60",
                ])),
                2 => out.extend(encode_command(&["HGETALL", key.as_str()])),
                _ => out.extend(encode_command(&["DEL", key.as_str(), "other"])),
            }
        }
        out
    }

    #[library_benchmark]
    #[bench::pipeline16(pipeline())]
    fn resp_command_parse(buf: Vec<u8>) -> usize {
        let mut rest = buf.as_slice();
        let mut n = 0;
        while let Ok(Some((cmd, used))) = parse_command(black_box(rest)) {
            black_box(cmd);
            rest = &rest[used..];
            n += 1;
        }
        n
    }

    pub fn replies() -> Vec<u8> {
        let mut out = Vec::new();
        for i in 0..16 {
            match i % 4 {
                0 => out.extend(b"$17\r\nvalue-value-value\r\n"),
                1 => out.extend(b"+OK\r\n"),
                2 => out.extend(b"*4\r\n$5\r\nfield\r\n$5\r\nvalue\r\n$3\r\nttl\r\n:60\r\n"),
                _ => out.extend(b":2\r\n"),
            }
        }
        out
    }

    #[library_benchmark]
    #[bench::replies16(replies())]
    fn resp_reply_frame(buf: Vec<u8>) -> Vec<ReplyEvent> {
        let mut events = Vec::with_capacity(32);
        RespReplyFramer::new()
            .feed(black_box(&buf), &mut events)
            .expect("well-formed replies");
        events
    }

    type AwsCase = (
        &'static str,
        &'static str,
        &'static str,
        &'static str,
        Option<&'static str>,
        Vec<(String, String)>,
        Vec<u8>,
        AwsConfig,
    );

    fn s3_get_case() -> AwsCase {
        (
            "s3",
            "bucket.s3.us-east-1.amazonaws.com",
            "GET",
            "/reports/2026/12/summary.csv",
            Some("versionId=3HL4kqtJlcpXroDTDmjVBH40Nrjfkd"),
            vec![(
                "x-amz-content-sha256".to_owned(),
                "UNSIGNED-PAYLOAD".to_owned(),
            )],
            Vec::new(),
            AwsConfig::default(),
        )
    }

    fn dynamodb_put_case() -> AwsCase {
        (
            "dynamodb",
            "dynamodb.us-east-1.amazonaws.com",
            "POST",
            "/",
            None,
            vec![
                (
                    "content-type".to_owned(),
                    "application/x-amz-json-1.0".to_owned(),
                ),
                (
                    "x-amz-target".to_owned(),
                    "DynamoDB_20120810.PutItem".to_owned(),
                ),
            ],
            br#"{"TableName":"t","Item":{"id":{"S":"1"}}}"#.to_vec(),
            AwsConfig::default(),
        )
    }

    fn sts_query_case() -> AwsCase {
        (
            "sts",
            "sts.amazonaws.com",
            "POST",
            "/",
            None,
            vec![(
                "content-type".to_owned(),
                "application/x-www-form-urlencoded; charset=utf-8".to_owned(),
            )],
            b"Action=GetCallerIdentity&Version=2011-06-15".to_vec(),
            AwsConfig::default(),
        )
    }

    #[library_benchmark]
    #[bench::s3_get(s3_get_case())]
    #[bench::dynamodb_put(dynamodb_put_case())]
    #[bench::sts_query(sts_query_case())]
    fn aws_classify(case: AwsCase) -> Option<(AwsOperation, AwsVerdict)> {
        let (service, host, method, path, query, headers, body, cfg) = case;
        let op = classify_aws_request(
            black_box(service),
            black_box(host),
            method,
            path,
            query,
            &headers,
            &body,
        )
        .ok()?;
        let verdict = cfg.evaluate(&op);
        Some((op, verdict))
    }

    library_benchmark_group!(
        name = parsers;
        benchmarks = policy_evaluate, sni_parse, resp_command_parse, resp_reply_frame, aws_classify
    );
}

#[cfg(target_os = "linux")]
use benches::parsers;

#[cfg(target_os = "linux")]
iai_callgrind::main!(library_benchmark_groups = parsers);

#[cfg(not(target_os = "linux"))]
fn main() {}
