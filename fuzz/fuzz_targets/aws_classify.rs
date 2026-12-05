//! AWS request classifier and `[aws]` policy evaluation.
//!
//! Invariants: never panics; `evaluate` never returns `Defer` when the action is unknown or
//! the classification is uncertain (an unidentified operation must never reach the regular
//! policy's default allow); classification is deterministic; and an action, when found, is a
//! plain alphanumeric name.
#![no_main]

use arbitrary::Arbitrary;
use hyperion_core::aws::{AwsConfig, AwsOperation, AwsVerdict, classify_aws_request};
use libfuzzer_sys::fuzz_target;

const SERVICES: &[&str] = &[
    "s3",
    "sts",
    "iam",
    "ec2",
    "dynamodb",
    "lambda",
    "sso",
    "sso-oidc",
    "awsssoportal",
    "cognito-identity",
    "codeartifact",
    "kms",
    "secretsmanager",
    "sqs",
    "sns",
    "s3-object-lambda",
    "s3-outposts",
    "s3express",
    "execute-api",
    "logs",
];
const HOSTS: &[&str] = &[
    "bucket.s3.amazonaws.com",
    "s3.us-east-1.amazonaws.com",
    "bucket.s3.dualstack.eu-west-1.amazonaws.com",
    "123456789012.s3-control.us-east-1.amazonaws.com",
    "bucket.vpce-0123-abcd.s3.us-east-1.vpce.amazonaws.com",
    "sts.amazonaws.com",
    "dynamodb.us-east-1.amazonaws.com",
    "ec2.us-east-1.api.aws",
    "localhost",
];
const METHODS: &[&str] = &[
    "GET", "PUT", "POST", "DELETE", "HEAD", "PATCH", "OPTIONS", "get",
];
const HEADER_NAMES: &[&str] = &[
    "x-amz-target",
    "X-Amz-Target",
    "content-type",
    "x-amz-copy-source",
    "x-amz-content-sha256",
    "host",
];

#[derive(Debug, Arbitrary)]
struct Input {
    service: u8,
    service_raw: Option<String>,
    host: u8,
    host_raw: Option<String>,
    method: u8,
    path: String,
    query: Option<String>,
    headers: Vec<(u8, String)>,
    body: Vec<u8>,
    // Extra AwsConfig knobs.
    allow: Vec<String>,
    escalate: Option<Vec<String>>,
    deny: Vec<String>,
    allowed_services: Vec<String>,
    // A synthetic operation, to test `evaluate` beyond what the classifier emits.
    synth: Option<(String, Option<String>, Option<String>, bool)>,
}

fn pick<'a>(list: &[&'a str], i: u8) -> &'a str {
    list[usize::from(i) % list.len()]
}

fuzz_target!(|input: Input| {
    let service = input
        .service_raw
        .as_deref()
        .unwrap_or_else(|| pick(SERVICES, input.service));
    let host = input
        .host_raw
        .as_deref()
        .unwrap_or_else(|| pick(HOSTS, input.host));
    let method = pick(METHODS, input.method);
    let headers: Vec<(String, String)> = input
        .headers
        .iter()
        .map(|(n, v)| (pick(HEADER_NAMES, *n).to_owned(), v.clone()))
        .collect();
    let classified = classify_aws_request(
        service,
        host,
        method,
        &input.path,
        input.query.as_deref(),
        &headers,
        &input.body,
    );
    assert_eq!(
        classify_aws_request(
            service,
            host,
            method,
            &input.path,
            input.query.as_deref(),
            &headers,
            &input.body,
        ),
        classified
    );

    let mut configs = vec![AwsConfig::default()];
    let mut custom = AwsConfig::default();
    custom.allow = input.allow.clone();
    if let Some(e) = input.escalate.clone() {
        custom.escalate = e;
    }
    custom.deny = input.deny.clone();
    custom.allowed_services = input.allowed_services.clone();
    configs.push(custom);
    // A maximally permissive config: allow everything, escalate nothing.
    let mut open = AwsConfig::default();
    open.allow = vec!["*".to_owned(), "*:*".to_owned()];
    open.escalate = Vec::new();
    configs.push(open);

    let mut ops: Vec<AwsOperation> = Vec::new();
    if let Ok(op) = classified {
        if let Some(a) = &op.action {
            assert!(
                !a.is_empty() && a.bytes().all(|b| b.is_ascii_alphanumeric()),
                "{a:?}"
            );
        }
        ops.push(op);
    }
    if let Some((service, host_service, action, uncertain)) = input.synth {
        ops.push(AwsOperation {
            service,
            host_service,
            action,
            uncertain,
        });
    }
    for op in &ops {
        for cfg in &configs {
            let verdict = cfg.evaluate(op);
            if op.action.is_none() || op.uncertain {
                assert_ne!(
                    verdict,
                    AwsVerdict::Defer,
                    "unclassified/uncertain operation deferred: {op:?}"
                );
            }
        }
    }
});
