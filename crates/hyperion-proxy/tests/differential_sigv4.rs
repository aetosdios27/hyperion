//! Differential test against AWS's own SigV4 signer (the `aws-sigv4` crate). Opt-in:
//!
//! ```text
//! cargo test -p hyperion-proxy --features differential-sigv4 --test differential_sigv4 -- --ignored
//! ```
//!
//! 1. Random requests (S3 virtual-host and path style, JSON-target and query-protocol
//!    services; odd but valid paths, queries, header whitespace and bodies) are signed by
//!    `aws-sigv4` with the run's ghost credentials. The broker must verify every one of them.
//! 2. The broker then re-signs with the real credentials. Signing the same final request with
//!    `aws-sigv4` (same headers, payload hash, time and real credentials) must give the same
//!    signature and signed-header list.
//!
//! Env: `HYP_DIFF_CASES` (default 300), `HYP_DIFF_SEED`.

#[cfg(feature = "differential-sigv4")]
mod oracle {
    use std::time::{Duration, UNIX_EPOCH};

    use aws_credential_types::Credentials;
    use aws_sigv4::http_request::{
        PayloadChecksumKind, PercentEncodingMode, SignableBody, SignableRequest, SigningSettings,
        UriPathNormalizationMode, sign,
    };
    use aws_sigv4::sign::v4;
    use aws_smithy_runtime_api::client::identity::Identity;
    use http::{HeaderMap, HeaderName, HeaderValue, Uri};
    use hyperion_core::aws::AwsConfig;
    use hyperion_core::aws_sigv4::{parse_sigv4_authorization, sha256_hex};
    use hyperion_core::{InMemoryVault, SecretValue, SecretVault};
    use hyperion_proxy::aws_broker::{AwsBroker, AwsInspection};
    use rand::rngs::StdRng;
    use rand::seq::SliceRandom;
    use rand::{Rng, SeedableRng};

    const REAL_AKID: &str = "AKIAREALREALREAL0001";
    const REAL_SECRET: &str = "realSecretKey/abc+def0123456789012345678";
    const REAL_TOKEN: &str = "realToken==";
    const NOW: u64 = 1_440_938_160; // 20150830T123600Z

    fn now() -> u64 {
        NOW
    }

    struct Req {
        service: &'static str,
        method: &'static str,
        host: String,
        path: String,
        query: Option<String>,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    fn segment(rng: &mut StdRng) -> String {
        let pieces = [
            "a",
            "key.txt",
            "dir",
            "with%20space",
            "plus+sign",
            "tilde~",
            "%E2%9C%93",
            "x-y_z",
            "%2B",
            "UPPER",
            "1",
        ];
        let n = rng.gen_range(1..=3);
        (0..n)
            .map(|_| *pieces.choose(rng).expect("piece"))
            .collect::<Vec<_>>()
            .join("")
    }

    fn query(rng: &mut StdRng, base: &[(&str, &str)]) -> Option<String> {
        let mut pairs: Vec<String> = base.iter().map(|(k, v)| format!("{k}={v}")).collect();
        let extra = [
            "prefix=a%2Fb",
            "max-keys=10",
            "marker=",
            "x=%20y",
            "list-type=2",
            "b=2&a=1",
            "z=%E2%9C%93",
            "k=a%2Bb",
        ];
        for _ in 0..rng.gen_range(0..3) {
            pairs.push((*extra.choose(rng).expect("q")).to_owned());
        }
        (!pairs.is_empty()).then(|| pairs.join("&"))
    }

    fn random_req(rng: &mut StdRng) -> Req {
        let meta = |rng: &mut StdRng| -> Vec<(String, String)> {
            let mut h = Vec::new();
            if rng.gen_bool(0.5) {
                // Tabs are left out on purpose: SDKs disagree on them. aws-sigv4 (and the Go
                // SDK) trim and collapse only spaces; Hyperion, like botocore and the Java SDK,
                // collapses all whitespace. A tab-bearing signed header from a Rust/Go SDK is
                // therefore rejected by the broker (fails closed) rather than mis-verified.
                let v = *["a  b", " lead", "trail ", "x   y", "plain"]
                    .choose(rng)
                    .expect("v");
                h.push(("x-amz-meta-note".to_owned(), v.to_owned()));
            }
            h
        };
        match rng.gen_range(0..4) {
            0 | 1 => {
                let virtual_host = rng.gen_bool(0.5);
                let key = (0..rng.gen_range(1..=3))
                    .map(|_| segment(rng))
                    .collect::<Vec<_>>()
                    .join("/");
                let (host, path) = if virtual_host {
                    ("bucket.s3.amazonaws.com".to_owned(), format!("/{key}"))
                } else {
                    (
                        "s3.us-east-1.amazonaws.com".to_owned(),
                        format!("/bucket/{key}"),
                    )
                };
                let put = rng.gen_bool(0.4);
                let body: Vec<u8> = if put {
                    (0..rng.gen_range(0..64)).map(|_| rng.r#gen()).collect()
                } else {
                    Vec::new()
                };
                let mut headers = meta(rng);
                headers.push(("x-amz-content-sha256".to_owned(), sha256_hex(&body)));
                Req {
                    service: "s3",
                    method: if put { "PUT" } else { "GET" },
                    host,
                    path,
                    query: if put { None } else { query(rng, &[]) },
                    headers,
                    body,
                }
            }
            2 => {
                let body = br#"{"TableName":"t","Key":{"id":{"S":"1"}}}"#.to_vec();
                let mut headers = meta(rng);
                headers.push((
                    "content-type".to_owned(),
                    "application/x-amz-json-1.0".to_owned(),
                ));
                headers.push((
                    "x-amz-target".to_owned(),
                    "DynamoDB_20120810.GetItem".to_owned(),
                ));
                Req {
                    service: "dynamodb",
                    method: "POST",
                    host: "dynamodb.us-east-1.amazonaws.com".to_owned(),
                    path: "/".to_owned(),
                    query: None,
                    headers,
                    body,
                }
            }
            _ => Req {
                service: "ec2",
                method: "GET",
                host: "ec2.us-east-1.amazonaws.com".to_owned(),
                path: (*["/", "/a/../", "/./"].choose(rng).expect("p")).to_owned(),
                query: query(
                    rng,
                    &[("Action", "DescribeInstances"), ("Version", "2016-11-15")],
                ),
                headers: meta(rng),
                body: Vec::new(),
            },
        }
    }

    fn settings(service: &str, sha_header: bool) -> SigningSettings {
        let mut s = SigningSettings::default();
        if service == "s3" {
            s.percent_encoding_mode = PercentEncodingMode::Single;
            s.uri_path_normalization_mode = UriPathNormalizationMode::Disabled;
        }
        if sha_header {
            s.payload_checksum_kind = PayloadChecksumKind::XAmzSha256;
        }
        s
    }

    /// Signs with `aws-sigv4`; returns `(signature, headers to add)`.
    fn aws_sign(
        creds: Credentials,
        req_service: &str,
        method: &str,
        uri: &str,
        headers: &[(String, String)],
        payload: &str,
        sha_header: bool,
    ) -> (String, Vec<(String, String)>) {
        let identity: Identity = creds.into();
        let params = v4::SigningParams::builder()
            .identity(&identity)
            .region("us-east-1")
            .name(req_service)
            .time(UNIX_EPOCH + Duration::from_secs(NOW))
            .settings(settings(req_service, sha_header))
            .build()
            .expect("params")
            .into();
        let request = SignableRequest::new(
            method,
            uri,
            headers.iter().map(|(k, v)| (k.as_str(), v.as_str())),
            SignableBody::Precomputed(payload.to_owned()),
        )
        .expect("signable");
        let (instructions, signature) = sign(request, &params).expect("sign").into_parts();
        let (added, _query) = instructions.into_parts();
        (
            signature,
            added
                .iter()
                .map(|h| (h.name().to_owned(), h.value().to_owned()))
                .collect(),
        )
    }

    pub fn run() {
        let seed = std::env::var("HYP_DIFF_SEED")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or_else(rand::random::<u64>);
        let cases: usize = std::env::var("HYP_DIFF_CASES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(300);
        eprintln!("[sigv4] HYP_DIFF_SEED={seed}");
        let mut rng = StdRng::seed_from_u64(seed);

        let vault = InMemoryVault::new();
        vault
            .set(
                "HYP_GHOST_AWS",
                SecretValue::new(format!("{REAL_AKID}:{REAL_SECRET}:{REAL_TOKEN}")),
            )
            .expect("vault");
        let broker = AwsBroker::new(AwsConfig::default(), &vault)
            .expect("broker")
            .with_clock(now);
        let ghost = broker.ghost_credentials();
        let mut verified = 0;
        for case in 0..cases {
            let r = random_req(&mut rng);
            let uri_text = format!(
                "https://{}{}{}",
                r.host,
                r.path,
                r.query
                    .as_deref()
                    .map(|q| format!("?{q}"))
                    .unwrap_or_default()
            );
            let sha = r
                .headers
                .iter()
                .find(|(k, _)| k == "x-amz-content-sha256")
                .map(|(_, v)| v.clone());
            let payload = sha.clone().unwrap_or_else(|| sha256_hex(&r.body));
            let mut sign_headers = vec![("host".to_owned(), r.host.clone())];
            sign_headers.extend(
                r.headers
                    .iter()
                    .filter(|(k, _)| k != "x-amz-content-sha256")
                    .cloned(),
            );
            let ghost_creds = Credentials::new(
                ghost.access_key_id.clone(),
                ghost.secret_access_key.expose().to_owned(),
                None,
                None,
                "ghost",
            );
            let (_, added) = aws_sign(
                ghost_creds,
                r.service,
                r.method,
                &uri_text,
                &sign_headers,
                &payload,
                sha.is_some(),
            );
            let uri: Uri = uri_text.parse().expect("uri");
            let mut headers = HeaderMap::new();
            for (k, v) in sign_headers.iter().chain(added.iter()) {
                headers.append(
                    HeaderName::from_bytes(k.as_bytes()).expect("name"),
                    HeaderValue::from_str(v).expect("value"),
                );
            }
            let shown = format!("{} {uri_text} {:?}", r.method, r.headers);

            // 1. aws-sigv4's ghost signature verifies in the broker.
            let inspection = broker.inspect(r.method, &r.host, &uri, &headers, &r.body, &[]);
            let req = match inspection {
                AwsInspection::Brokered(req) => req,
                AwsInspection::Reject { rule_id, message } => {
                    panic!("case {case}: rejected ({rule_id}: {message}): {shown}")
                }
                AwsInspection::NotBrokered => panic!("case {case}: not brokered: {shown}"),
            };
            verified += 1;

            // 2. Hyperion's real re-signature equals aws-sigv4's for the same final request.
            let mut out_uri = uri.clone();
            let mut out_headers = headers.clone();
            broker
                .resign(
                    &req,
                    &vault,
                    r.method,
                    &mut out_uri,
                    &mut out_headers,
                    &r.body,
                )
                .expect("resign");
            let auth = out_headers
                .get(http::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .expect("authorization");
            let ours = parse_sigv4_authorization(auth).expect("parse ours");
            let date = out_headers
                .get("x-amz-date")
                .and_then(|v| v.to_str().ok())
                .expect("x-amz-date");
            assert_eq!(date, "20150830T123600Z");
            let final_sha = out_headers
                .get("x-amz-content-sha256")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let final_payload = final_sha.clone().unwrap_or_else(|| sha256_hex(&r.body));
            let signed: Vec<(String, String)> = ours
                .signed_headers
                .iter()
                .filter(|h| {
                    !matches!(
                        h.as_str(),
                        "x-amz-date" | "x-amz-security-token" | "x-amz-content-sha256"
                    )
                })
                .flat_map(|h| {
                    out_headers
                        .get_all(h.as_str())
                        .iter()
                        .map(|v| (h.clone(), v.to_str().expect("ascii").to_owned()))
                        .collect::<Vec<_>>()
                })
                .collect();
            let real = Credentials::new(
                REAL_AKID,
                REAL_SECRET,
                Some(REAL_TOKEN.to_owned()),
                None,
                "real",
            );
            let (theirs, theirs_added) = aws_sign(
                real,
                r.service,
                r.method,
                &out_uri.to_string(),
                &signed,
                &final_payload,
                final_sha.is_some(),
            );
            assert_eq!(
                ours.signature, theirs,
                "case {case}: re-signature differs from aws-sigv4: {shown}"
            );
            let theirs_auth = theirs_added
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                .map(|(_, v)| v.clone())
                .expect("aws-sigv4 authorization");
            let theirs_parsed = parse_sigv4_authorization(&theirs_auth).expect("parse theirs");
            assert_eq!(
                ours.signed_headers, theirs_parsed.signed_headers,
                "case {case}"
            );
            assert_eq!(ours.scope, theirs_parsed.scope, "case {case}");
        }
        eprintln!("[sigv4] agree={verified}");
    }
}

#[test]
#[ignore = "differential: needs --features differential-sigv4 (cargo test -- --ignored)"]
fn broker_signatures_match_aws_sigv4() {
    #[cfg(feature = "differential-sigv4")]
    oracle::run();
    #[cfg(not(feature = "differential-sigv4"))]
    eprintln!("[sigv4] SKIPPED: built without --features differential-sigv4 (aws-sigv4 oracle)");
}
