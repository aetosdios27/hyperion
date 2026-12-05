//! v0.4 AWS credential broker for the MITM path.
//!
//! The child holds only a ghost access key id and a random per-run ghost secret. For each
//! request to an AWS endpoint signed with the ghost key, the broker:
//!
//! 1. verifies the SigV4 signature against the ghost secret (only the legitimate child can
//!    use the broker; anything else is rejected and audited),
//! 2. classifies the service/action and applies the `[aws]` policy,
//! 3. after Freeze-and-Escalate and Ghost substitution, strips the ghost auth and re-signs the
//!    final request with the real credentials from the vault (adding `X-Amz-Security-Token`
//!    when a session token exists), timestamped at forwarding time.
//!
//! Denied outright: presigned URLs carrying the ghost key, signed `aws-chunked` streaming
//! payloads (their per-chunk signatures chain off the ghost seed signature and cannot be
//! forwarded), non-`AWS4-HMAC-SHA256` schemes, and credential-returning actions such as STS
//! `AssumeRole`/`GetSessionToken`.

use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::header::{self, HeaderName, HeaderValue};
use http::{HeaderMap, Response, Uri};
use http_body_util::BodyExt;
use hudsucker::Body;
use hyperion_core::aws_sigv4::{
    AwsSigError, CanonicalInput, CredentialScope, STREAMING_PAYLOAD_PREFIX,
    STREAMING_UNSIGNED_PAYLOAD_TRAILER, UNSIGNED_PAYLOAD, UriEncodingMode, build_authorization,
    canonical_request, check_request_time, compute_signature, format_amz_date,
    is_aws_authorization, parse_sigv4_authorization, percent_decode_strict, sha256_hex,
    signatures_equal,
};
use hyperion_core::{
    AwsConfig, AwsOperation, AwsVerdict, InjectedSecret, SecretValue, SecretVault,
    classify_aws_request, generate_ghost_secret_access_key, ghost_access_key_id_for, is_aws_host,
    is_aws_service_endpoint, normalize_host, parse_aws_credentials,
};
use thiserror::Error;
use zeroize::Zeroizing;

/// Audit rule id for requests the broker itself rejects (verification, framing, foreign keys).
pub const AWS_BROKER_RULE_ID: &str = "aws-broker";
/// Audit rule id when the child's signature does not verify against the ghost secret.
pub const AWS_SIGNATURE_MISMATCH_RULE_ID: &str = "aws-ghost-signature-mismatch";
/// Audit rule id for denied signed streaming (`aws-chunked`) payloads.
pub const AWS_STREAMING_RULE_ID: &str = "aws-streaming-payload";

const X_AMZ_DATE: &str = "x-amz-date";
const X_AMZ_CONTENT_SHA256: &str = "x-amz-content-sha256";
const X_AMZ_SECURITY_TOKEN: &str = "x-amz-security-token";

#[derive(Debug, Error)]
pub enum AwsBrokerError {
    #[error("AWS credentials '{placeholder}' are not in the vault")]
    MissingCredentials { placeholder: String },
    #[error("AWS credentials '{placeholder}' are invalid: {source}")]
    InvalidCredentials {
        placeholder: String,
        #[source]
        source: AwsSigError,
    },
    #[error("invalid [aws] configuration: {0}")]
    InvalidConfig(String),
    #[error("the real AWS access key id collides with the ghost access key id")]
    GhostCollision,
    #[error("AWS re-signing failed: {0}")]
    Resign(String),
}

/// Ghost credentials handed to the child for one run.
pub struct AwsGhostCredentials {
    pub access_key_id: String,
    pub secret_access_key: SecretValue,
}

/// How the payload hash is produced when re-signing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PayloadMode {
    /// SHA-256 of the (final) body.
    Hashed,
    /// A literal sentinel (`UNSIGNED-PAYLOAD`, `STREAMING-UNSIGNED-PAYLOAD-TRAILER`), kept as is.
    Literal(String),
}

/// A request that verified against the ghost secret and is to be re-signed.
#[derive(Debug, Clone)]
pub struct BrokeredAwsRequest {
    pub scope: CredentialScope,
    pub signed_headers: Vec<String>,
    pub uri_mode: UriEncodingMode,
    pub payload: PayloadMode,
    pub operation: AwsOperation,
    pub verdict: AwsVerdict,
}

/// What the broker decided for one request.
#[derive(Debug)]
pub enum AwsInspection {
    /// Not an AWS-signed request the broker handles; the regular pipeline applies.
    NotBrokered,
    /// Fail closed: deny and audit.
    Reject { rule_id: String, message: String },
    /// Verified ghost-signed request; re-sign after policy.
    Brokered(Box<BrokeredAwsRequest>),
}

fn reject(rule_id: &str, message: impl Into<String>) -> AwsInspection {
    AwsInspection::Reject {
        rule_id: rule_id.to_owned(),
        message: message.into(),
    }
}

fn system_now_secs() -> u64 {
    // A clock before the epoch yields 0, which fails the skew check: fail closed.
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub struct AwsBroker {
    config: AwsConfig,
    ghost_access_key_id: String,
    ghost_secret: Zeroizing<String>,
    extra_hosts: Vec<String>,
    clock: fn() -> u64,
}

impl std::fmt::Debug for AwsBroker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AwsBroker")
            .field("placeholder", &self.config.credentials)
            .field("ghost_access_key_id", &self.ghost_access_key_id)
            .finish_non_exhaustive()
    }
}

impl AwsBroker {
    /// Builds a broker with a fresh random ghost secret. Fails closed if the real credentials
    /// are missing or malformed, or if the configuration is invalid.
    pub fn new(config: AwsConfig, vault: &dyn SecretVault) -> Result<Self, AwsBrokerError> {
        config.validate().map_err(AwsBrokerError::InvalidConfig)?;
        let ghost_access_key_id = ghost_access_key_id_for(&config.credentials);
        let creds = load_real_credentials(&config.credentials, vault)?;
        if creds.access_key_id.expose() == ghost_access_key_id {
            return Err(AwsBrokerError::GhostCollision);
        }
        let extra_hosts = config
            .extra_hosts
            .iter()
            .map(|h| normalize_host(h))
            .collect();
        Ok(Self {
            config,
            ghost_access_key_id,
            ghost_secret: generate_ghost_secret_access_key(),
            extra_hosts,
            clock: system_now_secs,
        })
    }

    /// Test hook: overrides the clock (unix seconds).
    pub fn with_clock(mut self, clock: fn() -> u64) -> Self {
        self.clock = clock;
        self
    }

    pub fn placeholder(&self) -> &str {
        &self.config.credentials
    }

    pub fn config(&self) -> &AwsConfig {
        &self.config
    }

    /// The ghost credentials to put in the child's environment.
    pub fn ghost_credentials(&self) -> AwsGhostCredentials {
        AwsGhostCredentials {
            access_key_id: self.ghost_access_key_id.clone(),
            secret_access_key: SecretValue::new(self.ghost_secret.as_str()),
        }
    }

    /// `true` for every host the broker must see in clear (MITM, never TLS-splice): any
    /// `*.amazonaws.com` / `*.amazonaws.com.cn` / `*.api.aws` host and `[aws] extra_hosts`.
    pub fn must_intercept(&self, host: &str) -> bool {
        is_aws_host(host) || self.is_trusted_extra_host(host)
    }

    fn is_trusted_extra_host(&self, host: &str) -> bool {
        let h = normalize_host(host);
        self.extra_hosts.contains(&h)
    }

    fn foreign(&self, what: &str) -> AwsInspection {
        if self.config.allow_foreign_credentials {
            AwsInspection::NotBrokered
        } else {
            reject(
                AWS_BROKER_RULE_ID,
                format!(
                    "{what} is not the run's ghost AWS key; foreign AWS credentials are blocked \
                     (set [aws] allow_foreign_credentials = true to allow)"
                ),
            )
        }
    }

    /// Inspects a buffered request before policy evaluation.
    pub fn inspect(
        &self,
        method: &str,
        host: &str,
        uri: &Uri,
        headers: &HeaderMap,
        body: &[u8],
        placeholders: &[String],
    ) -> AwsInspection {
        // The vault entry holds composite real credentials; its placeholder must never be
        // substituted into a request anywhere.
        if placeholders.iter().any(|p| p == self.placeholder()) {
            return reject(
                AWS_BROKER_RULE_ID,
                "the AWS credential placeholder may not be sent in a request",
            );
        }

        // 1. Validate every auth input before choosing a path. Off AWS endpoints (and
        //    `[aws] extra_hosts`) only requests carrying recognisable AWS auth are validated.
        let query = uri.query();
        let trusted_extra = self.is_trusted_extra_host(host);
        let aws_like = is_aws_host(host) || trusted_extra;
        if !aws_like && !carries_aws_auth(headers, query) {
            return AwsInspection::NotBrokered;
        }
        let auth = match collect_auth_inputs(headers, query) {
            Ok(a) => a,
            Err(msg) => return reject(AWS_BROKER_RULE_ID, msg),
        };
        let header_auth = auth.header.as_deref().filter(|v| is_aws_authorization(v));
        let query_auth = auth.presign_credential.is_some() || auth.sigv2_key.is_some();
        if header_auth.is_none() && !query_auth {
            return AwsInspection::NotBrokered;
        }
        if header_auth.is_some() && query_auth {
            return reject(AWS_BROKER_RULE_ID, "mixed header and query-string AWS auth");
        }
        let ghost = self.ghost_access_key_id.as_str();
        let mentions_ghost = header_auth.is_some_and(|v| v.contains(ghost))
            || auth
                .presign_credential
                .as_deref()
                .is_some_and(|c| c.contains(ghost))
            || auth.sigv2_key.as_deref().is_some_and(|k| k.contains(ghost));

        // 2. Query-string auth (presigned URLs) is never brokered.
        if query_auth {
            if mentions_ghost {
                return reject(
                    AWS_BROKER_RULE_ID,
                    "presigned / query-string AWS auth with the ghost key is not brokered; use header signing",
                );
            }
            if auth.sigv2_key.is_some() && aws_like {
                return reject(
                    AWS_BROKER_RULE_ID,
                    "SigV2 query-string auth is not supported",
                );
            }
            return if aws_like {
                self.foreign("the presigned URL's AWS access key id")
            } else {
                AwsInspection::NotBrokered
            };
        }
        let Some(auth_value) = header_auth else {
            return AwsInspection::NotBrokered;
        };

        // 3. Ghost auth is only honoured on recognised AWS service endpoints over HTTPS, or on
        //    explicitly trusted `[aws] extra_hosts` (which may be plain HTTP, e.g. LocalStack).
        let https = uri.scheme_str() == Some("https");
        let endpoint_ok = trusted_extra || (https && is_aws_service_endpoint(host));
        if mentions_ghost && !endpoint_ok {
            return reject(
                AWS_BROKER_RULE_ID,
                "ghost AWS credentials are only brokered to AWS service endpoints over HTTPS",
            );
        }
        let parsed = match parse_sigv4_authorization(auth_value) {
            Ok(p) => p,
            Err(err) if mentions_ghost => {
                return reject(
                    AWS_BROKER_RULE_ID,
                    format!("ghost-keyed request rejected: {err}"),
                );
            }
            Err(_) if aws_like => return self.foreign("the request's AWS signature"),
            Err(_) => return AwsInspection::NotBrokered,
        };
        if parsed.scope.access_key_id != ghost {
            return if aws_like {
                self.foreign("the request's AWS access key id")
            } else {
                AwsInspection::NotBrokered
            };
        }

        // 4. Bind the signed host to the authority actually dialed.
        if let Err(msg) = check_host_binding(headers, uri) {
            return reject(AWS_BROKER_RULE_ID, msg);
        }
        // 5. Every operation-selecting or AWS header present must be signed.
        for name in headers.keys() {
            let n = name.as_str();
            let must_sign = n == "content-type" || n == "x-amz-target" || n.starts_with("x-amz-");
            // S3 binds x-amz-content-sha256 through the canonical payload hash line (and it
            // is checked against the body below), so it need not be listed in SignedHeaders.
            if n == X_AMZ_CONTENT_SHA256
                && UriEncodingMode::for_service(&parsed.scope.service) == UriEncodingMode::S3
            {
                continue;
            }
            if must_sign && !parsed.signed_headers.iter().any(|h| h == n) {
                return reject(
                    AWS_BROKER_RULE_ID,
                    format!("header '{n}' is present but not covered by the SigV4 signature"),
                );
            }
        }

        // 6. Payload: the body must be bound by the signature, except S3 unsigned payloads
        //    over HTTPS.
        let content_sha = match single_header(headers, X_AMZ_CONTENT_SHA256) {
            Ok(v) => v,
            Err(msg) => return reject(AWS_BROKER_RULE_ID, msg),
        };
        let aws_chunked = headers.get_all(header::CONTENT_ENCODING).iter().any(|v| {
            v.to_str()
                .map_or(true, |s| s.to_ascii_lowercase().contains("aws-chunked"))
        });
        let s3_https =
            https && UriEncodingMode::for_service(&parsed.scope.service) == UriEncodingMode::S3;
        let payload = match content_sha.as_deref() {
            Some(v)
                if v.starts_with(STREAMING_PAYLOAD_PREFIX)
                    && v != STREAMING_UNSIGNED_PAYLOAD_TRAILER =>
            {
                return reject(
                    AWS_STREAMING_RULE_ID,
                    "signed aws-chunked streaming payloads cannot be re-signed by the AWS broker; \
                     ghost-signed chunks are never forwarded (use HTTPS endpoints, where SDKs send \
                     UNSIGNED-PAYLOAD or unsigned trailers)",
                );
            }
            Some(v) if v == STREAMING_UNSIGNED_PAYLOAD_TRAILER || v == UNSIGNED_PAYLOAD => {
                if !s3_https {
                    return reject(
                        AWS_BROKER_RULE_ID,
                        "unsigned payloads are only brokered for S3 over HTTPS",
                    );
                }
                PayloadMode::Literal(v.to_owned())
            }
            _ if aws_chunked => {
                return reject(
                    AWS_STREAMING_RULE_ID,
                    "aws-chunked body without an unsigned-trailer payload hash",
                );
            }
            Some(v) => {
                let is_hex = v.len() == 64
                    && v.bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
                if !is_hex {
                    return reject(AWS_BROKER_RULE_ID, "malformed x-amz-content-sha256");
                }
                if !signatures_equal(v, &sha256_hex(body)) {
                    return reject(
                        AWS_BROKER_RULE_ID,
                        "x-amz-content-sha256 does not match the request body",
                    );
                }
                PayloadMode::Hashed
            }
            // No header: the canonical request carries SHA-256(body) computed here, so the
            // signature still binds the exact body.
            None => PayloadMode::Hashed,
        };

        let amz_date = match single_header(headers, X_AMZ_DATE) {
            Ok(Some(d)) => d,
            Ok(None) => return reject(AWS_BROKER_RULE_ID, "SigV4 request without x-amz-date"),
            Err(msg) => return reject(AWS_BROKER_RULE_ID, msg),
        };
        if let Err(err) = check_request_time(&amz_date, &parsed.scope, (self.clock)()) {
            return reject(AWS_BROKER_RULE_ID, err.to_string());
        }

        let header_vec = match signing_headers(headers, uri) {
            Ok(v) => v,
            Err(msg) => return reject(AWS_BROKER_RULE_ID, msg),
        };
        let uri_mode = UriEncodingMode::for_service(&parsed.scope.service);
        let payload_hash = match &payload {
            PayloadMode::Hashed => content_sha.clone().unwrap_or_else(|| sha256_hex(body)),
            PayloadMode::Literal(lit) => lit.clone(),
        };
        let canonical = match canonical_request(&CanonicalInput {
            method,
            path: uri.path(),
            query,
            headers: &header_vec,
            signed_headers: &parsed.signed_headers,
            payload_hash: &payload_hash,
            uri_mode,
        }) {
            Ok(c) => c,
            Err(err) => return reject(AWS_BROKER_RULE_ID, err.to_string()),
        };
        let expected = compute_signature(&self.ghost_secret, &amz_date, &parsed.scope, &canonical);
        if !signatures_equal(&expected, &parsed.signature) {
            return reject(
                AWS_SIGNATURE_MISMATCH_RULE_ID,
                "AWS request was not signed with this run's ghost secret",
            );
        }

        let operation = match classify_aws_request(
            &parsed.scope.service,
            host,
            method,
            uri.path(),
            query,
            &header_vec,
            body,
        ) {
            Ok(op) => op,
            Err(msg) => {
                return reject(
                    AWS_BROKER_RULE_ID,
                    format!("ambiguous AWS operation: {msg}"),
                );
            }
        };
        let verdict = self.config.evaluate(&operation);
        if let AwsVerdict::Deny { rule_id, reason } = verdict {
            return reject(&rule_id, reason);
        }
        AwsInspection::Brokered(Box::new(BrokeredAwsRequest {
            scope: parsed.scope,
            signed_headers: parsed.signed_headers,
            uri_mode,
            payload,
            operation,
            verdict,
        }))
    }

    /// Strips the ghost auth from the final outbound headers and re-signs with the real
    /// credentials. Returns the real values for response scrubbing.
    pub fn resign(
        &self,
        req: &BrokeredAwsRequest,
        vault: &dyn SecretVault,
        method: &str,
        uri: &mut Uri,
        headers: &mut HeaderMap,
        body: &[u8],
    ) -> Result<Vec<InjectedSecret>, AwsBrokerError> {
        let creds = load_real_credentials(self.placeholder(), vault)?;
        if creds.access_key_id.expose() == self.ghost_access_key_id {
            return Err(AwsBrokerError::GhostCollision);
        }
        let resign_err = |m: &str| AwsBrokerError::Resign(m.to_owned());

        headers.remove(header::AUTHORIZATION);
        headers.remove(X_AMZ_SECURITY_TOKEN);
        headers.remove(X_AMZ_DATE);
        // Sign over exactly the authority sent upstream: drop a default port from the URI
        // (which becomes HTTP/2 `:authority`) and set `Host` to the same value.
        let authority = canonical_authority(uri).ok_or_else(|| resign_err("authority"))?;
        if uri.authority().map(http::uri::Authority::as_str) != Some(authority.as_str()) {
            let mut parts = uri.clone().into_parts();
            parts.authority = Some(authority.parse().map_err(|_| resign_err("authority"))?);
            *uri = Uri::from_parts(parts).map_err(|_| resign_err("authority"))?;
        }
        headers.remove(header::HOST);
        headers.insert(
            header::HOST,
            HeaderValue::from_str(&authority).map_err(|_| resign_err("host"))?,
        );
        // Responses are scrubbed for the real key id/token, which needs an identity body.
        headers.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("identity"),
        );

        let amz_date = format_amz_date((self.clock)());
        let date = amz_date.get(0..8).ok_or_else(|| resign_err("bad clock"))?;
        let scope = CredentialScope {
            access_key_id: creds.access_key_id.expose().to_owned(),
            date: date.to_owned(),
            region: req.scope.region.clone(),
            service: req.scope.service.clone(),
        };
        let payload_hash = match &req.payload {
            PayloadMode::Hashed => sha256_hex(body),
            PayloadMode::Literal(lit) => lit.clone(),
        };
        if headers.contains_key(X_AMZ_CONTENT_SHA256) {
            let v = HeaderValue::from_str(&payload_hash).map_err(|_| resign_err("payload hash"))?;
            headers.insert(HeaderName::from_static(X_AMZ_CONTENT_SHA256), v);
        }
        let date_val = HeaderValue::from_str(&amz_date).map_err(|_| resign_err("x-amz-date"))?;
        headers.insert(HeaderName::from_static(X_AMZ_DATE), date_val);
        if let Some(token) = &creds.session_token {
            let mut v = HeaderValue::from_str(token.expose())
                .map_err(|_| resign_err("session token is not a valid header value"))?;
            v.set_sensitive(true);
            headers.insert(HeaderName::from_static(X_AMZ_SECURITY_TOKEN), v);
        }

        let mut signed: Vec<String> = req
            .signed_headers
            .iter()
            .filter(|h| h.as_str() == "host" || headers.contains_key(h.as_str()))
            .cloned()
            .collect();
        signed.push("host".to_owned());
        signed.push(X_AMZ_DATE.to_owned());
        if headers.contains_key(X_AMZ_CONTENT_SHA256) {
            signed.push(X_AMZ_CONTENT_SHA256.to_owned());
        }
        if creds.session_token.is_some() {
            signed.push(X_AMZ_SECURITY_TOKEN.to_owned());
        }
        signed.sort();
        signed.dedup();

        let header_vec =
            signing_headers(headers, uri).map_err(|m| AwsBrokerError::Resign(m.to_owned()))?;
        let canonical = canonical_request(&CanonicalInput {
            method,
            path: uri.path(),
            query: uri.query(),
            headers: &header_vec,
            signed_headers: &signed,
            payload_hash: &payload_hash,
            uri_mode: req.uri_mode,
        })
        .map_err(|e| AwsBrokerError::Resign(e.to_string()))?;
        let signature = compute_signature(
            creds.secret_access_key.expose(),
            &amz_date,
            &scope,
            &canonical,
        );
        let mut auth = HeaderValue::from_str(&build_authorization(&scope, &signed, &signature))
            .map_err(|_| resign_err("authorization header"))?;
        auth.set_sensitive(true);
        headers.insert(header::AUTHORIZATION, auth);

        let placeholder = self.placeholder().to_owned();
        let mut injected = vec![
            InjectedSecret {
                placeholder: placeholder.clone(),
                secret: SecretValue::new(creds.access_key_id.expose()),
            },
            InjectedSecret {
                placeholder: placeholder.clone(),
                secret: SecretValue::new(creds.secret_access_key.expose()),
            },
            // The outgoing real signature: scrubbed and withheld from error bodies.
            InjectedSecret {
                placeholder: placeholder.clone(),
                secret: SecretValue::new(signature.as_str()),
            },
        ];
        if let Some(token) = creds.session_token {
            injected.push(InjectedSecret {
                placeholder,
                secret: token,
            });
        }
        Ok(injected)
    }
}

/// Markers of AWS signature diagnostics (which echo canonical requests, string-to-sign and
/// signatures computed with the REAL credentials).
const SIGNATURE_DIAGNOSTIC_MARKERS: &[&str] = &[
    "StringToSign",
    "CanonicalRequest",
    "SignatureProvided",
    "Canonical String",
    "String-to-Sign",
];

fn contains_signature_diagnostics(body: &[u8], secrets: &[&str]) -> bool {
    let text = String::from_utf8_lossy(body).to_ascii_lowercase();
    SIGNATURE_DIAGNOSTIC_MARKERS
        .iter()
        .any(|m| text.contains(&m.to_ascii_lowercase()))
        || secrets
            .iter()
            .any(|s| !s.is_empty() && text.contains(&s.to_ascii_lowercase()))
}

fn valid_error_code(code: &str) -> bool {
    (1..=64).contains(&code.len())
        && code
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Extracts the AWS error `Code` (XML `<Code>`, JSON `__type`/`code`/`Code`).
fn extract_error_code(body: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(body);
    if let Some(start) = text.find("<Code>") {
        let rest = &text[start + "<Code>".len()..];
        let code = rest.split("</Code>").next()?.trim();
        return valid_error_code(code).then(|| code.to_owned());
    }
    let json: serde_json::Value = serde_json::from_slice(body).ok()?;
    let raw = ["__type", "code", "Code"]
        .iter()
        .find_map(|k| json.get(*k).and_then(serde_json::Value::as_str))?;
    let code = raw.rsplit('#').next()?.split(':').next()?.trim();
    valid_error_code(code).then(|| code.to_owned())
}

/// For a brokered request's non-2xx response: when the body carries AWS signature
/// diagnostics (or cannot be inspected), replace it with a fixed body that keeps only the
/// status and the error `Code`.
/// `secrets` are the real values used to re-sign (key id, token, outgoing signature): a body
/// echoing any of them (case-insensitively) is replaced too.
pub async fn sanitize_aws_error_response(
    res: Response<Body>,
    max_bytes: usize,
    secrets: &[&str],
) -> Response<Body> {
    let (mut parts, body) = res.into_parts();
    let encoded = parts
        .headers
        .get_all(header::CONTENT_ENCODING)
        .iter()
        .any(|v| {
            v.to_str()
                .map_or(true, |s| !s.trim().eq_ignore_ascii_case("identity"))
        });
    let collected = http_body_util::Limited::new(body, max_bytes)
        .collect()
        .await
        .map(|c| c.to_bytes())
        .ok();
    let replace = match &collected {
        None => true,
        Some(b) => encoded || contains_signature_diagnostics(b, secrets),
    };
    let out: Bytes = match (&collected, replace) {
        (Some(b), false) => b.clone(),
        _ => {
            let code = collected
                .as_deref()
                .filter(|_| !encoded)
                .and_then(extract_error_code)
                .unwrap_or_else(|| "UnknownError".to_owned());
            let is_json = parts
                .headers
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|ct| ct.contains("json"));
            let msg = "AWS rejected the request; signature diagnostics withheld by Hyperion";
            let body = if is_json {
                serde_json::json!({ "__type": code, "message": msg }).to_string()
            } else {
                format!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Error><Code>{code}</Code><Message>{msg}</Message></Error>"
                )
            };
            if !is_json {
                parts.headers.insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/xml"),
                );
            }
            Bytes::from(body)
        }
    };
    parts.headers.remove(header::CONTENT_ENCODING);
    parts.headers.remove(header::TRANSFER_ENCODING);
    parts
        .headers
        .insert(header::CONTENT_LENGTH, HeaderValue::from(out.len()));
    Response::from_parts(parts, Body::from(out))
}

fn load_real_credentials(
    placeholder: &str,
    vault: &dyn SecretVault,
) -> Result<hyperion_core::AwsCredentials, AwsBrokerError> {
    let raw = vault
        .get(placeholder)
        .map_err(|_| AwsBrokerError::MissingCredentials {
            placeholder: placeholder.to_owned(),
        })?;
    parse_aws_credentials(raw.expose()).map_err(|source| AwsBrokerError::InvalidCredentials {
        placeholder: placeholder.to_owned(),
        source,
    })
}

/// Every AWS auth input of a request, validated before the broker chooses a path.
struct AuthInputs {
    /// The single `Authorization` header, if any.
    header: Option<String>,
    /// Decoded `X-Amz-Credential` (or empty when only `X-Amz-Signature` is present).
    presign_credential: Option<String>,
    /// Decoded SigV2 `AWSAccessKeyId`.
    sigv2_key: Option<String>,
}

fn decode_component(raw: &str) -> Result<String, &'static str> {
    percent_decode_strict(raw, "query")
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .ok_or("invalid percent-encoding in query auth parameters")
}

/// Cheap, lenient check for recognisable AWS auth: an AWS Authorization header, or an `X-Amz-Algorithm` / `X-Amz-Credential` / `X-Amz-Signature` /
/// `AWSAccessKeyId` query parameter. Malformed input is never an error here.
fn carries_aws_auth(headers: &HeaderMap, query: Option<&str>) -> bool {
    // Same recogniser as the validator (SigV4, SigV4a and SigV2 `AWS ` headers).
    let header = headers
        .get_all(header::AUTHORIZATION)
        .iter()
        .any(|v| is_aws_authorization(&String::from_utf8_lossy(v.as_bytes())));
    header
        || query.unwrap_or("").split('&').any(|pair| {
            let k = pair.split_once('=').map_or(pair, |(k, _)| k);
            let key = percent_decode_strict(k, "query")
                .map(|d| String::from_utf8_lossy(&d).into_owned())
                .unwrap_or_else(|_| k.to_owned())
                .to_ascii_lowercase();
            matches!(
                key.as_str(),
                "x-amz-algorithm" | "x-amz-credential" | "x-amz-signature" | "awsaccesskeyid"
            )
        })
}

fn collect_auth_inputs(
    headers: &HeaderMap,
    query: Option<&str>,
) -> Result<AuthInputs, &'static str> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let header = match (values.next(), values.next()) {
        (None, _) => None,
        (Some(_), Some(_)) => return Err("multiple Authorization headers"),
        (Some(v), None) => Some(
            v.to_str()
                .map_err(|_| "non-ASCII Authorization header")?
                .to_owned(),
        ),
    };
    let (mut credential, mut signature, mut sigv2_key, mut sigv2_sig) =
        (None, 0usize, None, 0usize);
    let mut seen_fields: Vec<String> = Vec::new();
    let mut algorithm = false;
    for pair in query.unwrap_or("").split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let key = decode_component(k)?.to_ascii_lowercase();
        let dup = || "duplicate AWS query auth parameters";
        match key.as_str() {
            "x-amz-credential" => {
                if credential.replace(decode_component(v)?).is_some() {
                    return Err(dup());
                }
            }
            "x-amz-signature" => {
                signature += 1;
                if signature > 1 {
                    return Err(dup());
                }
            }
            "awsaccesskeyid" => {
                if sigv2_key.replace(decode_component(v)?).is_some() {
                    return Err(dup());
                }
            }
            "signature" => {
                sigv2_sig += 1;
                if sigv2_sig > 1 {
                    return Err(dup());
                }
            }
            "x-amz-algorithm"
            | "x-amz-date"
            | "x-amz-security-token"
            | "x-amz-expires"
            | "x-amz-signedheaders"
            | "x-amz-content-sha256" => {
                if seen_fields.contains(&key) {
                    return Err(dup());
                }
                if key == "x-amz-algorithm" {
                    algorithm = true;
                }
                seen_fields.push(key);
            }
            _ => {}
        }
    }
    let presign_credential = match (credential, signature) {
        (Some(c), _) => Some(c),
        (None, 1) => Some(String::new()),
        (None, _) if algorithm => Some(String::new()),
        (None, _) => None,
    };
    Ok(AuthInputs {
        header,
        presign_credential,
        sigv2_key,
    })
}

/// `host[:port]` of `uri`, with the scheme's default port dropped.
fn canonical_authority(uri: &Uri) -> Option<String> {
    let authority = uri.authority()?;
    let default_port = match uri.scheme_str() {
        Some("http") => 80,
        Some("https") | None => 443,
        _ => return None,
    };
    Some(match authority.port_u16() {
        Some(p) if p != default_port => format!("{}:{p}", authority.host()),
        _ => authority.host().to_owned(),
    })
}

/// The `Host` header (when present) must name exactly the authority being dialed.
fn check_host_binding(headers: &HeaderMap, uri: &Uri) -> Result<(), &'static str> {
    let authority = uri
        .authority()
        .ok_or("AWS request without an absolute authority")?;
    let default_port = match uri.scheme_str() {
        Some("http") => 80,
        _ => 443,
    };
    let canon = |host: &str, port: Option<u16>| match port {
        Some(p) if p != default_port => format!("{}:{p}", host.to_ascii_lowercase()),
        _ => host.to_ascii_lowercase(),
    };
    let dialed = canon(authority.host(), authority.port_u16());
    let mut hosts = headers.get_all(header::HOST).iter();
    match (hosts.next(), hosts.next()) {
        (None, _) => Ok(()),
        (Some(_), Some(_)) => Err("multiple Host headers"),
        (Some(v), None) => {
            let v = v.to_str().map_err(|_| "non-ASCII Host header")?;
            let parsed: http::uri::Authority =
                v.trim().parse().map_err(|_| "malformed Host header")?;
            if canon(parsed.host(), parsed.port_u16()) == dialed {
                Ok(())
            } else {
                Err("Host header does not match the dialed authority")
            }
        }
    }
}

fn single_header(headers: &HeaderMap, name: &str) -> Result<Option<String>, &'static str> {
    let mut it = headers.get_all(name).iter();
    let Some(first) = it.next() else {
        return Ok(None);
    };
    if it.next().is_some() {
        return Err("duplicate x-amz-* header");
    }
    first
        .to_str()
        .map(|s| Some(s.trim().to_owned()))
        .map_err(|_| "non-ASCII x-amz-* header")
}

/// Header list for canonicalization, with `host` synthesized from the URI authority (default
/// port stripped) when the request carries no `Host` header (HTTP/2).
fn signing_headers(headers: &HeaderMap, uri: &Uri) -> Result<Vec<(String, String)>, &'static str> {
    let mut out = Vec::with_capacity(headers.len() + 1);
    for (name, value) in headers {
        let Ok(v) = value.to_str() else {
            // Non-UTF-8 values cannot be canonicalized; only matters if signed, but fail
            // closed regardless rather than guess.
            return Err("non-ASCII header value in AWS request");
        };
        out.push((name.as_str().to_owned(), v.to_owned()));
    }
    if !headers.contains_key(header::HOST) {
        let authority = uri.authority().ok_or("AWS request without Host")?;
        let default_port = match uri.scheme_str() {
            Some("http") => Some(80),
            Some("https") | None => Some(443),
            _ => None,
        };
        let host = match authority.port_u16() {
            Some(p) if Some(p) != default_port => format!("{}:{p}", authority.host()),
            _ => authority.host().to_owned(),
        };
        out.push(("host".to_owned(), host));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyperion_core::InMemoryVault;
    use hyperion_core::aws_sigv4::parse_sigv4_authorization;

    const REAL: &str = "AKIAREALREALREAL0001:realSecretKey/abc+def0123456789012345678:realToken==";
    const NOW: u64 = 1_440_938_160; // 20150830T123600Z

    fn now() -> u64 {
        NOW
    }

    fn broker() -> (AwsBroker, InMemoryVault) {
        let vault = InMemoryVault::new();
        vault
            .set("HYP_GHOST_AWS", SecretValue::new(REAL))
            .expect("set");
        let b = AwsBroker::new(AwsConfig::default(), &vault)
            .expect("broker")
            .with_clock(now);
        (b, vault)
    }

    /// Signs like an SDK would, with the given secret.
    fn sign(
        akid: &str,
        secret: &str,
        method: &str,
        uri: &Uri,
        headers: &mut HeaderMap,
        body: &[u8],
        service: &str,
    ) {
        headers.insert(X_AMZ_DATE, HeaderValue::from_static("20150830T123600Z"));
        let scope = CredentialScope {
            access_key_id: akid.to_owned(),
            date: "20150830".to_owned(),
            region: "us-east-1".to_owned(),
            service: service.to_owned(),
        };
        let mut signed: Vec<String> = headers.keys().map(|k| k.as_str().to_owned()).collect();
        signed.push("host".to_owned());
        signed.sort();
        signed.dedup();
        let hv = signing_headers(headers, uri).expect("headers");
        let payload = headers
            .get(X_AMZ_CONTENT_SHA256)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| sha256_hex(body));
        let canonical = canonical_request(&CanonicalInput {
            method,
            path: uri.path(),
            query: uri.query(),
            headers: &hv,
            signed_headers: &signed,
            payload_hash: &payload,
            uri_mode: UriEncodingMode::for_service(service),
        })
        .expect("canonical");
        let sig = compute_signature(secret, "20150830T123600Z", &scope, &canonical);
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&build_authorization(&scope, &signed, &sig)).expect("hv"),
        );
    }

    fn get_object(b: &AwsBroker, secret: &str) -> (Uri, HeaderMap) {
        let uri: Uri = "https://bucket.s3.amazonaws.com/key.txt"
            .parse()
            .expect("uri");
        let mut h = HeaderMap::new();
        h.insert(
            header::HOST,
            HeaderValue::from_static("bucket.s3.amazonaws.com"),
        );
        h.insert(
            X_AMZ_CONTENT_SHA256,
            HeaderValue::from_str(&sha256_hex(b"")).expect("hv"),
        );
        let akid = b.ghost_credentials().access_key_id;
        sign(&akid, secret, "GET", &uri, &mut h, b"", "s3");
        (uri, h)
    }

    #[test]
    fn ghost_signed_request_is_verified_and_resigned_with_real_credentials() {
        let (b, vault) = broker();
        let ghost = b.ghost_credentials();
        let (uri, mut h) = get_object(&b, ghost.secret_access_key.expose());
        let AwsInspection::Brokered(req) =
            b.inspect("GET", "bucket.s3.amazonaws.com", &uri, &h, b"", &[])
        else {
            panic!("expected brokered");
        };
        assert_eq!(req.operation.action.as_deref(), Some("GetObject"));
        assert_eq!(req.verdict, AwsVerdict::Defer);
        let injected = b
            .resign(&req, &vault, "GET", &mut uri.clone(), &mut h, b"")
            .expect("resign");
        assert_eq!(injected.len(), 4);
        let auth = h
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .expect("auth");
        let parsed = parse_sigv4_authorization(auth).expect("parse");
        assert_eq!(parsed.scope.access_key_id, "AKIAREALREALREAL0001");
        assert!(
            parsed
                .signed_headers
                .contains(&"x-amz-security-token".to_owned())
        );
        assert_eq!(
            h.get(X_AMZ_SECURITY_TOKEN).and_then(|v| v.to_str().ok()),
            Some("realToken==")
        );
        // The real signature verifies with the real secret.
        let hv = signing_headers(&h, &uri).expect("hv");
        let canonical = canonical_request(&CanonicalInput {
            method: "GET",
            path: uri.path(),
            query: uri.query(),
            headers: &hv,
            signed_headers: &parsed.signed_headers,
            payload_hash: &sha256_hex(b""),
            uri_mode: UriEncodingMode::S3,
        })
        .expect("canonical");
        let expected = compute_signature(
            "realSecretKey/abc+def0123456789012345678",
            h.get(X_AMZ_DATE)
                .and_then(|v| v.to_str().ok())
                .expect("date"),
            &parsed.scope,
            &canonical,
        );
        assert_eq!(expected, parsed.signature);
    }

    #[test]
    fn wrong_ghost_secret_is_rejected() {
        let (b, _vault) = broker();
        let (uri, h) = get_object(&b, "not-the-ghost-secret");
        match b.inspect("GET", "bucket.s3.amazonaws.com", &uri, &h, b"", &[]) {
            AwsInspection::Reject { rule_id, message } => {
                assert_eq!(rule_id, AWS_SIGNATURE_MISMATCH_RULE_ID);
                assert!(!message.contains("realSecret"));
            }
            other => panic!("expected reject, got {other:?}"),
        }
    }

    #[test]
    fn stale_or_tampered_requests_are_rejected() {
        let (b, _vault) = broker();
        let ghost = b.ghost_credentials();
        let (uri, h) = get_object(&b, ghost.secret_access_key.expose());
        let late = AwsBroker::new(AwsConfig::default(), &{
            let v = InMemoryVault::new();
            v.set("HYP_GHOST_AWS", SecretValue::new(REAL)).expect("set");
            v
        })
        .expect("b")
        .with_clock(|| NOW + 3600);
        // Different broker = different ghost secret, and clock skew too.
        assert!(matches!(
            late.inspect("GET", "bucket.s3.amazonaws.com", &uri, &h, b"", &[]),
            AwsInspection::Reject { .. }
        ));
        // Body does not match the signed hash.
        assert!(matches!(
            b.inspect("GET", "bucket.s3.amazonaws.com", &uri, &h, b"tampered", &[]),
            AwsInspection::Reject { .. }
        ));
        // Different path than signed.
        let other: Uri = "https://bucket.s3.amazonaws.com/other.txt"
            .parse()
            .expect("uri");
        assert!(matches!(
            b.inspect("GET", "bucket.s3.amazonaws.com", &other, &h, b"", &[]),
            AwsInspection::Reject { .. }
        ));
    }

    #[test]
    fn streaming_signed_payload_is_denied() {
        let (b, _vault) = broker();
        let ghost = b.ghost_credentials();
        let uri: Uri = "https://bucket.s3.amazonaws.com/big".parse().expect("uri");
        let mut h = HeaderMap::new();
        h.insert(
            header::HOST,
            HeaderValue::from_static("bucket.s3.amazonaws.com"),
        );
        h.insert(
            header::CONTENT_ENCODING,
            HeaderValue::from_static("aws-chunked"),
        );
        h.insert(
            X_AMZ_CONTENT_SHA256,
            HeaderValue::from_static("STREAMING-AWS4-HMAC-SHA256-PAYLOAD"),
        );
        sign(
            &ghost.access_key_id,
            ghost.secret_access_key.expose(),
            "PUT",
            &uri,
            &mut h,
            b"",
            "s3",
        );
        match b.inspect("PUT", "bucket.s3.amazonaws.com", &uri, &h, b"chunks", &[]) {
            AwsInspection::Reject { rule_id, .. } => assert_eq!(rule_id, AWS_STREAMING_RULE_ID),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn unsigned_trailer_payload_is_brokered_with_literal_hash() {
        let (b, vault) = broker();
        let ghost = b.ghost_credentials();
        let uri: Uri = "https://bucket.s3.amazonaws.com/obj".parse().expect("uri");
        let mut h = HeaderMap::new();
        h.insert(
            header::HOST,
            HeaderValue::from_static("bucket.s3.amazonaws.com"),
        );
        h.insert(
            header::CONTENT_ENCODING,
            HeaderValue::from_static("aws-chunked"),
        );
        h.insert(
            X_AMZ_CONTENT_SHA256,
            HeaderValue::from_static(STREAMING_UNSIGNED_PAYLOAD_TRAILER),
        );
        sign(
            &ghost.access_key_id,
            ghost.secret_access_key.expose(),
            "PUT",
            &uri,
            &mut h,
            b"",
            "s3",
        );
        let AwsInspection::Brokered(req) = b.inspect(
            "PUT",
            "bucket.s3.amazonaws.com",
            &uri,
            &h,
            b"5\r\nhello\r\n0\r\n",
            &[],
        ) else {
            panic!("expected brokered");
        };
        b.resign(
            &req,
            &vault,
            "PUT",
            &mut uri.clone(),
            &mut h,
            b"5\r\nhello\r\n0\r\n",
        )
        .expect("resign");
        assert_eq!(
            h.get(X_AMZ_CONTENT_SHA256).and_then(|v| v.to_str().ok()),
            Some(STREAMING_UNSIGNED_PAYLOAD_TRAILER)
        );
    }

    #[test]
    fn sts_credential_actions_are_denied_and_presign_is_denied() {
        let (b, _vault) = broker();
        let ghost = b.ghost_credentials();
        let uri: Uri = "https://sts.amazonaws.com/".parse().expect("uri");
        let body = b"Action=GetSessionToken&Version=2011-06-15";
        let mut h = HeaderMap::new();
        h.insert(header::HOST, HeaderValue::from_static("sts.amazonaws.com"));
        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded; charset=utf-8"),
        );
        sign(
            &ghost.access_key_id,
            ghost.secret_access_key.expose(),
            "POST",
            &uri,
            &mut h,
            body,
            "sts",
        );
        match b.inspect("POST", "sts.amazonaws.com", &uri, &h, body, &[]) {
            AwsInspection::Reject { rule_id, .. } => {
                assert_eq!(rule_id, "aws-credential-returning")
            }
            other => panic!("{other:?}"),
        }

        let presigned: Uri = format!(
            "https://bucket.s3.amazonaws.com/k?X-Amz-Credential={}%2F20150830%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Signature=abc",
            ghost.access_key_id
        )
        .parse()
        .expect("uri");
        assert!(matches!(
            b.inspect(
                "GET",
                "bucket.s3.amazonaws.com",
                &presigned,
                &HeaderMap::new(),
                b"",
                &[]
            ),
            AwsInspection::Reject { .. }
        ));
        let foreign_presigned: Uri =
            "https://bucket.s3.amazonaws.com/k?X-Amz-Credential=AKIAOTHER0000000000%2Fx&X-Amz-Signature=abc"
                .parse()
                .expect("uri");
        assert!(matches!(
            b.inspect(
                "GET",
                "bucket.s3.amazonaws.com",
                &foreign_presigned,
                &HeaderMap::new(),
                b"",
                &[]
            ),
            AwsInspection::Reject { .. }
        ));
    }

    fn rejected(i: &AwsInspection) -> bool {
        matches!(i, AwsInspection::Reject { .. })
    }

    #[test]
    fn duplicate_presign_auth_fields_are_rejected() {
        let (b, _vault) = broker();
        let host = "bucket.s3.amazonaws.com";
        for field in [
            "X-Amz-Date=20150830T123600Z",
            "X-Amz-Security-Token=t",
            "X-Amz-Expires=60",
            "X-Amz-SignedHeaders=host",
            "X-Amz-Algorithm=AWS4-HMAC-SHA256",
        ] {
            let q = format!(
                "X-Amz-Credential=AKIAOTHER0000000000%2Fx&X-Amz-Signature=a&{field}&{field}"
            );
            let uri: Uri = format!("https://{host}/k?{q}").parse().expect("uri");
            let AwsInspection::Reject { message, .. } =
                b.inspect("GET", host, &uri, &HeaderMap::new(), b"", &[])
            else {
                panic!("{field} duplicate must be rejected");
            };
            assert!(message.contains("duplicate"), "{message}");
        }
    }

    #[test]
    fn non_aws_requests_without_aws_auth_are_not_validated() {
        let (b, _vault) = broker();
        let uri: Uri = "https://api.example.com/cb?signature=a&signature=b&%FF=1"
            .parse()
            .expect("uri");
        let mut h = HeaderMap::new();
        h.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer x"));
        h.append(header::AUTHORIZATION, HeaderValue::from_static("Basic y"));
        assert!(matches!(
            b.inspect("GET", "api.example.com", &uri, &h, b"", &[]),
            AwsInspection::NotBrokered
        ));
        // The same inputs on an AWS host are still validated.
        let aws: Uri = "https://bucket.s3.amazonaws.com/k?signature=a&signature=b"
            .parse()
            .expect("uri");
        assert!(rejected(&b.inspect(
            "GET",
            "bucket.s3.amazonaws.com",
            &aws,
            &HeaderMap::new(),
            b"",
            &[]
        )));
    }

    #[test]
    fn off_aws_prefilter_recognises_sigv4a_and_sigv2_headers() {
        let (b, _vault) = broker();
        let ghost = b.ghost_credentials().access_key_id;
        let uri: Uri = "https://api.example.com/x".parse().expect("uri");
        for auth in [
            format!(
                "AWS4-ECDSA-P256-SHA256 Credential={ghost}/20150830/s3/aws4_request, SignedHeaders=host, Signature=ab"
            ),
            format!("AWS {ghost}:c2lnbmF0dXJl"),
        ] {
            let mut h = HeaderMap::new();
            h.insert(
                header::AUTHORIZATION,
                HeaderValue::from_str(&auth).expect("hv"),
            );
            assert!(
                rejected(&b.inspect("GET", "api.example.com", &uri, &h, b"", &[])),
                "{auth}"
            );
        }
    }

    #[test]
    fn s3_payload_hash_may_be_bound_by_the_canonical_payload_line() {
        let (b, _vault) = broker();
        let ghost = b.ghost_credentials();
        let uri: Uri = "https://bucket.s3.amazonaws.com/key.txt"
            .parse()
            .expect("uri");
        let body = b"hello";
        let signed_without_sha = |sha: &str| {
            let mut h = HeaderMap::new();
            h.insert(
                header::HOST,
                HeaderValue::from_static("bucket.s3.amazonaws.com"),
            );
            sign(
                &ghost.access_key_id,
                ghost.secret_access_key.expose(),
                "PUT",
                &uri,
                &mut h,
                body,
                "s3",
            );
            h.insert(
                X_AMZ_CONTENT_SHA256,
                HeaderValue::from_str(sha).expect("hv"),
            );
            h
        };
        let ok = signed_without_sha(&sha256_hex(body));
        assert!(matches!(
            b.inspect("PUT", "bucket.s3.amazonaws.com", &uri, &ok, body, &[]),
            AwsInspection::Brokered(_)
        ));
        // A hash that does not match the body is still rejected.
        let bad = signed_without_sha(&sha256_hex(b"other"));
        assert!(rejected(&b.inspect(
            "PUT",
            "bucket.s3.amazonaws.com",
            &uri,
            &bad,
            body,
            &[]
        )));
    }

    #[test]
    fn resign_signs_the_authority_actually_sent() {
        let (b, vault) = broker();
        let ghost = b.ghost_credentials();
        let mut uri: Uri = "https://bucket.s3.amazonaws.com:443/key.txt"
            .parse()
            .expect("uri");
        let mut h = HeaderMap::new();
        h.insert(
            header::HOST,
            HeaderValue::from_static("bucket.s3.amazonaws.com:443"),
        );
        sign(
            &ghost.access_key_id,
            ghost.secret_access_key.expose(),
            "GET",
            &uri,
            &mut h,
            b"",
            "s3",
        );
        let AwsInspection::Brokered(req) =
            b.inspect("GET", "bucket.s3.amazonaws.com", &uri, &h, b"", &[])
        else {
            panic!("expected brokered");
        };
        b.resign(&req, &vault, "GET", &mut uri, &mut h, b"")
            .expect("resign");
        assert_eq!(
            uri.authority().map(|a| a.as_str()),
            Some("bucket.s3.amazonaws.com")
        );
        assert_eq!(
            h.get(header::HOST).and_then(|v| v.to_str().ok()),
            Some("bucket.s3.amazonaws.com")
        );
        let auth = h
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .expect("auth");
        let parsed = parse_sigv4_authorization(auth).expect("parse");
        let amz_date = h
            .get(X_AMZ_DATE)
            .and_then(|v| v.to_str().ok())
            .expect("date");
        let canonical = canonical_request(&CanonicalInput {
            method: "GET",
            path: uri.path(),
            query: uri.query(),
            headers: &signing_headers(&h, &uri).expect("headers"),
            signed_headers: &parsed.signed_headers,
            payload_hash: &sha256_hex(b""),
            uri_mode: UriEncodingMode::S3,
        })
        .expect("canonical");
        let real_secret = REAL.split(':').nth(1).expect("secret");
        assert_eq!(
            compute_signature(real_secret, amz_date, &parsed.scope, &canonical),
            parsed.signature
        );
    }

    #[tokio::test]
    async fn error_bodies_echoing_real_values_are_withheld() {
        for (body, secrets) in [
            (
                "<Error><Code>X</Code><stringtosign>a</stringtosign></Error>",
                vec![],
            ),
            (
                "<Error><Code>InvalidClientTokenId</Code><Message>akiarealrealreal0001</Message></Error>",
                vec!["AKIAREALREALREAL0001"],
            ),
        ] {
            let res = Response::builder()
                .status(403)
                .body(Body::from(body))
                .expect("res");
            let out = sanitize_aws_error_response(res, 1 << 20, &secrets).await;
            let bytes = out.into_body().collect().await.expect("body").to_bytes();
            let text = String::from_utf8_lossy(&bytes).to_ascii_lowercase();
            assert!(!text.contains("stringtosign"), "{text}");
            assert!(!text.contains("akiarealrealreal0001"), "{text}");
            assert!(text.contains("withheld"), "{text}");
        }
    }

    #[test]
    fn query_auth_inputs_are_validated_first() {
        let (b, _vault) = broker();
        let ghost = b.ghost_credentials().access_key_id;
        let host = "bucket.s3.amazonaws.com";
        for q in [
            "X-Amz-Credential=AKIAOTHER0000000000%2Fx&X-Amz-Credential=y&X-Amz-Signature=a"
                .to_owned(),
            "X-Amz-Credential=AKIAOTHER0000000000%2Fx&X-Amz-Signature=a&X-Amz-Signature=b"
                .to_owned(),
            "AWSAccessKeyId=AKIAOTHER0000000000&Signature=abc&Expires=1".to_owned(),
            format!("AWSAccessKeyId={ghost}&Signature=abc"),
            format!(
                "x-amz-credential={ghost}%2F20150830%2Fus-east-1%2Fs3%2Faws4_request&x-amz-signature=a"
            ),
        ] {
            let uri: Uri = format!("https://{host}/k?{q}").parse().expect("uri");
            assert!(
                rejected(&b.inspect("GET", host, &uri, &HeaderMap::new(), b"", &[])),
                "{q}"
            );
        }
        // Header auth and query auth mixed.
        let (uri, h) = get_object(&b, b.ghost_credentials().secret_access_key.expose());
        let mixed: Uri = format!("{uri}?X-Amz-Signature=abc").parse().expect("uri");
        assert!(rejected(&b.inspect("GET", host, &mixed, &h, b"", &[])));
    }

    #[test]
    fn ghost_auth_only_on_https_service_endpoints() {
        let (b, _vault) = broker();
        let ghost = b.ghost_credentials();
        for (url, host) in [
            (
                "http://bucket.s3.amazonaws.com/key.txt",
                "bucket.s3.amazonaws.com",
            ),
            (
                "https://ec2-1-2-3-4.compute-1.amazonaws.com/x",
                "ec2-1-2-3-4.compute-1.amazonaws.com",
            ),
            (
                "https://my-lb-1.us-east-1.elb.amazonaws.com/x",
                "my-lb-1.us-east-1.elb.amazonaws.com",
            ),
            (
                "https://b.s3-website-us-east-1.amazonaws.com/x",
                "b.s3-website-us-east-1.amazonaws.com",
            ),
            ("https://attacker.example.com/x", "attacker.example.com"),
        ] {
            let uri: Uri = url.parse().expect("uri");
            let mut h = HeaderMap::new();
            h.insert(header::HOST, HeaderValue::from_str(host).expect("hv"));
            sign(
                &ghost.access_key_id,
                ghost.secret_access_key.expose(),
                "GET",
                &uri,
                &mut h,
                b"",
                "s3",
            );
            assert!(
                rejected(&b.inspect("GET", host, &uri, &h, b"", &[])),
                "{url}"
            );
        }
    }

    #[test]
    fn verification_binds_body_headers_and_host() {
        let (b, _vault) = broker();
        let ghost = b.ghost_credentials();
        // UNSIGNED-PAYLOAD with a body on a non-S3 service.
        let uri: Uri = "https://sts.amazonaws.com/".parse().expect("uri");
        let mut h = HeaderMap::new();
        h.insert(header::HOST, HeaderValue::from_static("sts.amazonaws.com"));
        h.insert(
            X_AMZ_CONTENT_SHA256,
            HeaderValue::from_static(UNSIGNED_PAYLOAD),
        );
        sign(
            &ghost.access_key_id,
            ghost.secret_access_key.expose(),
            "POST",
            &uri,
            &mut h,
            b"",
            "sts",
        );
        assert!(rejected(&b.inspect(
            "POST",
            "sts.amazonaws.com",
            &uri,
            &h,
            b"Action=AssumeRole",
            &[]
        )));

        // An unsigned x-amz-* / content-type / x-amz-target header.
        let (uri, mut h) = get_object(&b, ghost.secret_access_key.expose());
        h.insert("x-amz-target", HeaderValue::from_static("S3.Anything"));
        assert!(rejected(&b.inspect(
            "GET",
            "bucket.s3.amazonaws.com",
            &uri,
            &h,
            b"",
            &[]
        )));
        let (uri, mut h) = get_object(&b, ghost.secret_access_key.expose());
        h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        assert!(rejected(&b.inspect(
            "GET",
            "bucket.s3.amazonaws.com",
            &uri,
            &h,
            b"",
            &[]
        )));

        // Host header that disagrees with the dialed authority.
        let (_, h) = get_object(&b, ghost.secret_access_key.expose());
        let other: Uri = "https://other.s3.amazonaws.com/key.txt"
            .parse()
            .expect("uri");
        assert!(rejected(&b.inspect(
            "GET",
            "other.s3.amazonaws.com",
            &other,
            &h,
            b"",
            &[]
        )));
    }

    #[tokio::test]
    async fn signature_diagnostics_are_withheld_from_error_bodies() {
        let body = "<Error><Code>SignatureDoesNotMatch</Code><StringToSign>AWS4-HMAC-SHA256 x</StringToSign><CanonicalRequest>GET /</CanonicalRequest><SignatureProvided>abc</SignatureProvided></Error>";
        let res = Response::builder()
            .status(403)
            .body(Body::from(body))
            .expect("res");
        let out = sanitize_aws_error_response(res, 1 << 20, &[]).await;
        assert_eq!(out.status(), 403);
        let bytes = out.into_body().collect().await.expect("body").to_bytes();
        let text = String::from_utf8_lossy(&bytes);
        assert!(
            text.contains("<Code>SignatureDoesNotMatch</Code>"),
            "{text}"
        );
        for m in [
            "StringToSign",
            "CanonicalRequest",
            "SignatureProvided",
            "AWS4-HMAC",
        ] {
            assert!(!text.contains(m), "{text}");
        }
        // Plain errors pass through untouched.
        let plain = r#"{"__type":"ThrottlingException","message":"slow down"}"#;
        let res = Response::builder()
            .status(400)
            .body(Body::from(plain))
            .expect("res");
        let out = sanitize_aws_error_response(res, 1 << 20, &[]).await;
        let bytes = out.into_body().collect().await.expect("body").to_bytes();
        assert_eq!(&bytes[..], plain.as_bytes());
        // Oversized or encoded bodies are replaced.
        let res = Response::builder()
            .status(500)
            .header(header::CONTENT_ENCODING, "br")
            .body(Body::from("binary"))
            .expect("res");
        let out = sanitize_aws_error_response(res, 1 << 20, &[]).await;
        assert!(out.headers().get(header::CONTENT_ENCODING).is_none());
        let bytes = out.into_body().collect().await.expect("body").to_bytes();
        assert!(String::from_utf8_lossy(&bytes).contains("UnknownError"));
    }

    #[test]
    fn foreign_keys_placeholder_and_non_aws_hosts() {
        let (b, _vault) = broker();
        let uri: Uri = "https://bucket.s3.amazonaws.com/key.txt"
            .parse()
            .expect("uri");
        let mut h = HeaderMap::new();
        h.insert(
            header::HOST,
            HeaderValue::from_static("bucket.s3.amazonaws.com"),
        );
        sign("AKIAFOREIGN000000000", "x", "GET", &uri, &mut h, b"", "s3");
        assert!(matches!(
            b.inspect("GET", "bucket.s3.amazonaws.com", &uri, &h, b"", &[]),
            AwsInspection::Reject { .. }
        ));
        assert!(matches!(
            b.inspect("GET", "example.com", &uri, &h, b"", &[]),
            AwsInspection::NotBrokered
        ));
        assert!(matches!(
            b.inspect(
                "GET",
                "example.com",
                &uri,
                &HeaderMap::new(),
                b"",
                &["HYP_GHOST_AWS".to_owned()]
            ),
            AwsInspection::Reject { .. }
        ));
        // SigV2 / garbage with the ghost key is rejected; unsigned requests pass through.
        let mut v2 = HeaderMap::new();
        v2.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("AWS {}:sig", b.ghost_credentials().access_key_id))
                .expect("hv"),
        );
        assert!(matches!(
            b.inspect("GET", "bucket.s3.amazonaws.com", &uri, &v2, b"", &[]),
            AwsInspection::Reject { .. }
        ));
        assert!(matches!(
            b.inspect(
                "GET",
                "bucket.s3.amazonaws.com",
                &uri,
                &HeaderMap::new(),
                b"",
                &[]
            ),
            AwsInspection::NotBrokered
        ));
    }

    #[test]
    fn missing_or_bad_credentials_fail_closed() {
        let empty = InMemoryVault::new();
        assert!(matches!(
            AwsBroker::new(AwsConfig::default(), &empty),
            Err(AwsBrokerError::MissingCredentials { .. })
        ));
        let bad = InMemoryVault::new();
        bad.set("HYP_GHOST_AWS", SecretValue::new("nope"))
            .expect("set");
        let err = AwsBroker::new(AwsConfig::default(), &bad).expect_err("bad creds");
        assert!(!err.to_string().contains("nope"));

        // Credentials removed after start: re-signing fails closed.
        let (b, vault) = broker();
        let ghost = b.ghost_credentials();
        let (uri, mut h) = get_object(&b, ghost.secret_access_key.expose());
        let AwsInspection::Brokered(req) =
            b.inspect("GET", "bucket.s3.amazonaws.com", &uri, &h, b"", &[])
        else {
            panic!("expected brokered");
        };
        vault.remove("HYP_GHOST_AWS").expect("rm");
        assert!(
            b.resign(&req, &vault, "GET", &mut uri.clone(), &mut h, b"")
                .is_err()
        );
    }
}
