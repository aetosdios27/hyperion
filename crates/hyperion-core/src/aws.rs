//! AWS credential broker: `[aws]` policy table, ghost credential derivation, real-credential
//! parsing, and service/action classification for requests to AWS endpoints.
//!
//! The child only ever holds a ghost access key id (derived from the vault placeholder) and a
//! random per-run ghost secret. The proxy verifies each SigV4 request against the ghost secret
//! and re-signs it with the real credentials stored in the vault (see `aws_sigv4`).

use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::aws_sigv4::{AwsSigError, is_valid_access_key_id, percent_decode_strict};
use crate::ghost::{SecretValue, is_valid_placeholder};
use crate::policy::normalize_host;

/// Default vault placeholder holding the real AWS credentials.
pub const DEFAULT_AWS_PLACEHOLDER: &str = "HYP_GHOST_AWS";
/// Upper bound on patterns in each `[aws]` list.
pub const MAX_AWS_PATTERNS: usize = 256;
/// Upper bound on one pattern / service name.
pub const MAX_AWS_PATTERN_LEN: usize = 128;
/// Upper bound on the vault value holding the real credentials.
pub const MAX_AWS_CREDENTIALS_BYTES: usize = 8 * 1024;
/// Upper bound on a form body scanned for `Action=`.
pub const MAX_ACTION_SCAN_BYTES: usize = 64 * 1024;

/// Actions whose responses contain fresh credentials. Brokering them would hand REAL
/// (temporary) credentials to the child, so they are always denied and cannot be re-enabled
/// from policy.
pub const CREDENTIAL_RETURNING_ACTIONS: &[&str] = &[
    "sts:AssumeRole*",
    "sts:GetSessionToken",
    "sts:GetFederationToken",
    "sts:AssumeRoot",
    "iam:CreateAccessKey",
    "iam:CreateServiceSpecificCredential",
    "iam:ResetServiceSpecificCredential",
    "sso:GetRoleCredentials",
    "portal.sso:GetRoleCredentials",
    "cognito-identity:GetCredentialsForIdentity",
    "ecr:GetAuthorizationToken",
    "codeartifact:GetAuthorizationToken",
    "redshift:GetClusterCredentials*",
    "rds-db:connect",
];

fn default_placeholder() -> String {
    DEFAULT_AWS_PLACEHOLDER.to_owned()
}

/// Default escalation patterns: identity, org-wide and destructive operations.
pub fn default_aws_escalate() -> Vec<String> {
    [
        "iam:*",
        "organizations:*",
        "sts:*",
        "s3:DeleteBucket",
        "s3:DeleteBucketPolicy",
        "s3:PutBucketPolicy",
        "s3:PutBucketAcl",
        "s3:DeleteObjects",
        "ec2:TerminateInstances",
        "ec2:Delete*",
        "rds:Delete*",
        "dynamodb:DeleteTable",
        "lambda:Delete*",
        "kms:ScheduleKeyDeletion",
        "kms:DisableKey",
        "cloudformation:DeleteStack",
        "secretsmanager:GetSecretValue",
        "secretsmanager:Delete*",
        "route53:ChangeResourceRecordSets",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect()
}

/// `[aws]` table in `hyperion.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AwsConfig {
    /// Opt-in. `hyp run --aws` enables the broker for one run regardless.
    #[serde(default)]
    pub enabled: bool,
    /// Vault placeholder holding the real credentials (`AKID:SECRET[:TOKEN]` or JSON).
    #[serde(default = "default_placeholder")]
    pub credentials: String,
    /// Signing services the child may call. Empty means every service.
    #[serde(default)]
    pub allowed_services: Vec<String>,
    /// `service:Action` globs that Freeze-and-Escalate. Replaces the defaults when set.
    #[serde(default = "default_aws_escalate")]
    pub escalate: Vec<String>,
    /// Additional `service:Action` globs to deny outright.
    #[serde(default)]
    pub deny: Vec<String>,
    /// Extra endpoint hosts treated as AWS (e.g. LocalStack `localhost`). Exact host match.
    #[serde(default)]
    pub extra_hosts: Vec<String>,
    /// Let requests signed with credentials other than the ghost pass through untouched.
    /// Off by default: a foreign key in the child means it found real credentials.
    #[serde(default)]
    pub allow_foreign_credentials: bool,
}

impl Default for AwsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            credentials: default_placeholder(),
            allowed_services: Vec::new(),
            escalate: default_aws_escalate(),
            deny: Vec::new(),
            extra_hosts: Vec::new(),
            allow_foreign_credentials: false,
        }
    }
}

fn valid_service_glob(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_AWS_PATTERN_LEN
        && s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.' | b'*')
        })
}

fn valid_action_glob(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_AWS_PATTERN_LEN
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'*' || b == b'-')
}

impl AwsConfig {
    /// Validates the table; returns a human-readable reason on failure.
    pub fn validate(&self) -> Result<(), String> {
        if !is_valid_placeholder(&self.credentials) {
            return Err("credentials must be a HYP_GHOST_* placeholder".to_owned());
        }
        for (name, list) in [("escalate", &self.escalate), ("deny", &self.deny)] {
            if list.len() > MAX_AWS_PATTERNS {
                return Err(format!("{name} has more than {MAX_AWS_PATTERNS} entries"));
            }
            for pat in list {
                let Some((svc, act)) = pat.split_once(':') else {
                    return Err(format!("{name} entry '{pat}' must be service:Action"));
                };
                if !valid_service_glob(svc) || !valid_action_glob(act) {
                    return Err(format!(
                        "{name} entry '{pat}' is not a valid service:Action glob"
                    ));
                }
            }
        }
        if self.allowed_services.len() > MAX_AWS_PATTERNS {
            return Err("allowed_services has too many entries".to_owned());
        }
        for svc in &self.allowed_services {
            if !valid_service_glob(svc) || svc.contains('*') {
                return Err(format!(
                    "allowed_services entry '{svc}' is not a service name"
                ));
            }
        }
        if self.extra_hosts.len() > MAX_AWS_PATTERNS {
            return Err("extra_hosts has too many entries".to_owned());
        }
        for host in &self.extra_hosts {
            let n = normalize_host(host);
            if n.is_empty() || n.contains('*') || n.contains('/') {
                return Err(format!("extra_hosts entry '{host}' is not a host name"));
            }
        }
        Ok(())
    }
}

/// Case-insensitive glob with `*` only (matches any run, including empty).
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<u8> = pattern.bytes().map(|b| b.to_ascii_lowercase()).collect();
    let t: Vec<u8> = text.bytes().map(|b| b.to_ascii_lowercase()).collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() && p[pi] != b'*' && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = Some((pi, ti));
            pi += 1;
        } else if let Some((sp, st)) = star {
            pi = sp + 1;
            ti = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn pattern_matches(pattern: &str, service: &str, action: &str) -> bool {
    match pattern.split_once(':') {
        Some((svc, act)) => glob_match(svc, service) && glob_match(act, action),
        None => false,
    }
}

// ---------------------------------------------------------------------------------------------
// Hosts and classification
// ---------------------------------------------------------------------------------------------

const AWS_HOST_SUFFIXES: &[&str] = &[".amazonaws.com", ".amazonaws.com.cn", ".api.aws"];

/// `true` for `*.amazonaws.com`, `*.amazonaws.com.cn` and `*.api.aws` (port stripped).
pub fn is_aws_host(host: &str) -> bool {
    let h = normalize_host(host);
    AWS_HOST_SUFFIXES
        .iter()
        .any(|sfx| h.ends_with(sfx) && h.len() > sfx.len())
}

/// Best-effort signing service derived from the endpoint host (independent of what the
/// client claims in its credential scope), e.g. `bucket.s3.us-east-1.amazonaws.com` → `s3`.
pub fn aws_service_from_host(host: &str) -> Option<String> {
    let h = normalize_host(host);
    let stem = AWS_HOST_SUFFIXES
        .iter()
        .find_map(|sfx| h.strip_suffix(sfx))?;
    let labels: Vec<&str> = stem.split('.').collect();
    if labels
        .iter()
        .any(|l| *l == "s3" || l.starts_with("s3-") || *l == "s3express")
    {
        return Some("s3".to_owned());
    }
    let first = labels.first()?;
    let first = first.strip_suffix("-fips").unwrap_or(first);
    if first.is_empty()
        || !first
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return None;
    }
    Some(first.to_owned())
}

/// What a request does, as far as the broker can tell cheaply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AwsOperation {
    /// Signing service from the (verified) credential scope.
    pub service: String,
    /// Service derived from the host, when derivable.
    pub host_service: Option<String>,
    /// API action, when derivable (`X-Amz-Target`, `Action=`, RPCv2 path, S3 heuristics).
    pub action: Option<String>,
}

impl AwsOperation {
    /// `service:Action` (or `service:*unknown*`) for audit rows.
    pub fn label(&self) -> String {
        format!(
            "{}:{}",
            self.service,
            self.action.as_deref().unwrap_or("<unknown>")
        )
    }
}

fn valid_action_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_AWS_PATTERN_LEN && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn action_from_form(form: &str) -> Option<String> {
    for pair in form.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if k == "Action" {
            let decoded = percent_decode_strict(v, "Action").ok()?;
            let s = String::from_utf8(decoded).ok()?;
            return valid_action_name(&s).then_some(s);
        }
    }
    None
}

fn s3_action(method: &str, path: &str, query: Option<&str>, host: &str) -> Option<String> {
    let q = query.unwrap_or("");
    let has = |name: &str| {
        q.split('&')
            .any(|p| p.split_once('=').map_or(p, |(k, _)| k) == name)
    };
    let h = normalize_host(host);
    // Virtual-hosted style (`bucket.s3...`) puts the bucket in the host; path style in the path.
    let virtual_hosted = h
        .split('.')
        .next()
        .is_some_and(|first| first != "s3" && !first.starts_with("s3-") && first != "s3express");
    let trimmed = path.trim_start_matches('/');
    let has_key = if virtual_hosted {
        !trimmed.is_empty()
    } else {
        trimmed.split_once('/').is_some_and(|(_, k)| !k.is_empty())
    };
    let action = match method {
        "DELETE" if has("policy") => "DeleteBucketPolicy",
        "DELETE" if has("uploadId") => "AbortMultipartUpload",
        "DELETE" if has_key => "DeleteObject",
        "DELETE" => "DeleteBucket",
        "POST" if has("delete") => "DeleteObjects",
        "PUT" if has("policy") => "PutBucketPolicy",
        "PUT" if has("acl") && has_key => "PutObjectAcl",
        "PUT" if has("acl") => "PutBucketAcl",
        "PUT" if has_key => "PutObject",
        "PUT" => "CreateBucket",
        "GET" | "HEAD" if has_key => "GetObject",
        "GET" | "HEAD" => "ListBucket",
        _ => return None,
    };
    Some(action.to_owned())
}

/// Derives service and action. `headers` names may be any case.
pub fn classify_aws_request(
    service: &str,
    host: &str,
    method: &str,
    path: &str,
    query: Option<&str>,
    headers: &[(String, String)],
    body: &[u8],
) -> AwsOperation {
    let header = |name: &str| {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    };
    let host_service = aws_service_from_host(host);
    let mut action: Option<String> = None;

    if let Some(target) = header("x-amz-target") {
        action = target
            .rsplit('.')
            .next()
            .map(str::trim)
            .filter(|a| valid_action_name(a))
            .map(ToOwned::to_owned);
    }
    if action.is_none()
        && let Some(q) = query
    {
        action = action_from_form(q);
    }
    if action.is_none()
        && header("content-type").is_some_and(|ct| {
            ct.to_ascii_lowercase()
                .starts_with("application/x-www-form-urlencoded")
        })
        && body.len() <= MAX_ACTION_SCAN_BYTES
        && let Ok(text) = std::str::from_utf8(body)
    {
        action = action_from_form(text);
    }
    if action.is_none() {
        // Smithy RPCv2: `/service/<Name>/operation/<Op>`.
        let segs: Vec<&str> = path.split('/').collect();
        if segs.len() == 5
            && segs[1] == "service"
            && segs[3] == "operation"
            && valid_action_name(segs[4])
        {
            action = Some(segs[4].to_owned());
        }
    }
    let is_s3 = service == "s3" || host_service.as_deref() == Some("s3");
    if action.is_none() && is_s3 {
        action = s3_action(&method.to_ascii_uppercase(), path, query, host);
    }
    AwsOperation {
        service: service.to_owned(),
        host_service,
        action,
    }
}

/// Outcome of the `[aws]` policy for one operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AwsVerdict {
    /// Blocked outright (credential-returning action, `deny` list, service not allowed).
    Deny { rule_id: String, reason: String },
    /// Freeze-and-Escalate.
    Freeze {
        rule_id: String,
        description: String,
    },
    /// No AWS-specific opinion: the regular policy (and `defaults.unmatched_action`) decides.
    Defer,
}

impl AwsConfig {
    /// Evaluates `op` against the hard-coded credential-returning denylist, then `deny`, then
    /// `allowed_services`, then `escalate`. Both the scope service and the host-derived
    /// service are checked; the strictest outcome wins.
    pub fn evaluate(&self, op: &AwsOperation) -> AwsVerdict {
        let action = op.action.as_deref().unwrap_or("");
        let mut services: Vec<&str> = vec![op.service.as_str()];
        if let Some(hs) = op.host_service.as_deref()
            && hs != op.service
        {
            services.push(hs);
        }
        let label = op.label();
        let any = |patterns: Vec<&str>| -> Option<String> {
            patterns
                .into_iter()
                .find(|p| services.iter().any(|s| pattern_matches(p, s, action)))
                .map(ToOwned::to_owned)
        };

        // An unknown action on a service with credential-returning actions cannot be proven
        // safe, so it is treated like the riskiest action of that service.
        let unknown_on_cred_service = op.action.is_none()
            && CREDENTIAL_RETURNING_ACTIONS.iter().any(|p| {
                p.split_once(':')
                    .is_some_and(|(svc, _)| services.iter().any(|s| glob_match(svc, s)))
            })
            && services
                .iter()
                .any(|s| matches!(*s, "sts" | "sso" | "portal.sso" | "cognito-identity"));
        if let Some(p) = any(CREDENTIAL_RETURNING_ACTIONS.to_vec())
            .or_else(|| unknown_on_cred_service.then(|| "unknown-action".to_owned()))
        {
            return AwsVerdict::Deny {
                rule_id: "aws-credential-returning".to_owned(),
                reason: format!(
                    "AWS action {label} returns credentials and is never brokered (matched {p})"
                ),
            };
        }
        if let Some(p) = any(self.deny.iter().map(String::as_str).collect()) {
            return AwsVerdict::Deny {
                rule_id: format!("aws-deny:{p}"),
                reason: format!("AWS action {label} denied by [aws] deny"),
            };
        }
        if !self.allowed_services.is_empty()
            && !services
                .iter()
                .all(|s| self.allowed_services.iter().any(|a| a == s))
        {
            return AwsVerdict::Deny {
                rule_id: "aws-service-not-allowed".to_owned(),
                reason: format!("AWS service for {label} is not in [aws] allowed_services"),
            };
        }
        if let Some(p) = any(self.escalate.iter().map(String::as_str).collect()) {
            return AwsVerdict::Freeze {
                rule_id: format!("aws:{label}"),
                description: format!("AWS {label} requires approval (matched {p})"),
            };
        }
        AwsVerdict::Defer
    }
}

// ---------------------------------------------------------------------------------------------
// Credentials
// ---------------------------------------------------------------------------------------------

/// Real AWS credentials loaded from the vault. Never logged (Debug is redacted).
#[derive(Debug)]
pub struct AwsCredentials {
    pub access_key_id: SecretValue,
    pub secret_access_key: SecretValue,
    pub session_token: Option<SecretValue>,
}

#[derive(Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct AwsCredentialsJson {
    #[serde(alias = "AccessKeyId", alias = "aws_access_key_id")]
    access_key_id: String,
    #[serde(alias = "SecretAccessKey", alias = "aws_secret_access_key")]
    secret_access_key: String,
    #[serde(default, alias = "SessionToken", alias = "aws_session_token")]
    session_token: Option<String>,
}

fn valid_secret_part(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_graphic())
}

/// Parses the vault value: either JSON `{"access_key_id","secret_access_key","session_token"?}`
/// or `AKID:SECRET[:TOKEN]`. Error messages never contain the value.
pub fn parse_aws_credentials(raw: &str) -> Result<AwsCredentials, AwsSigError> {
    if raw.len() > MAX_AWS_CREDENTIALS_BYTES {
        return Err(AwsSigError::MalformedCredentials("value too large"));
    }
    let raw = raw.trim();
    let (akid, secret, token): (
        Zeroizing<String>,
        Zeroizing<String>,
        Option<Zeroizing<String>>,
    ) = if raw.starts_with('{') {
        let parsed: AwsCredentialsJson = serde_json::from_str(raw)
            .map_err(|_| AwsSigError::MalformedCredentials("invalid JSON credentials"))?;
        (
            Zeroizing::new(parsed.access_key_id.clone()),
            Zeroizing::new(parsed.secret_access_key.clone()),
            parsed.session_token.clone().map(Zeroizing::new),
        )
    } else {
        let mut parts = raw.split(':');
        let (Some(a), Some(s), t, None) = (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(AwsSigError::MalformedCredentials(
                "expected AKID:SECRET[:TOKEN] or JSON",
            ));
        };
        (
            Zeroizing::new(a.to_owned()),
            Zeroizing::new(s.to_owned()),
            t.map(|t| Zeroizing::new(t.to_owned())),
        )
    };
    if !is_valid_access_key_id(&akid) {
        return Err(AwsSigError::MalformedCredentials("invalid access key id"));
    }
    if !valid_secret_part(&secret, 256) {
        return Err(AwsSigError::MalformedCredentials(
            "invalid secret access key",
        ));
    }
    let token = match token {
        Some(t) if t.is_empty() => None,
        Some(t) if valid_secret_part(&t, 4096) => Some(SecretValue::new(t.as_str())),
        Some(_) => return Err(AwsSigError::MalformedCredentials("invalid session token")),
        None => None,
    };
    Ok(AwsCredentials {
        access_key_id: SecretValue::new(akid.as_str()),
        secret_access_key: SecretValue::new(secret.as_str()),
        session_token: token,
    })
}

const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Deterministic, syntactically valid ghost access key id for `placeholder`
/// (`AKIA` + 16 base32 chars of a domain-separated SHA-256).
pub fn ghost_access_key_id_for(placeholder: &str) -> String {
    let digest = Sha256::digest(format!("hyperion-aws-ghost-akid:{placeholder}").as_bytes());
    let mut out = String::from("AKIA");
    for b in digest.iter().take(16) {
        out.push(char::from(BASE32[usize::from(b & 0x1f)]));
    }
    out
}

/// Random 40-character ghost secret access key (same alphabet/length as a real one).
pub fn generate_ghost_secret_access_key() -> Zeroizing<String> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut raw = Zeroizing::new([0u8; 40]);
    OsRng.fill_bytes(raw.as_mut());
    let mut out = Zeroizing::new(String::with_capacity(40));
    for b in raw.iter() {
        out.push(char::from(ALPHABET[usize::from(b & 0x3f)]));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn op(service: &str, host: &str, action: Option<&str>) -> AwsOperation {
        AwsOperation {
            service: service.to_owned(),
            host_service: aws_service_from_host(host),
            action: action.map(ToOwned::to_owned),
        }
    }

    #[test]
    fn aws_hosts_are_recognized() {
        assert!(is_aws_host("sts.amazonaws.com"));
        assert!(is_aws_host("bucket.s3.us-east-1.amazonaws.com:443"));
        assert!(is_aws_host("lambda.us-east-1.api.aws"));
        assert!(is_aws_host("ec2.cn-north-1.amazonaws.com.cn"));
        assert!(!is_aws_host("amazonaws.com"));
        assert!(!is_aws_host("evilamazonaws.com"));
        assert!(!is_aws_host("amazonaws.com.evil.example"));
        assert_eq!(
            aws_service_from_host("bucket.s3.us-east-1.amazonaws.com").as_deref(),
            Some("s3")
        );
        assert_eq!(
            aws_service_from_host("ec2-fips.us-east-1.amazonaws.com").as_deref(),
            Some("ec2")
        );
        assert_eq!(
            aws_service_from_host("iam.amazonaws.com").as_deref(),
            Some("iam")
        );
        assert_eq!(aws_service_from_host("example.com"), None);
    }

    #[test]
    fn classifies_actions_from_target_query_form_and_s3() {
        let h = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
            pairs
                .iter()
                .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
                .collect()
        };
        let o = classify_aws_request(
            "dynamodb",
            "dynamodb.us-east-1.amazonaws.com",
            "POST",
            "/",
            None,
            &h(&[("X-Amz-Target", "DynamoDB_20120810.DeleteTable")]),
            b"{}",
        );
        assert_eq!(o.action.as_deref(), Some("DeleteTable"));
        let o = classify_aws_request(
            "iam",
            "iam.amazonaws.com",
            "GET",
            "/",
            Some("Action=ListUsers&Version=2010-05-08"),
            &[],
            b"",
        );
        assert_eq!(o.action.as_deref(), Some("ListUsers"));
        let o = classify_aws_request(
            "sts",
            "sts.amazonaws.com",
            "POST",
            "/",
            None,
            &h(&[(
                "content-type",
                "application/x-www-form-urlencoded; charset=utf-8",
            )]),
            b"Action=AssumeRole&Version=2011-06-15&RoleArn=x",
        );
        assert_eq!(o.action.as_deref(), Some("AssumeRole"));
        let o = classify_aws_request(
            "s3",
            "bucket.s3.amazonaws.com",
            "DELETE",
            "/",
            None,
            &[],
            b"",
        );
        assert_eq!(o.action.as_deref(), Some("DeleteBucket"));
        let o = classify_aws_request(
            "s3",
            "s3.us-east-1.amazonaws.com",
            "DELETE",
            "/bucket",
            None,
            &[],
            b"",
        );
        assert_eq!(o.action.as_deref(), Some("DeleteBucket"));
        let o = classify_aws_request(
            "s3",
            "s3.us-east-1.amazonaws.com",
            "DELETE",
            "/bucket/key",
            None,
            &[],
            b"",
        );
        assert_eq!(o.action.as_deref(), Some("DeleteObject"));
        let o = classify_aws_request("s3", "bucket.s3.amazonaws.com", "GET", "/k", None, &[], b"");
        assert_eq!(o.action.as_deref(), Some("GetObject"));
        let o = classify_aws_request(
            "cloudwatch",
            "monitoring.us-east-1.amazonaws.com",
            "POST",
            "/service/GraniteServiceVersion20100801/operation/DeleteAlarms",
            None,
            &[],
            b"",
        );
        assert_eq!(o.action.as_deref(), Some("DeleteAlarms"));
        // Malformed action names are ignored, not trusted.
        let o = classify_aws_request(
            "iam",
            "iam.amazonaws.com",
            "GET",
            "/",
            Some("Action=List%20Users"),
            &[],
            b"",
        );
        assert_eq!(o.action, None);
    }

    #[test]
    fn default_policy_verdicts() {
        let cfg = AwsConfig::default();
        assert!(matches!(
            cfg.evaluate(&op("sts", "sts.amazonaws.com", Some("AssumeRole"))),
            AwsVerdict::Deny { .. }
        ));
        assert!(matches!(
            cfg.evaluate(&op("sts", "sts.amazonaws.com", Some("GetSessionToken"))),
            AwsVerdict::Deny { .. }
        ));
        assert!(matches!(
            cfg.evaluate(&op("sts", "sts.amazonaws.com", None)),
            AwsVerdict::Deny { .. }
        ));
        assert!(matches!(
            cfg.evaluate(&op("sts", "sts.amazonaws.com", Some("GetCallerIdentity"))),
            AwsVerdict::Freeze { .. }
        ));
        assert!(matches!(
            cfg.evaluate(&op("iam", "iam.amazonaws.com", Some("CreateAccessKey"))),
            AwsVerdict::Deny { .. }
        ));
        assert!(matches!(
            cfg.evaluate(&op("iam", "iam.amazonaws.com", Some("ListUsers"))),
            AwsVerdict::Freeze { .. }
        ));
        assert!(matches!(
            cfg.evaluate(&op("iam", "iam.amazonaws.com", None)),
            AwsVerdict::Freeze { .. }
        ));
        assert!(matches!(
            cfg.evaluate(&op("s3", "b.s3.amazonaws.com", Some("DeleteBucket"))),
            AwsVerdict::Freeze { .. }
        ));
        assert!(matches!(
            cfg.evaluate(&op(
                "ec2",
                "ec2.us-east-1.amazonaws.com",
                Some("TerminateInstances")
            )),
            AwsVerdict::Freeze { .. }
        ));
        assert_eq!(
            cfg.evaluate(&op("s3", "b.s3.amazonaws.com", Some("GetObject"))),
            AwsVerdict::Defer
        );
        assert_eq!(
            cfg.evaluate(&op("lambda", "lambda.us-east-1.amazonaws.com", None)),
            AwsVerdict::Defer
        );
        // A lying scope service cannot dodge the host-derived classification.
        assert!(matches!(
            cfg.evaluate(&op("s3", "iam.amazonaws.com", Some("ListUsers"))),
            AwsVerdict::Freeze { .. }
        ));
    }

    #[test]
    fn credential_returning_actions_cannot_be_unblocked() {
        let cfg = AwsConfig {
            escalate: Vec::new(),
            ..AwsConfig::default()
        };
        assert!(matches!(
            cfg.evaluate(&op(
                "sts",
                "sts.amazonaws.com",
                Some("AssumeRoleWithWebIdentity")
            )),
            AwsVerdict::Deny { .. }
        ));
    }

    #[test]
    fn allowed_services_and_deny_lists() {
        let cfg = AwsConfig {
            allowed_services: vec!["s3".to_owned()],
            deny: vec!["s3:PutObject".to_owned()],
            ..AwsConfig::default()
        };
        assert!(matches!(
            cfg.evaluate(&op(
                "dynamodb",
                "dynamodb.us-east-1.amazonaws.com",
                Some("GetItem")
            )),
            AwsVerdict::Deny { .. }
        ));
        assert!(matches!(
            cfg.evaluate(&op("s3", "b.s3.amazonaws.com", Some("PutObject"))),
            AwsVerdict::Deny { .. }
        ));
        assert_eq!(
            cfg.evaluate(&op("s3", "b.s3.amazonaws.com", Some("GetObject"))),
            AwsVerdict::Defer
        );
    }

    #[test]
    fn config_validation() {
        assert!(AwsConfig::default().validate().is_ok());
        for bad in [
            AwsConfig {
                credentials: "AWS".to_owned(),
                ..AwsConfig::default()
            },
            AwsConfig {
                escalate: vec!["iam".to_owned()],
                ..AwsConfig::default()
            },
            AwsConfig {
                deny: vec!["IAM:x".to_owned()],
                ..AwsConfig::default()
            },
            AwsConfig {
                deny: vec!["iam:a b".to_owned()],
                ..AwsConfig::default()
            },
            AwsConfig {
                allowed_services: vec!["s*".to_owned()],
                ..AwsConfig::default()
            },
            AwsConfig {
                extra_hosts: vec!["*.local".to_owned()],
                ..AwsConfig::default()
            },
        ] {
            assert!(bad.validate().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn glob_matching() {
        assert!(glob_match("*", ""));
        assert!(glob_match("Delete*", "deletetable"));
        assert!(glob_match("AssumeRole*", "AssumeRoleWithSAML"));
        assert!(!glob_match("AssumeRole*", "GetCallerIdentity"));
        assert!(glob_match("*Bucket*", "PutBucketPolicy"));
        assert!(!glob_match("a", ""));
    }

    #[test]
    fn parses_credentials_without_leaking() {
        let c =
            parse_aws_credentials("AKIAIOSFODNN7EXAMPLE:wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
                .expect("colon form");
        assert_eq!(c.access_key_id.expose(), "AKIAIOSFODNN7EXAMPLE");
        assert!(c.session_token.is_none());
        let c = parse_aws_credentials(
            r#"{"AccessKeyId":"ASIAIOSFODNN7EXAMPLE","SecretAccessKey":"abc/def+ghi","SessionToken":"tok=="}"#,
        )
        .expect("json form");
        assert_eq!(
            c.session_token.as_ref().map(SecretValue::expose),
            Some("tok==")
        );
        for bad in [
            "",
            "AKIAIOSFODNN7EXAMPLE",
            "short:secret",
            "AKIAIOSFODNN7EXAMPLE:",
            "AKIAIOSFODNN7EXAMPLE:a b",
            "AKIAIOSFODNN7EXAMPLE:s:t:u",
            "{\"access_key_id\":\"AKIAIOSFODNN7EXAMPLE\"}",
            "{not json",
        ] {
            let err = parse_aws_credentials(bad).expect_err(bad);
            assert!(!err.to_string().contains("EXAMPLE"), "{err}");
        }
    }

    #[test]
    fn ghost_credentials_are_valid_and_distinct() {
        let a = ghost_access_key_id_for("HYP_GHOST_AWS");
        assert_eq!(a, ghost_access_key_id_for("HYP_GHOST_AWS"));
        assert_ne!(a, ghost_access_key_id_for("HYP_GHOST_AWS_PROD"));
        assert!(is_valid_access_key_id(&a));
        assert_eq!(a.len(), 20);
        let s1 = generate_ghost_secret_access_key();
        let s2 = generate_ghost_secret_access_key();
        assert_eq!(s1.len(), 40);
        assert_ne!(*s1, *s2);
    }

    #[test]
    fn aws_table_parses_from_policy_toml_and_rejects_bad_entries() {
        let engine = crate::policy::PolicyEngine::from_toml(
            r#"
            version = 1
            [aws]
            enabled = true
            credentials = "HYP_GHOST_AWS_PROD"
            allowed_services = ["s3", "sts"]
            escalate = ["s3:Delete*"]
            deny = ["s3:PutBucketPolicy"]
            extra_hosts = ["localhost"]
            "#,
        )
        .expect("valid [aws]");
        assert!(engine.aws().enabled);
        assert_eq!(engine.aws().credentials, "HYP_GHOST_AWS_PROD");
        // Defaults when the table is absent: opt-in off, default escalations present.
        let default = crate::policy::PolicyEngine::from_toml("version = 1").expect("default");
        assert!(!default.aws().enabled);
        assert!(default.aws().escalate.iter().any(|p| p == "iam:*"));
        for bad in [
            "version = 1\n[aws]\nunknown = 1",
            "version = 1\n[aws]\nescalate = [\"iam\"]",
            "version = 1\n[aws]\ncredentials = \"AWS\"",
        ] {
            assert!(
                crate::policy::PolicyEngine::from_toml(bad).is_err(),
                "{bad}"
            );
        }
    }

    proptest! {
        #[test]
        fn credential_parser_never_panics(s in ".{0,300}") {
            let _ = parse_aws_credentials(&s);
        }

        #[test]
        fn classifier_never_panics(
            path in "[ -~]{0,120}",
            query in "[ -~]{0,120}",
            target in "[ -~]{0,60}",
            body in proptest::collection::vec(any::<u8>(), 0..200),
        ) {
            let headers = vec![
                ("x-amz-target".to_owned(), target),
                ("content-type".to_owned(), "application/x-www-form-urlencoded".to_owned()),
            ];
            let op = classify_aws_request("s3", "b.s3.amazonaws.com", "DELETE", &path, Some(&query), &headers, &body);
            let _ = AwsConfig::default().evaluate(&op);
        }

        #[test]
        fn glob_star_matches_everything(s in "[a-zA-Z0-9]{0,40}") {
            prop_assert!(glob_match("*", &s));
            prop_assert!(glob_match(&s, &s));
        }
    }
}
