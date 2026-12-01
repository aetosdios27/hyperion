use std::fmt;
use std::str::FromStr;

use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::ghost::{SecretValue, host_matches_pattern};
use crate::policy::{RequestMeta, normalize_host};

pub const LEASE_ID_PREFIX: &str = "lease_";
pub const LEASE_TOKEN_PREFIX: &str = "hyp_lease_";
pub const MAX_SUBJECT_LEN: usize = 128;
pub const MAX_SCOPES_PER_LEASE: usize = 64;

const LEASE_ID_RANDOM_BYTES: usize = 16;
const LEASE_TOKEN_RANDOM_BYTES: usize = 32;
const MAX_CUSTOM_HOST_LEN: usize = 253;
const MAX_CUSTOM_PATH_LEN: usize = 512;
const SHA256_HEX_LEN: usize = 64;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum LeaseError {
    #[error("invalid capability scope '{input}': {reason}")]
    InvalidScope { input: String, reason: String },

    #[error("lease subject must not be empty")]
    EmptySubject,

    #[error("lease subject length {len} exceeds maximum {max} characters")]
    SubjectTooLong { len: usize, max: usize },

    #[error("lease subject must not contain control characters")]
    InvalidSubjectCharacters,

    #[error("lease must specify at least one capability scope")]
    EmptyScopes,

    #[error("lease specifies {count} scopes, exceeding maximum {max}")]
    TooManyScopes { count: usize, max: usize },

    #[error("lease ttl_ms must be greater than 0")]
    InvalidTtl,

    #[error("lease expiration timestamp overflows u64")]
    TimestampOverflow,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CapabilityScope {
    GithubRead,
    GithubPr,
    StripeRead,
    StripeWrite,
    VercelPreview,
    VercelProd,
    CloudflareRead,
    ResendSend,
    Custom {
        host: String,
        methods: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path_prefix: Option<String>,
    },
}

impl CapabilityScope {
    /// Parses a capability scope string such as `github:read`, `stripe:write`,
    /// or `custom:api.example.com:GET,POST:/v1`.
    pub fn parse(s: &str) -> Result<Self, LeaseError> {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Err(LeaseError::InvalidScope {
                input: s.to_owned(),
                reason: "scope cannot be empty".to_owned(),
            });
        }

        let lowered = trimmed.to_ascii_lowercase();
        match lowered.as_str() {
            "github:read" => return Ok(Self::GithubRead),
            "github:pr" => return Ok(Self::GithubPr),
            "stripe:read" => return Ok(Self::StripeRead),
            "stripe:write" => return Ok(Self::StripeWrite),
            "vercel:preview" => return Ok(Self::VercelPreview),
            "vercel:prod" => return Ok(Self::VercelProd),
            "cloudflare:read" => return Ok(Self::CloudflareRead),
            "resend:send" => return Ok(Self::ResendSend),
            _ => {}
        }

        if let Some(rest) = strip_ascii_prefix_ignore_case(trimmed, "custom:") {
            let mut parts = rest.splitn(3, ':');
            let raw_host = parts.next().unwrap_or("");
            let raw_methods = parts.next().ok_or_else(|| LeaseError::InvalidScope {
                input: s.to_owned(),
                reason: "custom scope must have format custom:<host>:<METHODS>[:<path_prefix>]"
                    .to_owned(),
            })?;
            let raw_path = parts.next();

            let host = validate_custom_host_pattern(raw_host).map_err(|reason| {
                LeaseError::InvalidScope {
                    input: s.to_owned(),
                    reason,
                }
            })?;

            let methods = validate_custom_methods(raw_methods).map_err(|reason| {
                LeaseError::InvalidScope {
                    input: s.to_owned(),
                    reason,
                }
            })?;

            let path_prefix = match raw_path {
                Some(prefix) => Some(validate_custom_path_prefix(prefix).map_err(|reason| {
                    LeaseError::InvalidScope {
                        input: s.to_owned(),
                        reason,
                    }
                })?),
                None => None,
            };

            return Ok(Self::Custom {
                host,
                methods,
                path_prefix,
            });
        }

        Err(LeaseError::InvalidScope {
            input: s.to_owned(),
            reason: "unknown capability scope".to_owned(),
        })
    }

    /// Validates that a `CapabilityScope` (including manually constructed `Custom` variants)
    /// satisfies all domain invariants.
    pub fn validate(&self) -> Result<(), LeaseError> {
        let Self::Custom {
            host,
            methods,
            path_prefix,
        } = self
        else {
            return Ok(());
        };

        validate_custom_host_pattern(host).map_err(|reason| LeaseError::InvalidScope {
            input: self.to_string(),
            reason,
        })?;

        if methods.is_empty() {
            return Err(LeaseError::InvalidScope {
                input: self.to_string(),
                reason: "custom scope must specify at least one HTTP method".to_owned(),
            });
        }
        for method in methods {
            if !is_valid_http_method(method) {
                return Err(LeaseError::InvalidScope {
                    input: self.to_string(),
                    reason: format!("invalid HTTP method '{method}'"),
                });
            }
        }

        if let Some(prefix) = path_prefix {
            validate_custom_path_prefix(prefix).map_err(|reason| LeaseError::InvalidScope {
                input: self.to_string(),
                reason,
            })?;
        }

        Ok(())
    }

    /// Returns `true` if `req` is permitted by this capability scope.
    ///
    /// Strictly fails closed on malformed hostnames, methods, or paths.
    pub fn matches(&self, req: &RequestMeta) -> bool {
        let Some(host) = validate_request_host(&req.host) else {
            return false;
        };
        let method = req.method.trim().to_ascii_uppercase();
        if !is_valid_http_method(&method) {
            return false;
        }
        let Some(clean_path) = validate_request_path(&req.path) else {
            return false;
        };

        match self {
            Self::GithubRead => {
                host_matches_pattern(&host, "api.github.com")
                    && matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS")
            }
            Self::GithubPr => {
                if !host_matches_pattern(&host, "api.github.com") {
                    return false;
                }
                matches_github_pr(&method, clean_path)
            }
            Self::StripeRead => {
                host_matches_pattern(&host, "api.stripe.com")
                    && matches!(method.as_str(), "GET" | "HEAD")
                    && path_matches_prefix(clean_path, "/v1")
            }
            Self::StripeWrite => {
                host_matches_pattern(&host, "api.stripe.com")
                    && matches!(
                        method.as_str(),
                        "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE"
                    )
                    && path_matches_prefix(clean_path, "/v1")
            }
            Self::VercelPreview => {
                // Vercel's `POST /v<N>/deployments` has no request-only discriminator that
                // guarantees a non-production target (omitted `target` can still classify as
                // production), so `vercel:preview` fails closed to deployment reads only.
                host_matches_pattern(&host, "api.vercel.com")
                    && matches!(method.as_str(), "GET" | "HEAD")
                    && is_vercel_deployments_path(clean_path)
            }
            Self::VercelProd => {
                host_matches_pattern(&host, "api.vercel.com")
                    && matches!(
                        method.as_str(),
                        "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE"
                    )
            }
            Self::CloudflareRead => {
                host_matches_pattern(&host, "api.cloudflare.com")
                    && matches!(method.as_str(), "GET" | "HEAD")
                    && path_matches_prefix(clean_path, "/client/v4")
            }
            Self::ResendSend => {
                host_matches_pattern(&host, "api.resend.com")
                    && method == "POST"
                    && matches!(clean_path, "/emails" | "/emails/batch")
            }
            Self::Custom {
                host: pattern,
                methods,
                path_prefix,
            } => {
                if validate_custom_host_pattern(pattern).is_err() || methods.is_empty() {
                    return false;
                }
                if !host_matches_pattern(&host, pattern) {
                    return false;
                }
                if !methods
                    .iter()
                    .any(|m| is_valid_http_method(m) && m.eq_ignore_ascii_case(&method))
                {
                    return false;
                }
                match path_prefix {
                    Some(prefix) => {
                        validate_custom_path_prefix(prefix).is_ok()
                            && path_matches_prefix(clean_path, prefix)
                    }
                    None => true,
                }
            }
        }
    }
}

impl fmt::Display for CapabilityScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GithubRead => f.write_str("github:read"),
            Self::GithubPr => f.write_str("github:pr"),
            Self::StripeRead => f.write_str("stripe:read"),
            Self::StripeWrite => f.write_str("stripe:write"),
            Self::VercelPreview => f.write_str("vercel:preview"),
            Self::VercelProd => f.write_str("vercel:prod"),
            Self::CloudflareRead => f.write_str("cloudflare:read"),
            Self::ResendSend => f.write_str("resend:send"),
            Self::Custom {
                host,
                methods,
                path_prefix,
            } => {
                write!(f, "custom:{host}:{}", methods.join(","))?;
                if let Some(prefix) = path_prefix {
                    write!(f, ":{prefix}")?;
                }
                Ok(())
            }
        }
    }
}

impl FromStr for CapabilityScope {
    type Err = LeaseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseStatus {
    Active,
    Revoked,
    Expired,
}

impl LeaseStatus {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Revoked => "revoked",
            Self::Expired => "expired",
        }
    }
}

impl fmt::Display for LeaseStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lease {
    pub id: String,
    pub subject: String,
    pub scopes: Vec<CapabilityScope>,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub revoked_at_ms: Option<u64>,
    pub token_hash: String,
}

impl Lease {
    /// Returns the lifecycle status of this lease at `now_ms`.
    ///
    /// Revocation takes precedence over expiration. Expiration is inclusive (`now_ms >= expires_at_ms`).
    pub const fn status_at(&self, now_ms: u64) -> LeaseStatus {
        if self.revoked_at_ms.is_some() {
            LeaseStatus::Revoked
        } else if now_ms >= self.expires_at_ms {
            LeaseStatus::Expired
        } else {
            LeaseStatus::Active
        }
    }

    /// Evaluates whether this lease authorizes `req` at `now_ms`.
    ///
    /// Strictly fails closed: if the lease is revoked or expired (`now_ms >= expires_at_ms`),
    /// always returns `LeaseDecision::Deny` regardless of scopes.
    pub fn evaluate(&self, req: &RequestMeta, now_ms: u64) -> LeaseDecision {
        match self.status_at(now_ms) {
            LeaseStatus::Revoked => {
                return LeaseDecision::Deny {
                    reason: LeaseDenyReason::Revoked,
                };
            }
            LeaseStatus::Expired => {
                return LeaseDecision::Deny {
                    reason: LeaseDenyReason::Expired,
                };
            }
            LeaseStatus::Active => {}
        }

        for scope in &self.scopes {
            if scope.matches(req) {
                return LeaseDecision::Allow {
                    matched_scope: scope.to_string(),
                };
            }
        }

        LeaseDecision::Deny {
            reason: LeaseDenyReason::ScopeMismatch,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseMintResult {
    pub lease: Lease,
    pub token: SecretValue,
}

/// Reason a verified [`Lease`] denied an outbound request during lifecycle/scope evaluation.
///
/// Callers must verify the presented lease token (e.g. via [`verify_lease_token`]) before
/// calling [`Lease::evaluate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseDenyReason {
    Revoked,
    Expired,
    ScopeMismatch,
}

impl LeaseDenyReason {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Revoked => "revoked",
            Self::Expired => "expired",
            Self::ScopeMismatch => "scope_mismatch",
        }
    }
}

impl fmt::Display for LeaseDenyReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum LeaseDecision {
    Allow { matched_scope: String },
    Deny { reason: LeaseDenyReason },
}

/// Mints a new capability lease with a cryptographically random 32-byte opaque token
/// prefixed with `hyp_lease_`.
///
/// The returned `Lease` stores only the SHA-256 hex digest (`token_hash`); the raw token
/// is returned once in `LeaseMintResult::token` as a zeroizing `SecretValue`.
pub fn mint_lease(
    subject: impl Into<String>,
    scopes: Vec<CapabilityScope>,
    ttl_ms: u64,
    now_ms: u64,
) -> Result<LeaseMintResult, LeaseError> {
    let raw_subject = subject.into();
    let trimmed_subject = raw_subject.trim();
    if trimmed_subject.is_empty() {
        return Err(LeaseError::EmptySubject);
    }
    if trimmed_subject.chars().count() > MAX_SUBJECT_LEN {
        return Err(LeaseError::SubjectTooLong {
            len: trimmed_subject.chars().count(),
            max: MAX_SUBJECT_LEN,
        });
    }
    if trimmed_subject.chars().any(char::is_control) {
        return Err(LeaseError::InvalidSubjectCharacters);
    }

    if scopes.is_empty() {
        return Err(LeaseError::EmptyScopes);
    }
    if scopes.len() > MAX_SCOPES_PER_LEASE {
        return Err(LeaseError::TooManyScopes {
            count: scopes.len(),
            max: MAX_SCOPES_PER_LEASE,
        });
    }
    for scope in &scopes {
        scope.validate()?;
    }

    if ttl_ms == 0 {
        return Err(LeaseError::InvalidTtl);
    }
    let expires_at_ms = now_ms
        .checked_add(ttl_ms)
        .ok_or(LeaseError::TimestampOverflow)?;

    let mut id_bytes = [0u8; LEASE_ID_RANDOM_BYTES];
    OsRng.fill_bytes(&mut id_bytes);
    let id = format!("{LEASE_ID_PREFIX}{}", encode_hex(&id_bytes));

    let mut token_bytes = Zeroizing::new([0u8; LEASE_TOKEN_RANDOM_BYTES]);
    OsRng.fill_bytes(token_bytes.as_mut());
    let mut raw_token = Zeroizing::new(String::with_capacity(
        LEASE_TOKEN_PREFIX.len() + LEASE_TOKEN_RANDOM_BYTES * 2,
    ));
    raw_token.push_str(LEASE_TOKEN_PREFIX);
    push_hex(&mut raw_token, token_bytes.as_slice());

    let token_hash = hash_lease_token(raw_token.as_str());
    let token = SecretValue::new(raw_token.as_str());

    let lease = Lease {
        id,
        subject: trimmed_subject.to_owned(),
        scopes,
        created_at_ms: now_ms,
        expires_at_ms,
        revoked_at_ms: None,
        token_hash,
    };

    Ok(LeaseMintResult { lease, token })
}

/// Computes the lowercase hex SHA-256 digest of a raw lease token.
pub fn hash_lease_token(token: &str) -> String {
    let digest = Sha256::digest(token.as_bytes());
    encode_hex(&digest)
}

/// Verifies a presented lease token against a stored SHA-256 hex digest using
/// constant-time comparison.
pub fn verify_lease_token(presented: &str, stored_hash: &str) -> bool {
    if presented.is_empty() || !is_valid_sha256_hex(stored_hash) {
        return false;
    }
    let computed = hash_lease_token(presented);
    computed.len() == stored_hash.len()
        && computed
            .as_bytes()
            .ct_eq(stored_hash.as_bytes())
            .unwrap_u8()
            == 1
}

/// Returns `true` if `token` has the exact shape [`mint_lease`] produces:
/// `hyp_lease_` followed by 64 lowercase hex characters.
///
/// This is a cheap syntactic pre-check only; it never proves the token is known.
pub fn is_well_formed_lease_token(token: &str) -> bool {
    token.strip_prefix(LEASE_TOKEN_PREFIX).is_some_and(|rest| {
        rest.len() == LEASE_TOKEN_RANDOM_BYTES * 2
            && rest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == SHA256_HEX_LEN && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    push_hex(&mut out, bytes);
    out
}

fn push_hex(out: &mut String, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
}

fn strip_ascii_prefix_ignore_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

fn is_valid_http_method(method: &str) -> bool {
    !method.is_empty() && method.len() <= 16 && method.bytes().all(|b| b.is_ascii_alphabetic())
}

fn validate_custom_host_pattern(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    let trimmed = trimmed.trim_end_matches('.');
    if trimmed.is_empty() {
        return Err("host pattern cannot be empty".to_owned());
    }
    if trimmed.len() > MAX_CUSTOM_HOST_LEN {
        return Err(format!("host pattern exceeds {MAX_CUSTOM_HOST_LEN} bytes"));
    }

    let check_part = if let Some(suffix) = trimmed.strip_prefix("*.") {
        if suffix.is_empty() || suffix.contains('*') {
            return Err("wildcard host pattern must be in '*.example.com' form".to_owned());
        }
        suffix
    } else {
        if trimmed.contains('*') {
            return Err("wildcard host pattern must start with '*.'".to_owned());
        }
        trimmed
    };

    if !is_valid_dns_hostname(check_part) {
        return Err(format!("invalid host pattern '{raw}'"));
    }

    Ok(trimmed.to_owned())
}

fn validate_custom_methods(raw: &str) -> Result<Vec<String>, String> {
    let mut methods = Vec::new();
    for part in raw.split(',') {
        let method = part.trim().to_ascii_uppercase();
        if !is_valid_http_method(&method) {
            return Err(format!("invalid HTTP method '{part}'"));
        }
        if !methods.contains(&method) {
            methods.push(method);
        }
    }
    if methods.is_empty() {
        return Err("custom scope must specify at least one HTTP method".to_owned());
    }
    Ok(methods)
}

fn validate_custom_path_prefix(raw: &str) -> Result<String, String> {
    if raw.is_empty() {
        return Err("path prefix cannot be empty".to_owned());
    }
    if raw.len() > MAX_CUSTOM_PATH_LEN {
        return Err(format!("path prefix exceeds {MAX_CUSTOM_PATH_LEN} bytes"));
    }
    if !raw.starts_with('/') {
        return Err("path prefix must start with '/'".to_owned());
    }
    if raw
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '?' | '#' | '\\'))
    {
        return Err("path prefix contains disallowed characters".to_owned());
    }
    if has_path_traversal(raw) {
        return Err("path prefix must not contain path traversal segments".to_owned());
    }
    Ok(raw.to_owned())
}

fn validate_request_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_CUSTOM_HOST_LEN + 6
        || trimmed.chars().any(|c| {
            c.is_control() || c.is_whitespace() || matches!(c, '/' | '?' | '#' | '@' | '\\')
        })
    {
        return None;
    }

    if trimmed.starts_with('[') && !trimmed.contains(']') {
        return None;
    }

    // Reject host:non-numeric-port (e.g., "api.github.com:abc")
    if !trimmed.starts_with('[')
        && let Some((_, port)) = trimmed.split_once(':')
        && (port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }

    let normalized = normalize_host(trimmed);
    if normalized.is_empty() {
        return None;
    }
    if normalized.starts_with('[') {
        if !normalized.ends_with(']') || normalized.len() <= 2 {
            return None;
        }
        return Some(normalized);
    }

    if !is_valid_dns_hostname(&normalized) {
        return None;
    }
    Some(normalized)
}

fn is_valid_dns_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > MAX_CUSTOM_HOST_LEN {
        return false;
    }
    if host.starts_with('.') || host.ends_with('.') {
        return false;
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return false;
        }
    }
    true
}

fn validate_request_path(raw: &str) -> Option<&str> {
    if raw.is_empty() || !raw.starts_with('/') {
        return None;
    }
    if raw
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
    {
        return None;
    }
    let without_fragment = raw.split('#').next().unwrap_or(raw);
    let clean_path = without_fragment
        .split('?')
        .next()
        .unwrap_or(without_fragment);
    if !clean_path.starts_with('/') || has_path_traversal(clean_path) {
        return None;
    }
    Some(clean_path)
}

fn has_path_traversal(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    if lower.contains("%2e") || lower.contains("%2f") || lower.contains("%5c") {
        return true;
    }
    path.split('/').any(|seg| seg == "." || seg == "..")
}

fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if !prefix.starts_with('/') || !path.starts_with('/') {
        return false;
    }
    if prefix == "/" {
        return true;
    }
    if prefix.ends_with('/') {
        return path.starts_with(prefix);
    }
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Matches GitHub PR operations on `api.github.com` strictly under `/repos/{owner}/{repo}/pulls`
/// while explicitly denying destructive operations (`DELETE`), PR merges, and shared `/issues/`
/// comment routes whose resource type cannot be established from the path alone.
fn matches_github_pr(method: &str, clean_path: &str) -> bool {
    let segments: Vec<&str> = clean_path.split('/').filter(|s| !s.is_empty()).collect();
    // Expect `/repos/{owner}/{repo}/pulls...`
    if segments.len() < 4 || segments[0] != "repos" || segments[3] != "pulls" {
        return false;
    }

    // Never allow PR merge under `github:pr`
    if segments.len() >= 6 && segments[5] == "merge" {
        return false;
    }
    matches!(method, "GET" | "HEAD" | "POST" | "PATCH")
}

fn is_vercel_deployments_path(clean_path: &str) -> bool {
    let segments: Vec<&str> = clean_path.split('/').filter(|s| !s.is_empty()).collect();
    if segments.len() < 2 {
        return false;
    }
    let version = segments[0];
    let is_version = version.starts_with('v')
        && version.len() >= 2
        && version[1..].bytes().all(|b| b.is_ascii_digit());
    is_version && segments[1] == "deployments"
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    fn req(method: &str, host: &str, path: &str) -> RequestMeta {
        RequestMeta {
            method: method.to_owned(),
            host: host.to_owned(),
            path: path.to_owned(),
            headers: BTreeMap::new(),
            body_text: None,
        }
    }

    fn req_with_body(method: &str, host: &str, path: &str, body: &str) -> RequestMeta {
        RequestMeta {
            method: method.to_owned(),
            host: host.to_owned(),
            path: path.to_owned(),
            headers: BTreeMap::new(),
            body_text: Some(body.to_owned()),
        }
    }

    #[test]
    fn parses_and_displays_all_builtin_and_custom_scopes() {
        let builtins = [
            ("github:read", CapabilityScope::GithubRead),
            ("GITHUB:PR", CapabilityScope::GithubPr),
            ("stripe:read", CapabilityScope::StripeRead),
            ("stripe:write", CapabilityScope::StripeWrite),
            ("vercel:preview", CapabilityScope::VercelPreview),
            ("vercel:prod", CapabilityScope::VercelProd),
            ("cloudflare:read", CapabilityScope::CloudflareRead),
            ("resend:send", CapabilityScope::ResendSend),
        ];

        for (raw, expected) in builtins {
            let parsed = CapabilityScope::parse(raw).expect("parse builtin");
            assert_eq!(parsed, expected);
            assert_eq!(parsed.to_string(), raw.to_ascii_lowercase());
            assert_eq!(
                CapabilityScope::from_str(&parsed.to_string()).expect("roundtrip"),
                expected
            );
        }

        let custom = CapabilityScope::parse("custom:API.Example.COM:get,post,GET:/v1/items")
            .expect("parse custom");
        assert_eq!(
            custom,
            CapabilityScope::Custom {
                host: "api.example.com".to_owned(),
                methods: vec!["GET".to_owned(), "POST".to_owned()],
                path_prefix: Some("/v1/items".to_owned()),
            }
        );
        assert_eq!(
            custom.to_string(),
            "custom:api.example.com:GET,POST:/v1/items"
        );

        let custom_no_path =
            CapabilityScope::parse("custom:*.example.com:GET").expect("parse wildcard custom");
        assert_eq!(custom_no_path.to_string(), "custom:*.example.com:GET");
    }

    #[test]
    fn rejects_malformed_scopes() {
        let invalid = [
            "",
            "   ",
            "unknown:scope",
            "github:admin",
            "custom:",
            "custom:api.example.com",
            "custom:api.example.com:",
            "custom::GET",
            "custom:*. :GET",
            "custom:*:GET",
            "custom:a*b.com:GET",
            "custom:api.example.com:GET:relative/path",
            "custom:api.example.com:GET:/v1/../secret",
            "custom:api.example.com:GET:/v1?foo=bar",
            "custom:api.example.com:GET123:/v1",
            "custom:api.example.com:GET:/v1/%2e%2e/secret",
        ];

        for raw in invalid {
            assert!(
                CapabilityScope::parse(raw).is_err(),
                "expected '{raw}' to fail parsing"
            );
        }
    }

    #[test]
    fn matches_all_builtin_scopes_and_fails_closed_on_malformed_requests() {
        // github:read
        assert!(CapabilityScope::GithubRead.matches(&req("GET", "api.github.com", "/repos/a/b")));
        assert!(CapabilityScope::GithubRead.matches(&req("HEAD", "API.GITHUB.COM:443", "/user")));
        assert!(!CapabilityScope::GithubRead.matches(&req("POST", "api.github.com", "/repos/a/b")));
        assert!(!CapabilityScope::GithubRead.matches(&req("GET", "evil.github.com", "/repos/a/b")));

        // github:pr
        assert!(CapabilityScope::GithubPr.matches(&req(
            "POST",
            "api.github.com",
            "/repos/org/repo/pulls"
        )));
        assert!(CapabilityScope::GithubPr.matches(&req(
            "PATCH",
            "api.github.com",
            "/repos/org/repo/pulls/42"
        )));
        // github:pr denies shared /issues/ comment writes, merge, delete, and releases
        assert!(!CapabilityScope::GithubPr.matches(&req(
            "POST",
            "api.github.com",
            "/repos/org/repo/issues/42/comments"
        )));
        assert!(!CapabilityScope::GithubPr.matches(&req(
            "PUT",
            "api.github.com",
            "/repos/org/repo/pulls/42/merge"
        )));
        assert!(!CapabilityScope::GithubPr.matches(&req(
            "DELETE",
            "api.github.com",
            "/repos/org/repo"
        )));
        assert!(!CapabilityScope::GithubPr.matches(&req(
            "POST",
            "api.github.com",
            "/repos/org/repo/releases"
        )));

        // stripe:read & stripe:write
        assert!(CapabilityScope::StripeRead.matches(&req("GET", "api.stripe.com", "/v1/charges")));
        assert!(!CapabilityScope::StripeRead.matches(&req(
            "POST",
            "api.stripe.com",
            "/v1/charges"
        )));
        assert!(!CapabilityScope::StripeRead.matches(&req(
            "GET",
            "api.stripe.com",
            "/v10/charges"
        )));
        assert!(CapabilityScope::StripeWrite.matches(&req(
            "POST",
            "api.stripe.com",
            "/v1/charges"
        )));

        // vercel:preview fails closed to deployment reads only (POST cannot guarantee preview);
        // vercel:prod allows full deployment writes.
        assert!(!CapabilityScope::VercelPreview.matches(&req(
            "POST",
            "api.vercel.com",
            "/v13/deployments"
        )));
        assert!(!CapabilityScope::VercelPreview.matches(&req_with_body(
            "POST",
            "api.vercel.com",
            "/v13/deployments",
            r#"{"name":"app"}"#
        )));
        assert!(!CapabilityScope::VercelPreview.matches(&req_with_body(
            "POST",
            "api.vercel.com",
            "/v13/deployments",
            r#"{"name":"app","target":"preview"}"#
        )));
        assert!(!CapabilityScope::VercelPreview.matches(&req(
            "GET",
            "api.vercel.com",
            "/v9/projects/prj_1/env"
        )));
        assert!(CapabilityScope::VercelPreview.matches(&req(
            "GET",
            "api.vercel.com",
            "/v13/deployments/dpl_1"
        )));
        assert!(CapabilityScope::VercelProd.matches(&req_with_body(
            "POST",
            "api.vercel.com",
            "/v13/deployments",
            r#"{"name":"app","target":"production"}"#
        )));

        // resend:send allows exact send routes only, never cancel
        assert!(CapabilityScope::ResendSend.matches(&req("POST", "api.resend.com", "/emails")));
        assert!(CapabilityScope::ResendSend.matches(&req(
            "POST",
            "api.resend.com",
            "/emails/batch"
        )));
        assert!(!CapabilityScope::ResendSend.matches(&req(
            "POST",
            "api.resend.com",
            "/emails/em_123/cancel"
        )));

        // cloudflare:read
        assert!(CapabilityScope::CloudflareRead.matches(&req(
            "GET",
            "api.cloudflare.com",
            "/client/v4/zones"
        )));
        assert!(!CapabilityScope::CloudflareRead.matches(&req(
            "POST",
            "api.cloudflare.com",
            "/client/v4/zones"
        )));

        // resend:send
        assert!(CapabilityScope::ResendSend.matches(&req("POST", "api.resend.com", "/emails")));
        assert!(!CapabilityScope::ResendSend.matches(&req("GET", "api.resend.com", "/emails")));
        assert!(!CapabilityScope::ResendSend.matches(&req(
            "POST",
            "api.resend.com",
            "/emails_evil"
        )));

        // Custom scope with wildcard host and segment-aware path prefix
        let custom = CapabilityScope::parse("custom:*.internal.test:GET,POST:/v1/jobs")
            .expect("custom scope");
        assert!(custom.matches(&req("GET", "api.internal.test", "/v1/jobs")));
        assert!(custom.matches(&req(
            "POST",
            "worker.internal.test:8443",
            "/v1/jobs/123?ok=1"
        )));
        assert!(!custom.matches(&req("GET", "internal.test", "/v1/jobs")));
        assert!(!custom.matches(&req("GET", "api.internal.test", "/v1/jobs_admin")));
        assert!(!custom.matches(&req("DELETE", "api.internal.test", "/v1/jobs/123")));

        // Malformed request metadata must ALWAYS fail closed
        let malformed_reqs = [
            req("GET", "", "/repos/a/b"),
            req("GET", "api.github.com@evil.com", "/repos/a/b"),
            req("GET", "api.github.com/foo", "/repos/a/b"),
            req("GET", "api.github.com:notaport", "/repos/a/b"),
            req("GET", "api.github.com", "repos/a/b"),
            req("GET", "api.github.com", "/repos/../admin"),
            req("GET", "api.github.com", "/repos/%2e%2e/admin"),
            req("", "api.github.com", "/repos/a/b"),
            req("GET POST", "api.github.com", "/repos/a/b"),
        ];
        for bad in malformed_reqs {
            assert!(
                !CapabilityScope::GithubRead.matches(&bad),
                "malformed request must fail closed: {bad:?}"
            );
        }
    }

    #[test]
    fn mint_verify_and_evaluate_lease_fail_closed() {
        let now = 1_700_000_000_000;
        let ttl = 60_000;
        let minted = mint_lease(
            "vps-7",
            vec![CapabilityScope::GithubRead, CapabilityScope::StripeRead],
            ttl,
            now,
        )
        .expect("mint lease");

        assert!(minted.lease.id.starts_with(LEASE_ID_PREFIX));
        assert!(minted.token.expose().starts_with(LEASE_TOKEN_PREFIX));
        assert_eq!(minted.lease.subject, "vps-7");
        assert_eq!(minted.lease.created_at_ms, now);
        assert_eq!(minted.lease.expires_at_ms, now + ttl);
        assert_eq!(minted.lease.revoked_at_ms, None);

        // Token never appears in Debug/Display or serialized Lease JSON
        assert_eq!(format!("{}", minted.token), "[REDACTED]");
        assert_eq!(format!("{:?}", minted.token), "[REDACTED]");
        let serialized = serde_json::to_string(&minted.lease).expect("serialize lease");
        assert!(!serialized.contains(minted.token.expose()));

        // Constant-time token verification
        assert!(verify_lease_token(
            minted.token.expose(),
            &minted.lease.token_hash
        ));
        let mut tampered = minted.token.expose().to_owned();
        let last = tampered.pop().expect("non-empty");
        tampered.push(if last == 'a' { 'b' } else { 'a' });
        assert!(!verify_lease_token(&tampered, &minted.lease.token_hash));
        assert!(!verify_lease_token("", &minted.lease.token_hash));
        assert!(!verify_lease_token(minted.token.expose(), "not-a-sha256"));

        // Syntactic shape check accepts minted tokens and nothing else
        assert!(is_well_formed_lease_token(minted.token.expose()));
        assert!(is_well_formed_lease_token(&tampered));
        assert!(!is_well_formed_lease_token(""));
        assert!(!is_well_formed_lease_token(LEASE_TOKEN_PREFIX));
        assert!(!is_well_formed_lease_token(
            &minted.token.expose().to_ascii_uppercase()
        ));
        assert!(!is_well_formed_lease_token(&format!(
            "{}0",
            minted.token.expose()
        )));
        assert!(!is_well_formed_lease_token(&format!(
            " {}",
            minted.token.expose()
        )));

        // Active lease allows matching scope and denies mismatch
        let gh_req = req("GET", "api.github.com", "/repos/org/repo");
        assert_eq!(
            minted.lease.evaluate(&gh_req, now + 1),
            LeaseDecision::Allow {
                matched_scope: "github:read".to_owned()
            }
        );

        let stripe_post = req("POST", "api.stripe.com", "/v1/charges");
        assert_eq!(
            minted.lease.evaluate(&stripe_post, now + 1),
            LeaseDecision::Deny {
                reason: LeaseDenyReason::ScopeMismatch
            }
        );

        // Fail closed at exact expiration boundary (now_ms == expires_at_ms) and after
        assert_eq!(minted.lease.status_at(now + ttl), LeaseStatus::Expired);
        assert_eq!(
            minted.lease.evaluate(&gh_req, now + ttl),
            LeaseDecision::Deny {
                reason: LeaseDenyReason::Expired
            }
        );
        assert_eq!(
            minted.lease.evaluate(&gh_req, now + ttl + 1),
            LeaseDecision::Deny {
                reason: LeaseDenyReason::Expired
            }
        );

        // Fail closed when revoked (even before expiration)
        let mut revoked = minted.lease.clone();
        revoked.revoked_at_ms = Some(now + 10);
        assert_eq!(revoked.status_at(now + 20), LeaseStatus::Revoked);
        assert_eq!(
            revoked.evaluate(&gh_req, now + 20),
            LeaseDecision::Deny {
                reason: LeaseDenyReason::Revoked
            }
        );
        // Revocation takes precedence even after expiration
        assert_eq!(revoked.status_at(now + ttl + 100), LeaseStatus::Revoked);
        assert_eq!(
            revoked.evaluate(&gh_req, now + ttl + 100),
            LeaseDecision::Deny {
                reason: LeaseDenyReason::Revoked
            }
        );
    }

    #[test]
    fn mint_lease_rejects_invalid_inputs() {
        assert_eq!(
            mint_lease("   ", vec![CapabilityScope::GithubRead], 1000, 100),
            Err(LeaseError::EmptySubject)
        );
        assert_eq!(
            mint_lease("bad\nsubject", vec![CapabilityScope::GithubRead], 1000, 100),
            Err(LeaseError::InvalidSubjectCharacters)
        );
        assert!(matches!(
            mint_lease(
                "a".repeat(MAX_SUBJECT_LEN + 1),
                vec![CapabilityScope::GithubRead],
                1000,
                100
            ),
            Err(LeaseError::SubjectTooLong { .. })
        ));
        assert_eq!(
            mint_lease("vps-1", vec![], 1000, 100),
            Err(LeaseError::EmptyScopes)
        );
        assert_eq!(
            mint_lease("vps-1", vec![CapabilityScope::GithubRead], 0, 100),
            Err(LeaseError::InvalidTtl)
        );
        assert_eq!(
            mint_lease("vps-1", vec![CapabilityScope::GithubRead], 10, u64::MAX),
            Err(LeaseError::TimestampOverflow)
        );
    }
}
