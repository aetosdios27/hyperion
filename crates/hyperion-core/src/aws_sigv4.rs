//! AWS Signature Version 4 (`AWS4-HMAC-SHA256`): strict, bounded parsing of the
//! `Authorization` header plus canonical-request construction and signing.
//!
//! Used by the AWS credential broker to (1) verify that a request was signed with the per-run
//! ghost secret and (2) re-sign it with the real credentials. Canonicalization mirrors the
//! official SDKs: S3 signs the on-wire path verbatim, every other service signs the
//! dot-segment-normalized, re-encoded path ("double encoding").

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroizing;

/// The only SigV4 algorithm the broker verifies and produces.
pub const AWS4_HMAC_SHA256: &str = "AWS4-HMAC-SHA256";
/// Payload-hash sentinel for unsigned bodies (kept as-is when re-signing).
pub const UNSIGNED_PAYLOAD: &str = "UNSIGNED-PAYLOAD";
/// aws-chunked body whose chunks carry no signatures (only a trailing checksum). The seed
/// signature covers the headers only, so re-signing the headers is sufficient.
pub const STREAMING_UNSIGNED_PAYLOAD_TRAILER: &str = "STREAMING-UNSIGNED-PAYLOAD-TRAILER";
/// Prefix shared by every `x-amz-content-sha256` value that means a chunked/streaming body.
pub const STREAMING_PAYLOAD_PREFIX: &str = "STREAMING-";

/// Upper bound on an `Authorization` header the broker will parse.
pub const MAX_AUTHORIZATION_BYTES: usize = 4096;
/// Upper bound on the number of signed headers.
pub const MAX_SIGNED_HEADERS: usize = 64;
/// Upper bound on query parameters in a canonical query string.
pub const MAX_QUERY_PARAMS: usize = 512;
/// Upper bound on a request path / query string the broker canonicalizes.
pub const MAX_CANONICAL_URI_BYTES: usize = 16 * 1024;
/// Upper bound on a single canonical header value.
pub const MAX_HEADER_VALUE_BYTES: usize = 16 * 1024;
/// AWS rejects signatures whose `x-amz-date` is more than 15 minutes off; so does the broker.
pub const MAX_CLOCK_SKEW_SECS: u64 = 15 * 60;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AwsSigError {
    #[error("malformed SigV4 Authorization header: {0}")]
    MalformedAuthorization(&'static str),
    #[error("unsupported AWS signing algorithm (only AWS4-HMAC-SHA256 is brokered)")]
    UnsupportedAlgorithm,
    #[error("malformed or missing x-amz-date")]
    MalformedDate,
    #[error("x-amz-date does not match the credential scope date")]
    ScopeDateMismatch,
    #[error("x-amz-date is outside the allowed clock skew")]
    ClockSkew,
    #[error("invalid percent-encoding in request {0}")]
    InvalidPercentEncoding(&'static str),
    #[error("request {0} exceeds the SigV4 broker bound")]
    TooLarge(&'static str),
    #[error("signed header '{0}' is missing from the request")]
    MissingSignedHeader(String),
    #[error("signed header '{0}' has a non-UTF-8 or oversized value")]
    InvalidHeaderValue(String),
    #[error("malformed AWS credentials: {0}")]
    MalformedCredentials(&'static str),
}

/// `Credential=<akid>/<yyyymmdd>/<region>/<service>/aws4_request`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialScope {
    pub access_key_id: String,
    pub date: String,
    pub region: String,
    pub service: String,
}

impl CredentialScope {
    /// `<date>/<region>/<service>/aws4_request` (no access key id).
    pub fn scope_string(&self) -> String {
        format!(
            "{}/{}/{}/aws4_request",
            self.date, self.region, self.service
        )
    }
}

/// Parsed `Authorization: AWS4-HMAC-SHA256 Credential=..., SignedHeaders=..., Signature=...`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigV4Authorization {
    pub scope: CredentialScope,
    /// Lower-case, strictly ascending, de-duplicated header names.
    pub signed_headers: Vec<String>,
    /// 64 lower-case hex characters.
    pub signature: String,
}

/// Returns `true` when an `Authorization` value claims any AWS signing scheme (SigV2 `AWS `,
/// SigV4, SigV4a). Used to decide whether a request to an AWS host carries AWS auth at all.
pub fn is_aws_authorization(value: &str) -> bool {
    let v = value.trim_start();
    v.starts_with("AWS4-") || v.starts_with("AWS ")
}

/// Strictly parses a SigV4 `Authorization` header. Every component must appear exactly once.
pub fn parse_sigv4_authorization(value: &str) -> Result<SigV4Authorization, AwsSigError> {
    if value.len() > MAX_AUTHORIZATION_BYTES {
        return Err(AwsSigError::TooLarge("Authorization header"));
    }
    let value = value.trim();
    let rest = match value.split_once(' ') {
        Some((alg, rest)) if alg == AWS4_HMAC_SHA256 => rest,
        Some((alg, _)) if alg.starts_with("AWS") => return Err(AwsSigError::UnsupportedAlgorithm),
        _ => return Err(AwsSigError::MalformedAuthorization("missing algorithm")),
    };

    let mut credential: Option<&str> = None;
    let mut signed_headers: Option<&str> = None;
    let mut signature: Option<&str> = None;
    for part in rest.split(',') {
        let part = part.trim();
        let (key, val) = part
            .split_once('=')
            .ok_or(AwsSigError::MalformedAuthorization("component without '='"))?;
        let slot = match key {
            "Credential" => &mut credential,
            "SignedHeaders" => &mut signed_headers,
            "Signature" => &mut signature,
            _ => return Err(AwsSigError::MalformedAuthorization("unknown component")),
        };
        if slot.replace(val).is_some() {
            return Err(AwsSigError::MalformedAuthorization("duplicate component"));
        }
    }
    let credential = credential.ok_or(AwsSigError::MalformedAuthorization("missing Credential"))?;
    let signed_headers =
        signed_headers.ok_or(AwsSigError::MalformedAuthorization("missing SignedHeaders"))?;
    let signature = signature.ok_or(AwsSigError::MalformedAuthorization("missing Signature"))?;

    let scope = parse_credential(credential)?;
    let signed_headers = parse_signed_headers(signed_headers)?;
    if signature.len() != 64
        || !signature
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(AwsSigError::MalformedAuthorization(
            "Signature must be 64 lower-case hex characters",
        ));
    }
    Ok(SigV4Authorization {
        scope,
        signed_headers,
        signature: signature.to_owned(),
    })
}

/// Parses `<akid>/<yyyymmdd>/<region>/<service>/aws4_request`.
pub fn parse_credential(credential: &str) -> Result<CredentialScope, AwsSigError> {
    let mut it = credential.split('/');
    let (Some(akid), Some(date), Some(region), Some(service), Some(term), None) = (
        it.next(),
        it.next(),
        it.next(),
        it.next(),
        it.next(),
        it.next(),
    ) else {
        return Err(AwsSigError::MalformedAuthorization(
            "Credential must have five '/'-separated parts",
        ));
    };
    if term != "aws4_request" {
        return Err(AwsSigError::MalformedAuthorization(
            "Credential must end in aws4_request",
        ));
    }
    if !is_valid_access_key_id(akid) {
        return Err(AwsSigError::MalformedAuthorization("invalid access key id"));
    }
    if date.len() != 8 || !date.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AwsSigError::MalformedAuthorization("invalid scope date"));
    }
    let valid_label = |s: &str, max: usize| {
        !s.is_empty()
            && s.len() <= max
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    if !valid_label(region, 32) {
        return Err(AwsSigError::MalformedAuthorization("invalid scope region"));
    }
    if !valid_label(service, 64) {
        return Err(AwsSigError::MalformedAuthorization("invalid scope service"));
    }
    Ok(CredentialScope {
        access_key_id: akid.to_owned(),
        date: date.to_owned(),
        region: region.to_owned(),
        service: service.to_owned(),
    })
}

/// Access key ids are 16..=128 upper-case alphanumerics (AWS documents `[\w]+`, in practice
/// `[A-Z0-9]{20}`).
pub fn is_valid_access_key_id(akid: &str) -> bool {
    (16..=128).contains(&akid.len())
        && akid
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

fn parse_signed_headers(raw: &str) -> Result<Vec<String>, AwsSigError> {
    let mut out: Vec<String> = Vec::new();
    for name in raw.split(';') {
        if name.is_empty()
            || name.len() > 128
            || !name.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
            })
        {
            return Err(AwsSigError::MalformedAuthorization(
                "invalid SignedHeaders entry",
            ));
        }
        if let Some(prev) = out.last()
            && prev.as_str() >= name
        {
            return Err(AwsSigError::MalformedAuthorization(
                "SignedHeaders must be strictly sorted and unique",
            ));
        }
        if out.len() >= MAX_SIGNED_HEADERS {
            return Err(AwsSigError::TooLarge("SignedHeaders list"));
        }
        out.push(name.to_owned());
    }
    if !out.iter().any(|h| h == "host") {
        return Err(AwsSigError::MalformedAuthorization(
            "SignedHeaders must include host",
        ));
    }
    Ok(out)
}

/// How the request path is canonicalized.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UriEncodingMode {
    /// S3: the on-wire path, verbatim.
    S3,
    /// Every other service: dot segments removed, then each byte re-encoded.
    Standard,
}

impl UriEncodingMode {
    pub fn for_service(service: &str) -> Self {
        if service == "s3" || service.starts_with("s3-") || service == "s3express" {
            Self::S3
        } else {
            Self::Standard
        }
    }
}

/// Inputs to a canonical request. `headers` names may be any case.
#[derive(Debug, Clone, Copy)]
pub struct CanonicalInput<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: Option<&'a str>,
    pub headers: &'a [(String, String)],
    pub signed_headers: &'a [String],
    pub payload_hash: &'a str,
    pub uri_mode: UriEncodingMode,
}

fn is_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~')
}

fn push_encoded(out: &mut String, b: u8) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    out.push('%');
    out.push(char::from(HEX[usize::from(b >> 4)]));
    out.push(char::from(HEX[usize::from(b & 0x0f)]));
}

/// RFC 3986 encoding as SigV4 defines it (`%XX` upper-case, unreserved kept).
pub fn aws_uri_encode(input: &[u8], keep_slash: bool) -> String {
    let mut out = String::with_capacity(input.len() * 3);
    for &b in input {
        if is_unreserved(b) || (keep_slash && b == b'/') {
            out.push(char::from(b));
        } else {
            push_encoded(&mut out, b);
        }
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Strict percent-decoding (no `+` → space). Malformed escapes are errors.
pub fn percent_decode_strict(input: &str, what: &'static str) -> Result<Vec<u8>, AwsSigError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = bytes.get(i + 1).copied().and_then(hex_val);
            let lo = bytes.get(i + 2).copied().and_then(hex_val);
            match (hi, lo) {
                (Some(h), Some(l)) => out.push((h << 4) | l),
                _ => return Err(AwsSigError::InvalidPercentEncoding(what)),
            }
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Ok(out)
}

/// Removes `.`/`..`/empty segments (botocore `remove_dot_segments`).
fn remove_dot_segments(path: &str) -> String {
    if path.is_empty() {
        return String::new();
    }
    let mut out: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            s => out.push(s),
        }
    }
    let first = if path.starts_with('/') { "/" } else { "" };
    let last = if path.ends_with('/') && !out.is_empty() {
        "/"
    } else {
        ""
    };
    format!("{first}{}{last}", out.join("/"))
}

pub fn canonical_uri(path: &str, mode: UriEncodingMode) -> Result<String, AwsSigError> {
    if path.len() > MAX_CANONICAL_URI_BYTES {
        return Err(AwsSigError::TooLarge("path"));
    }
    let path = if path.is_empty() { "/" } else { path };
    Ok(match mode {
        UriEncodingMode::S3 => path.to_owned(),
        UriEncodingMode::Standard => {
            let normalized = remove_dot_segments(path);
            let normalized = if normalized.is_empty() {
                "/".to_owned()
            } else {
                normalized
            };
            aws_uri_encode(normalized.as_bytes(), true)
        }
    })
}

pub fn canonical_query(query: Option<&str>) -> Result<String, AwsSigError> {
    let Some(query) = query.filter(|q| !q.is_empty()) else {
        return Ok(String::new());
    };
    if query.len() > MAX_CANONICAL_URI_BYTES {
        return Err(AwsSigError::TooLarge("query string"));
    }
    let mut pairs: Vec<(String, String)> = Vec::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        if pairs.len() >= MAX_QUERY_PARAMS {
            return Err(AwsSigError::TooLarge("query parameter count"));
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let k = aws_uri_encode(&percent_decode_strict(k, "query")?, false);
        let v = aws_uri_encode(&percent_decode_strict(v, "query")?, false);
        pairs.push((k, v));
    }
    pairs.sort();
    Ok(pairs
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&"))
}

/// Trims and collapses runs of spaces/tabs into one space.
fn canonical_header_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut in_space = false;
    for ch in raw.trim().chars() {
        if ch == ' ' || ch == '\t' {
            if !in_space {
                out.push(' ');
            }
            in_space = true;
        } else {
            out.push(ch);
            in_space = false;
        }
    }
    out
}

/// Builds the canonical request string.
pub fn canonical_request(input: &CanonicalInput<'_>) -> Result<String, AwsSigError> {
    let mut out = String::new();
    out.push_str(input.method);
    out.push('\n');
    out.push_str(&canonical_uri(input.path, input.uri_mode)?);
    out.push('\n');
    out.push_str(&canonical_query(input.query)?);
    out.push('\n');
    for name in input.signed_headers {
        let mut values: Vec<String> = Vec::new();
        for (k, v) in input.headers {
            if k.eq_ignore_ascii_case(name) {
                if v.len() > MAX_HEADER_VALUE_BYTES {
                    return Err(AwsSigError::InvalidHeaderValue(name.clone()));
                }
                values.push(canonical_header_value(v));
            }
        }
        if values.is_empty() {
            return Err(AwsSigError::MissingSignedHeader(name.clone()));
        }
        out.push_str(name);
        out.push(':');
        out.push_str(&values.join(","));
        out.push('\n');
    }
    out.push('\n');
    out.push_str(&input.signed_headers.join(";"));
    out.push('\n');
    out.push_str(input.payload_hash);
    Ok(out)
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex_lower(&Sha256::digest(data))
}

pub fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(char::from(HEX[usize::from(b >> 4)]));
        s.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    s
}

pub fn string_to_sign(amz_date: &str, scope: &CredentialScope, canonical: &str) -> String {
    format!(
        "{AWS4_HMAC_SHA256}\n{amz_date}\n{}\n{}",
        scope.scope_string(),
        sha256_hex(canonical.as_bytes())
    )
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    // HMAC accepts keys of any length, so `new_from_slice` cannot fail here; fall back to an
    // all-zero tag (which can never verify) rather than panicking.
    if let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(key) {
        mac.update(data);
        out.copy_from_slice(&mac.finalize().into_bytes());
    }
    out
}

/// `kSigning = HMAC(HMAC(HMAC(HMAC("AWS4"+secret, date), region), service), "aws4_request")`.
pub fn signing_key(
    secret_access_key: &str,
    date: &str,
    region: &str,
    service: &str,
) -> Zeroizing<[u8; 32]> {
    let k_secret = Zeroizing::new(format!("AWS4{secret_access_key}"));
    let k_date = hmac_sha256(k_secret.as_bytes(), date.as_bytes());
    let k_region = hmac_sha256(k_date.as_ref(), region.as_bytes());
    let k_service = hmac_sha256(k_region.as_ref(), service.as_bytes());
    hmac_sha256(k_service.as_ref(), b"aws4_request")
}

/// Hex signature over `canonical` for `scope` at `amz_date`.
pub fn compute_signature(
    secret_access_key: &str,
    amz_date: &str,
    scope: &CredentialScope,
    canonical: &str,
) -> String {
    let key = signing_key(
        secret_access_key,
        &scope.date,
        &scope.region,
        &scope.service,
    );
    let sts = string_to_sign(amz_date, scope, canonical);
    hex_lower(hmac_sha256(key.as_ref(), sts.as_bytes()).as_ref())
}

pub fn build_authorization(
    scope: &CredentialScope,
    signed_headers: &[String],
    signature: &str,
) -> String {
    format!(
        "{AWS4_HMAC_SHA256} Credential={}/{}, SignedHeaders={}, Signature={signature}",
        scope.access_key_id,
        scope.scope_string(),
        signed_headers.join(";")
    )
}

/// Constant-time comparison of two signatures.
pub fn signatures_equal(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

// ---- x-amz-date (`YYYYMMDDTHHMMSSZ`) <-> unix seconds, without a date crate ----

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = i64::from((m + 9) % 12);
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Parses a strict `YYYYMMDDTHHMMSSZ` value into unix seconds.
pub fn parse_amz_date(value: &str) -> Result<u64, AwsSigError> {
    let b = value.as_bytes();
    if b.len() != 16 || b[8] != b'T' || b[15] != b'Z' {
        return Err(AwsSigError::MalformedDate);
    }
    let num = |r: std::ops::Range<usize>| -> Result<u32, AwsSigError> {
        let s = value.get(r).ok_or(AwsSigError::MalformedDate)?;
        if !s.bytes().all(|c| c.is_ascii_digit()) {
            return Err(AwsSigError::MalformedDate);
        }
        s.parse::<u32>().map_err(|_| AwsSigError::MalformedDate)
    };
    let (y, mo, d, h, mi, s) = (
        num(0..4)?,
        num(4..6)?,
        num(6..8)?,
        num(9..11)?,
        num(11..13)?,
        num(13..15)?,
    );
    if !(1970..=9999).contains(&y)
        || !(1..=12).contains(&mo)
        || !(1..=31).contains(&d)
        || h > 23
        || mi > 59
        || s > 60
    {
        return Err(AwsSigError::MalformedDate);
    }
    let days = days_from_civil(i64::from(y), mo, d);
    // Reject impossible days (e.g. Feb 31) by round-tripping.
    if civil_from_days(days) != (i64::from(y), mo, d) {
        return Err(AwsSigError::MalformedDate);
    }
    let secs = days * 86_400 + i64::from(h) * 3600 + i64::from(mi) * 60 + i64::from(s);
    u64::try_from(secs).map_err(|_| AwsSigError::MalformedDate)
}

/// Formats unix seconds as `YYYYMMDDTHHMMSSZ`.
pub fn format_amz_date(unix_secs: u64) -> String {
    let secs = i64::try_from(unix_secs).unwrap_or(i64::MAX / 2);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// Checks that `amz_date` is well formed, agrees with the scope date and is within
/// [`MAX_CLOCK_SKEW_SECS`] of `now_secs`.
pub fn check_request_time(
    amz_date: &str,
    scope: &CredentialScope,
    now_secs: u64,
) -> Result<(), AwsSigError> {
    let ts = parse_amz_date(amz_date)?;
    if amz_date.get(0..8) != Some(scope.date.as_str()) {
        return Err(AwsSigError::ScopeDateMismatch);
    }
    if ts.abs_diff(now_secs) > MAX_CLOCK_SKEW_SECS {
        return Err(AwsSigError::ClockSkew);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn h(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    fn sh(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    const EMPTY_SHA: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    /// AWS General Reference, "Signature Version 4 signing process" worked IAM example.
    #[test]
    fn iam_list_users_documentation_vector() {
        let headers = h(&[
            (
                "Content-Type",
                "application/x-www-form-urlencoded; charset=utf-8",
            ),
            ("Host", "iam.amazonaws.com"),
            ("X-Amz-Date", "20150830T123600Z"),
        ]);
        let signed = sh(&["content-type", "host", "x-amz-date"]);
        let canonical = canonical_request(&CanonicalInput {
            method: "GET",
            path: "/",
            query: Some("Action=ListUsers&Version=2010-05-08"),
            headers: &headers,
            signed_headers: &signed,
            payload_hash: EMPTY_SHA,
            uri_mode: UriEncodingMode::Standard,
        })
        .expect("canonical");
        assert_eq!(
            sha256_hex(canonical.as_bytes()),
            "f536975d06c0309214f805bb90ccff089219ecd68b2577efef23edd43b7e1a59"
        );
        let key = signing_key(
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            "20150830",
            "us-east-1",
            "iam",
        );
        assert_eq!(
            hex_lower(key.as_ref()),
            "c4afb1cc5771d871763a393e44b703571b55cc28424d1a5e86da6ed3c154a4b9"
        );
        let scope = CredentialScope {
            access_key_id: "AKIDEXAMPLE".to_owned(),
            date: "20150830".to_owned(),
            region: "us-east-1".to_owned(),
            service: "iam".to_owned(),
        };
        let sig = compute_signature(
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            "20150830T123600Z",
            &scope,
            &canonical,
        );
        assert_eq!(
            sig,
            "5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
        );
    }

    /// Amazon S3 API Reference, "Example: GET Object" (header-based auth).
    #[test]
    fn s3_get_object_documentation_vector() {
        let headers = h(&[
            ("Host", "examplebucket.s3.amazonaws.com"),
            ("Range", "bytes=0-9"),
            ("x-amz-content-sha256", EMPTY_SHA),
            ("x-amz-date", "20130524T000000Z"),
        ]);
        let signed = sh(&["host", "range", "x-amz-content-sha256", "x-amz-date"]);
        let canonical = canonical_request(&CanonicalInput {
            method: "GET",
            path: "/test.txt",
            query: None,
            headers: &headers,
            signed_headers: &signed,
            payload_hash: EMPTY_SHA,
            uri_mode: UriEncodingMode::S3,
        })
        .expect("canonical");
        let scope = CredentialScope {
            access_key_id: "AKIAIOSFODNN7EXAMPLE".to_owned(),
            date: "20130524".to_owned(),
            region: "us-east-1".to_owned(),
            service: "s3".to_owned(),
        };
        let sig = compute_signature(
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "20130524T000000Z",
            &scope,
            &canonical,
        );
        assert_eq!(
            sig,
            "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );
    }

    /// Amazon S3 API Reference, "Example: PUT Object".
    #[test]
    fn s3_put_object_documentation_vector() {
        let body = b"Welcome to Amazon S3.";
        let payload = sha256_hex(body);
        assert_eq!(
            payload,
            "44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072"
        );
        let headers = h(&[
            ("Host", "examplebucket.s3.amazonaws.com"),
            ("Date", "Fri, 24 May 2013 00:00:00 GMT"),
            ("x-amz-date", "20130524T000000Z"),
            ("x-amz-storage-class", "REDUCED_REDUNDANCY"),
            ("x-amz-content-sha256", &payload),
        ]);
        let signed = sh(&[
            "date",
            "host",
            "x-amz-content-sha256",
            "x-amz-date",
            "x-amz-storage-class",
        ]);
        let canonical = canonical_request(&CanonicalInput {
            method: "PUT",
            path: "/test%24file.text",
            query: None,
            headers: &headers,
            signed_headers: &signed,
            payload_hash: &payload,
            uri_mode: UriEncodingMode::S3,
        })
        .expect("canonical");
        let scope = CredentialScope {
            access_key_id: "AKIAIOSFODNN7EXAMPLE".to_owned(),
            date: "20130524".to_owned(),
            region: "us-east-1".to_owned(),
            service: "s3".to_owned(),
        };
        let sig = compute_signature(
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "20130524T000000Z",
            &scope,
            &canonical,
        );
        assert_eq!(
            sig,
            "98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd"
        );
    }

    /// aws-sig-v4-test-suite `get-vanilla`.
    #[test]
    fn test_suite_get_vanilla() {
        let headers = h(&[
            ("Host", "example.amazonaws.com"),
            ("X-Amz-Date", "20150830T123600Z"),
        ]);
        let signed = sh(&["host", "x-amz-date"]);
        let canonical = canonical_request(&CanonicalInput {
            method: "GET",
            path: "/",
            query: None,
            headers: &headers,
            signed_headers: &signed,
            payload_hash: EMPTY_SHA,
            uri_mode: UriEncodingMode::Standard,
        })
        .expect("canonical");
        let scope = CredentialScope {
            access_key_id: "AKIDEXAMPLE".to_owned(),
            date: "20150830".to_owned(),
            region: "us-east-1".to_owned(),
            service: "service".to_owned(),
        };
        let sig = compute_signature(
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            "20150830T123600Z",
            &scope,
            &canonical,
        );
        assert_eq!(
            sig,
            "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
        );
    }

    #[test]
    fn parses_authorization_header() {
        let v = "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE00000000/20150830/us-east-1/iam/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7";
        let auth = parse_sigv4_authorization(v).expect("parse");
        assert_eq!(auth.scope.access_key_id, "AKIDEXAMPLE00000000");
        assert_eq!(auth.scope.region, "us-east-1");
        assert_eq!(auth.scope.service, "iam");
        assert_eq!(
            auth.signed_headers,
            sh(&["content-type", "host", "x-amz-date"])
        );
        let rebuilt = build_authorization(&auth.scope, &auth.signed_headers, &auth.signature);
        assert_eq!(rebuilt, v);
    }

    #[test]
    fn rejects_malformed_authorization_headers() {
        let sig = "a".repeat(64);
        let good_cred = "AKIDEXAMPLE00000000/20150830/us-east-1/iam/aws4_request";
        let cases = [
            String::new(),
            "Bearer abc".to_owned(),
            format!(
                "AWS4-ECDSA-P256-SHA256 Credential={good_cred}, SignedHeaders=host, Signature={sig}"
            ),
            format!("AWS4-HMAC-SHA256 Credential={good_cred}, SignedHeaders=host"),
            format!(
                "AWS4-HMAC-SHA256 Credential={good_cred}, SignedHeaders=host, Signature={sig}, Signature={sig}"
            ),
            format!(
                "AWS4-HMAC-SHA256 Credential={good_cred}, SignedHeaders=x-amz-date;host, Signature={sig}"
            ),
            format!(
                "AWS4-HMAC-SHA256 Credential={good_cred}, SignedHeaders=x-amz-date, Signature={sig}"
            ),
            format!(
                "AWS4-HMAC-SHA256 Credential={good_cred}, SignedHeaders=host;host, Signature={sig}"
            ),
            format!("AWS4-HMAC-SHA256 Credential={good_cred}, SignedHeaders=Host, Signature={sig}"),
            format!(
                "AWS4-HMAC-SHA256 Credential={good_cred}, SignedHeaders=host, Signature={}",
                "A".repeat(64)
            ),
            format!("AWS4-HMAC-SHA256 Credential={good_cred}, SignedHeaders=host, Signature=abc"),
            format!(
                "AWS4-HMAC-SHA256 Credential=AKID/20150830/us-east-1/iam/aws4_request, SignedHeaders=host, Signature={sig}"
            ),
            format!(
                "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE00000000/2015083/us-east-1/iam/aws4_request, SignedHeaders=host, Signature={sig}"
            ),
            format!(
                "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE00000000/20150830/us-east-1/iam/aws4_req, SignedHeaders=host, Signature={sig}"
            ),
            format!(
                "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE00000000/20150830/US-EAST-1/iam/aws4_request, SignedHeaders=host, Signature={sig}"
            ),
            format!(
                "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE00000000/20150830/us-east-1/iam/aws4_request/x, SignedHeaders=host, Signature={sig}"
            ),
            format!(
                "AWS4-HMAC-SHA256 Credential={good_cred}, SignedHeaders=host, Signature={sig}, Extra=1"
            ),
            format!(
                "AWS4-HMAC-SHA256 Credential={good_cred}, SignedHeaders=host;;x, Signature={sig}"
            ),
            format!("AWS4-HMAC-SHA256 {}", "x".repeat(MAX_AUTHORIZATION_BYTES)),
        ];
        for case in &cases {
            assert!(
                parse_sigv4_authorization(case).is_err(),
                "must reject: {case}"
            );
        }
    }

    #[test]
    fn standard_uri_is_normalized_and_double_encoded() {
        assert_eq!(
            canonical_uri("/a/./b/../c//d%20e/", UriEncodingMode::Standard).expect("uri"),
            "/a/c/d%2520e/"
        );
        assert_eq!(
            canonical_uri("", UriEncodingMode::Standard).expect("uri"),
            "/"
        );
        assert_eq!(
            canonical_uri("/a//b%20", UriEncodingMode::S3).expect("uri"),
            "/a//b%20"
        );
    }

    #[test]
    fn query_is_sorted_and_reencoded() {
        assert_eq!(
            canonical_query(Some("b=2&a=1&a=0&acl&x=%7e%2F")).expect("q"),
            "a=0&a=1&acl=&b=2&x=~%2F"
        );
        assert!(canonical_query(Some("a=%zz")).is_err());
        assert!(canonical_query(Some("a=%2")).is_err());
    }

    #[test]
    fn missing_signed_header_is_an_error() {
        let headers = h(&[("Host", "x.amazonaws.com")]);
        let signed = sh(&["host", "x-amz-date"]);
        let err = canonical_request(&CanonicalInput {
            method: "GET",
            path: "/",
            query: None,
            headers: &headers,
            signed_headers: &signed,
            payload_hash: EMPTY_SHA,
            uri_mode: UriEncodingMode::Standard,
        });
        assert_eq!(
            err,
            Err(AwsSigError::MissingSignedHeader("x-amz-date".to_owned()))
        );
    }

    #[test]
    fn amz_date_roundtrip_and_skew() {
        assert_eq!(parse_amz_date("20150830T123600Z"), Ok(1_440_938_160));
        assert_eq!(format_amz_date(1_440_938_160), "20150830T123600Z");
        for bad in [
            "",
            "20150830T123600",
            "2015083OT123600Z",
            "20150231T000000Z",
            "20151301T000000Z",
            "20150830T246000Z",
            "+0150830T123600Z",
        ] {
            assert!(parse_amz_date(bad).is_err(), "{bad}");
        }
        let scope = CredentialScope {
            access_key_id: "AKIDEXAMPLE00000000".to_owned(),
            date: "20150830".to_owned(),
            region: "us-east-1".to_owned(),
            service: "iam".to_owned(),
        };
        assert!(check_request_time("20150830T123600Z", &scope, 1_440_938_160).is_ok());
        assert_eq!(
            check_request_time("20150830T123600Z", &scope, 1_440_938_160 + 901),
            Err(AwsSigError::ClockSkew)
        );
        let mut other = scope.clone();
        other.date = "20150831".to_owned();
        assert_eq!(
            check_request_time("20150830T123600Z", &other, 1_440_938_160),
            Err(AwsSigError::ScopeDateMismatch)
        );
    }

    proptest! {
        #[test]
        fn authorization_parser_never_panics(s in ".{0,600}") {
            let _ = parse_sigv4_authorization(&s);
            let _ = parse_sigv4_authorization(&format!("AWS4-HMAC-SHA256 {s}"));
        }

        #[test]
        fn canonical_query_never_panics(s in "[ -~]{0,300}") {
            let _ = canonical_query(Some(&s));
        }

        #[test]
        fn canonical_uri_never_panics(s in "[ -~]{0,300}") {
            let _ = canonical_uri(&s, UriEncodingMode::Standard);
            let _ = canonical_uri(&s, UriEncodingMode::S3);
        }

        #[test]
        fn amz_date_roundtrips(secs in 0u64..253_402_300_799u64) {
            prop_assert_eq!(parse_amz_date(&format_amz_date(secs)), Ok(secs));
        }

        #[test]
        fn encode_then_decode_is_identity(bytes in proptest::collection::vec(any::<u8>(), 0..128)) {
            let enc = aws_uri_encode(&bytes, false);
            prop_assert_eq!(percent_decode_strict(&enc, "query").expect("decode"), bytes);
        }
    }
}
