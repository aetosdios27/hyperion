use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::vault::{SecretVault, VaultError};

pub const GHOST_PLACEHOLDER_PREFIX: &str = "HYP_GHOST_";

#[derive(Clone)]
pub struct SecretValue(Zeroizing<String>);

impl SecretValue {
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    pub fn expose(&self) -> &str {
        self.0.as_str()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl PartialEq for SecretValue {
    fn eq(&self, other: &Self) -> bool {
        let a = self.0.as_bytes();
        let b = other.0.as_bytes();
        a.len() == b.len() && a.ct_eq(b).unwrap_u8() == 1
    }
}

impl Eq for SecretValue {}

#[derive(Debug, Error)]
pub enum GhostError {
    #[error("request body size {size} exceeds maximum allowed {max} bytes")]
    RequestBodyTooLarge { size: usize, max: usize },

    #[error("response body size {size} exceeds maximum allowed {max} bytes for secret scrubbing")]
    ResponseBodyTooLarge { size: usize, max: usize },

    #[error("non-UTF-8 request body contains ghost credential marker; failing closed")]
    NonUtf8BodyWithPlaceholder,

    #[error("missing secret for ghost placeholder '{placeholder}'")]
    MissingSecret { placeholder: String },

    #[error("vault error while resolving ghost placeholder '{placeholder}': {source}")]
    Vault {
        placeholder: String,
        #[source]
        source: VaultError,
    },
}

#[derive(Clone)]
pub struct InjectedSecret {
    pub placeholder: String,
    pub secret: SecretValue,
}

impl fmt::Debug for InjectedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InjectedSecret")
            .field("placeholder", &self.placeholder)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

pub struct SubstitutedRequest {
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub injected: Vec<InjectedSecret>,
}

impl SubstitutedRequest {
    pub fn injected_placeholders(&self) -> Vec<String> {
        self.injected
            .iter()
            .map(|item| item.placeholder.clone())
            .collect()
    }
}

impl fmt::Debug for SubstitutedRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SubstitutedRequest")
            .field("header_count", &self.headers.len())
            .field("body_len", &self.body.len())
            .field("injected_placeholders", &self.injected_placeholders())
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactedResponse {
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub redacted_count: usize,
}

/// Validates placeholder format matching `HYP_GHOST_[A-Z][A-Z0-9_]{0,63}`.
pub fn is_valid_placeholder(name: &str) -> bool {
    let Some(suffix) = name.strip_prefix(GHOST_PLACEHOLDER_PREFIX) else {
        return false;
    };
    let bytes = suffix.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    if !bytes[0].is_ascii_uppercase() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
}

/// Returns true for hop-by-hop / framing headers excluded from ghost substitution.
pub fn is_hop_by_hop_header(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "host" | "content-length" | "transfer-encoding" | "connection"
    )
}

#[derive(Debug, Default, Clone, Copy)]
pub struct GhostEngine;

impl GhostEngine {
    pub const fn new() -> Self {
        Self
    }

    /// Scans `input` for all valid `HYP_GHOST_[A-Z][A-Z0-9_]{0,63}` placeholders.
    pub fn find_placeholders(input: &str) -> Vec<String> {
        let mut seen = BTreeSet::new();
        for (_, _, placeholder) in scan_placeholder_spans(input) {
            seen.insert(placeholder.to_owned());
        }
        seen.into_iter().collect()
    }

    pub fn substitute_request(
        &self,
        headers: &[(String, String)],
        body: &[u8],
        max_body_bytes: usize,
        vault: &dyn SecretVault,
    ) -> Result<SubstitutedRequest, GhostError> {
        if body.len() > max_body_bytes {
            return Err(GhostError::RequestBodyTooLarge {
                size: body.len(),
                max: max_body_bytes,
            });
        }

        let mut resolved: BTreeMap<String, SecretValue> = BTreeMap::new();
        let mut out_headers = Vec::with_capacity(headers.len());

        for (name, value) in headers {
            if is_hop_by_hop_header(name) {
                out_headers.push((name.clone(), value.clone()));
                continue;
            }
            let replaced = replace_placeholders_in_str(value, vault, &mut resolved)?;
            out_headers.push((name.clone(), replaced));
        }

        let out_body = match std::str::from_utf8(body) {
            Ok(text) => {
                let replaced = replace_placeholders_in_str(text, vault, &mut resolved)?;
                replaced.into_bytes()
            }
            Err(_) => {
                if contains_subslice(body, GHOST_PLACEHOLDER_PREFIX.as_bytes()) {
                    return Err(GhostError::NonUtf8BodyWithPlaceholder);
                }
                body.to_vec()
            }
        };

        let injected = resolved
            .into_iter()
            .map(|(placeholder, secret)| InjectedSecret {
                placeholder,
                secret,
            })
            .collect();

        Ok(SubstitutedRequest {
            headers: out_headers,
            body: out_body,
            injected,
        })
    }

    pub fn redact_response(
        &self,
        headers: &[(String, String)],
        body: &[u8],
        injected: &[InjectedSecret],
        max_body_bytes: usize,
    ) -> Result<RedactedResponse, GhostError> {
        if injected.is_empty() {
            return Ok(RedactedResponse {
                headers: headers.to_vec(),
                body: body.to_vec(),
                redacted_count: 0,
            });
        }

        if body.len() > max_body_bytes {
            return Err(GhostError::ResponseBodyTooLarge {
                size: body.len(),
                max: max_body_bytes,
            });
        }

        // Build replacement patterns sorted by descending secret length so longer
        // secrets are scrubbed before shorter substrings.
        let mut ordered: Vec<&InjectedSecret> = injected
            .iter()
            .filter(|item| !item.secret.is_empty())
            .collect();
        ordered.sort_by_key(|a| std::cmp::Reverse(a.secret.expose().len()));

        let mut rules: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        for item in ordered {
            let raw = item.secret.expose();
            let replacement = format!("[REDACTED:{}]", item.placeholder).into_bytes();

            let mut variants: Vec<Vec<u8>> = Vec::with_capacity(3);
            variants.push(raw.as_bytes().to_vec());

            let upper_pct = percent_encode(raw.as_bytes(), true);
            if upper_pct.as_bytes() != raw.as_bytes() {
                variants.push(upper_pct.into_bytes());
                let lower_pct = percent_encode(raw.as_bytes(), false);
                if lower_pct.as_bytes() != raw.as_bytes() {
                    variants.push(lower_pct.into_bytes());
                }
            }

            for needle in variants {
                if !needle.is_empty() {
                    rules.push((needle, replacement.clone()));
                }
            }
        }

        let mut total_redactions = 0usize;
        let mut out_headers = Vec::with_capacity(headers.len());

        for (name, value) in headers {
            let mut bytes = value.as_bytes().to_vec();
            for (needle, replacement) in &rules {
                let (next, count) = replace_bytes(&bytes, needle, replacement);
                if count > 0 {
                    bytes = next;
                    total_redactions += count;
                }
            }
            let scrubbed_value = String::from_utf8(bytes)
                .unwrap_or_else(|e| String::from_utf8_lossy(&e.into_bytes()).into_owned());
            out_headers.push((name.clone(), scrubbed_value));
        }

        let mut out_body = body.to_vec();
        for (needle, replacement) in &rules {
            let (next, count) = replace_bytes(&out_body, needle, replacement);
            if count > 0 {
                out_body = next;
                total_redactions += count;
            }
        }

        Ok(RedactedResponse {
            headers: out_headers,
            body: out_body,
            redacted_count: total_redactions,
        })
    }
}

fn replace_placeholders_in_str(
    input: &str,
    vault: &dyn SecretVault,
    resolved: &mut BTreeMap<String, SecretValue>,
) -> Result<String, GhostError> {
    let spans = scan_placeholder_spans(input);
    if spans.is_empty() {
        return Ok(input.to_owned());
    }

    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;

    for (start, end, placeholder) in spans {
        out.push_str(&input[cursor..start]);

        let secret = if let Some(existing) = resolved.get(placeholder) {
            existing
        } else {
            let fetched = vault.get(placeholder).map_err(|err| match err {
                VaultError::NotFound(_) => GhostError::MissingSecret {
                    placeholder: placeholder.to_owned(),
                },
                other => GhostError::Vault {
                    placeholder: placeholder.to_owned(),
                    source: other,
                },
            })?;
            resolved.entry(placeholder.to_owned()).or_insert(fetched)
        };

        out.push_str(secret.expose());
        cursor = end;
    }

    out.push_str(&input[cursor..]);
    Ok(out)
}

fn scan_placeholder_spans(input: &str) -> Vec<(usize, usize, &str)> {
    let mut spans = Vec::new();
    let bytes = input.as_bytes();
    let prefix = GHOST_PLACEHOLDER_PREFIX.as_bytes();
    let mut pos = 0usize;

    while pos + prefix.len() < bytes.len() {
        let Some(rel) = find_subslice(&bytes[pos..], prefix) else {
            break;
        };
        let start = pos + rel;
        let suffix_start = start + prefix.len();
        if suffix_start >= bytes.len() {
            break;
        }
        if !bytes[suffix_start].is_ascii_uppercase() {
            pos = suffix_start;
            continue;
        }

        let mut end = suffix_start + 1;
        let max_end = (suffix_start + 64).min(bytes.len());
        while end < max_end
            && (bytes[end].is_ascii_uppercase()
                || bytes[end].is_ascii_digit()
                || bytes[end] == b'_')
        {
            end += 1;
        }

        let candidate = &input[start..end];
        if is_valid_placeholder(candidate) {
            spans.push((start, end, candidate));
        }
        pos = end;
    }

    spans
}

fn percent_encode(input: &[u8], uppercase: bool) -> String {
    const UPPER: &[u8; 16] = b"0123456789ABCDEF";
    const LOWER: &[u8; 16] = b"0123456789abcdef";
    let hex = if uppercase { UPPER } else { LOWER };

    let mut out = String::with_capacity(input.len());
    for &b in input {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(hex[(b >> 4) as usize] as char);
            out.push(hex[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    find_subslice(haystack, needle).is_some()
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn replace_bytes(haystack: &[u8], needle: &[u8], replacement: &[u8]) -> (Vec<u8>, usize) {
    if needle.is_empty() || haystack.len() < needle.len() {
        return (haystack.to_vec(), 0);
    }

    let mut out = Vec::with_capacity(haystack.len());
    let mut cursor = 0usize;
    let mut count = 0usize;

    while cursor <= haystack.len().saturating_sub(needle.len()) {
        if let Some(rel) = find_subslice(&haystack[cursor..], needle) {
            let match_start = cursor + rel;
            out.extend_from_slice(&haystack[cursor..match_start]);
            out.extend_from_slice(replacement);
            cursor = match_start + needle.len();
            count += 1;
        } else {
            break;
        }
    }

    if count == 0 {
        return (haystack.to_vec(), 0);
    }

    out.extend_from_slice(&haystack[cursor..]);
    (out, count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{MAX_REQUEST_BODY_BYTES, MAX_RESPONSE_BODY_BYTES};
    use crate::vault::InMemoryVault;

    #[test]
    fn placeholder_validation_and_scanning() {
        assert!(is_valid_placeholder("HYP_GHOST_OPENAI"));
        assert!(is_valid_placeholder("HYP_GHOST_A"));
        assert!(is_valid_placeholder("HYP_GHOST_STRIPE_KEY_123"));
        assert!(!is_valid_placeholder("HYP_GHOST_"));
        assert!(!is_valid_placeholder("HYP_GHOST_123"));
        assert!(!is_valid_placeholder("HYP_GHOST_lower"));
        let too_long = format!("HYP_GHOST_{}", "A".repeat(65));
        assert!(!is_valid_placeholder(&too_long));

        let found = GhostEngine::find_placeholders(
            "Bearer HYP_GHOST_OPENAI and HYP_GHOST_STRIPE_LIVE plus HYP_GHOST_OPENAI",
        );
        assert_eq!(found, vec!["HYP_GHOST_OPENAI", "HYP_GHOST_STRIPE_LIVE"]);
    }

    #[test]
    fn substitutes_headers_and_body_excluding_hop_by_hop() {
        let vault = InMemoryVault::new();
        vault
            .set(
                "HYP_GHOST_OPENAI",
                SecretValue::new("sk-real-secret/value+1"),
            )
            .expect("set secret");

        let headers = vec![
            ("Host".to_owned(), "HYP_GHOST_OPENAI.example.com".to_owned()),
            ("Connection".to_owned(), "HYP_GHOST_OPENAI".to_owned()),
            (
                "Authorization".to_owned(),
                "Bearer HYP_GHOST_OPENAI".to_owned(),
            ),
        ];
        let body = br#"{"token":"HYP_GHOST_OPENAI"}"#;

        let engine = GhostEngine::new();
        let sub = engine
            .substitute_request(&headers, body, MAX_REQUEST_BODY_BYTES, &vault)
            .expect("substitute");

        assert_eq!(sub.headers[0].1, "HYP_GHOST_OPENAI.example.com");
        assert_eq!(sub.headers[1].1, "HYP_GHOST_OPENAI");
        assert_eq!(sub.headers[2].1, "Bearer sk-real-secret/value+1");
        assert_eq!(sub.body, br#"{"token":"sk-real-secret/value+1"}"#);
        assert_eq!(sub.injected_placeholders(), vec!["HYP_GHOST_OPENAI"]);

        // Debug/Display redaction check
        let secret = SecretValue::new("super-secret-value");
        assert_eq!(format!("{secret:?}"), "[REDACTED]");
        assert_eq!(format!("{secret}"), "[REDACTED]");
        let sub_dbg = format!("{sub:?}");
        assert!(!sub_dbg.contains("sk-real-secret"));
    }

    #[test]
    fn fails_closed_on_missing_secret_oversized_and_non_utf8_with_marker() {
        let vault = InMemoryVault::new();
        let engine = GhostEngine::new();

        // Missing secret
        let err = engine
            .substitute_request(
                &[("Authorization".to_owned(), "HYP_GHOST_MISSING".to_owned())],
                b"",
                MAX_REQUEST_BODY_BYTES,
                &vault,
            )
            .expect_err("missing secret must fail");
        assert!(
            matches!(err, GhostError::MissingSecret { placeholder } if placeholder == "HYP_GHOST_MISSING")
        );

        // Oversized body
        let big = vec![b'a'; 128];
        let err = engine
            .substitute_request(&[], &big, 64, &vault)
            .expect_err("oversized must fail");
        assert!(matches!(
            err,
            GhostError::RequestBodyTooLarge { size: 128, max: 64 }
        ));

        // Non-UTF-8 body containing ASCII HYP_GHOST_
        let mut bad_bin = vec![0xff, 0xfe];
        bad_bin.extend_from_slice(b"HYP_GHOST_OPENAI");
        let err = engine
            .substitute_request(&[], &bad_bin, MAX_REQUEST_BODY_BYTES, &vault)
            .expect_err("non-utf8 with marker must fail");
        assert!(matches!(err, GhostError::NonUtf8BodyWithPlaceholder));

        // Non-UTF-8 binary body WITHOUT marker passes untouched
        let clean_bin = vec![0xff, 0xfe, 0x00, 0x01, 0x02];
        let ok = engine
            .substitute_request(&[], &clean_bin, MAX_REQUEST_BODY_BYTES, &vault)
            .expect("binary without marker should pass");
        assert_eq!(ok.body, clean_bin);
        assert!(ok.injected.is_empty());
    }

    #[test]
    fn redacts_raw_and_percent_encoded_secrets_in_response_and_enforces_cap() {
        let engine = GhostEngine::new();
        let injected = vec![InjectedSecret {
            placeholder: "HYP_GHOST_STRIPE".to_owned(),
            secret: SecretValue::new("sk_live/abc+def=1"),
        }];

        let resp_headers = vec![
            (
                "X-Echo-Raw".to_owned(),
                "leaked sk_live/abc+def=1 here".to_owned(),
            ),
            (
                "X-Echo-Pct".to_owned(),
                "url=sk_live%2Fabc%2Bdef%3D1".to_owned(),
            ),
        ];
        let resp_body =
            b"raw=sk_live/abc+def=1&pct_upper=sk_live%2Fabc%2Bdef%3D1&pct_lower=sk_live%2fabc%2bdef%3d1";

        let redacted = engine
            .redact_response(&resp_headers, resp_body, &injected, MAX_RESPONSE_BODY_BYTES)
            .expect("redact");

        assert_eq!(
            redacted.headers[0].1,
            "leaked [REDACTED:HYP_GHOST_STRIPE] here"
        );
        assert_eq!(redacted.headers[1].1, "url=[REDACTED:HYP_GHOST_STRIPE]");
        assert_eq!(
            String::from_utf8(redacted.body).expect("utf8"),
            "raw=[REDACTED:HYP_GHOST_STRIPE]&pct_upper=[REDACTED:HYP_GHOST_STRIPE]&pct_lower=[REDACTED:HYP_GHOST_STRIPE]"
        );
        assert_eq!(redacted.redacted_count, 5);

        // Oversized response fails closed when secrets were injected
        let err = engine
            .redact_response(&[], &[b'x'; 20], &injected, 10)
            .expect_err("oversized response must fail");
        assert!(matches!(
            err,
            GhostError::ResponseBodyTooLarge { size: 20, max: 10 }
        ));
    }
}
