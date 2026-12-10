use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::policy::{SecretScopeConfig, normalize_host, normalize_secret_scope_key};
use crate::vault::{SecretVault, VaultError};

pub const GHOST_PLACEHOLDER_PREFIX: &str = "HYP_GHOST_";

const REDACTED_MARKER_PREFIX: &[u8] = b"[REDACTED:";

/// Built-in list of known LLM inference API hosts where request bodies must never
/// receive ghost credential substitution and unknown secrets are skipped.
pub const KNOWN_LLM_API_HOSTS: &[&str] = &[
    "api.anthropic.com",
    "api.openai.com",
    "generativelanguage.googleapis.com",
    "api.mistral.ai",
    "api.cohere.com",
    "api.groq.com",
    "api.together.xyz",
    "api.fireworks.ai",
    "openrouter.ai",
    "api.x.ai",
    "api.deepseek.com",
    "api.perplexity.ai",
];

/// Returns `true` if `host` (case-insensitive, stripping optional `:port` and trailing `.`)
/// is a known LLM inference API host.
pub fn is_llm_api_host(host: &str) -> bool {
    let normalized = normalize_host(host);
    KNOWN_LLM_API_HOSTS.contains(&normalized.as_str())
}

/// Returns built-in default allowed host patterns for well-known ghost credential names,
/// or `None` for custom/unknown placeholders.
pub fn default_allowed_hosts_for_placeholder(placeholder: &str) -> Option<&'static [&'static str]> {
    let suffix = placeholder.strip_prefix(GHOST_PLACEHOLDER_PREFIX)?;
    if matches_prefix_token(suffix, "ANTHROPIC") {
        Some(&["api.anthropic.com"])
    } else if matches_prefix_token(suffix, "OPENAI") || matches_prefix_token(suffix, "CODEX") {
        Some(&["api.openai.com"])
    } else if matches_prefix_token(suffix, "GEMINI") || suffix == "GOOGLE_API_KEY" {
        Some(&["generativelanguage.googleapis.com"])
    } else if matches_prefix_token(suffix, "STRIPE") {
        Some(&["api.stripe.com"])
    } else if matches_prefix_token(suffix, "GITHUB") || suffix == "GH_TOKEN" {
        Some(&["api.github.com", "uploads.github.com"])
    } else if matches_prefix_token(suffix, "SLACK") {
        Some(&["slack.com", "*.slack.com"])
    } else if matches_prefix_token(suffix, "VERCEL") {
        Some(&["api.vercel.com"])
    } else if matches_prefix_token(suffix, "CLOUDFLARE") || matches_prefix_token(suffix, "CF") {
        Some(&["api.cloudflare.com"])
    } else if matches_prefix_token(suffix, "FLY") {
        Some(&["api.machines.dev", "api.fly.io"])
    } else if matches_prefix_token(suffix, "RESEND") {
        Some(&["api.resend.com"])
    } else if matches_prefix_token(suffix, "SENDGRID") {
        Some(&["api.sendgrid.com"])
    } else {
        None
    }
}

fn matches_prefix_token(suffix: &str, token: &str) -> bool {
    suffix == token
        || suffix
            .strip_prefix(token)
            .is_some_and(|rest| rest.starts_with('_'))
}

/// Returns `true` if `host` matches an exact host or `*.example.com` wildcard pattern
/// (case-insensitive, stripping optional `:port` and trailing `.`).
pub fn host_matches_pattern(host: &str, pattern: &str) -> bool {
    let normalized_host = normalize_host(host);
    let normalized_pattern = pattern.trim().to_ascii_lowercase();
    let normalized_pattern = normalized_pattern.trim_end_matches('.');
    if normalized_host.is_empty() || normalized_pattern.is_empty() {
        return false;
    }
    if let Some(suffix) = normalized_pattern.strip_prefix("*.") {
        if suffix.is_empty() {
            return false;
        }
        normalized_host.len() > suffix.len() + 1
            && normalized_host.ends_with(suffix)
            && normalized_host.as_bytes()[normalized_host.len() - suffix.len() - 1] == b'.'
    } else {
        normalized_host == normalized_pattern
    }
}

fn transport_allows_substitution(host: &str, is_https: bool) -> bool {
    let host = host.trim();
    let hostname = host
        .rsplit_once(':')
        .filter(|(_, port)| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()))
        .map_or(host, |(hostname, _)| hostname);
    is_https
        || matches!(hostname, "127.0.0.1" | "[::1]")
        || hostname.eq_ignore_ascii_case("localhost")
}

/// Determines whether `placeholder` is permitted to be substituted on `target_host`
/// in either HTTP headers (`in_body == false`) or the HTTP request body (`in_body == true`).
/// HTTPS is required for targets outside loopback.
pub fn is_placeholder_allowed_for_host(
    placeholder: &str,
    target_host: &str,
    is_https: bool,
    in_body: bool,
    secret_scopes: &BTreeMap<String, SecretScopeConfig>,
) -> bool {
    if !transport_allows_substitution(target_host, is_https) {
        return false;
    }
    let normalized_host = normalize_host(target_host);
    let llm_host = KNOWN_LLM_API_HOSTS.contains(&normalized_host.as_str());

    if in_body {
        // Never substitute ghost credentials into the request body of a known LLM inference host.
        if llm_host {
            return false;
        }
        // Body substitution is denied by default to prevent read-back exfiltration.
        // Only allow when an explicit `[secrets.<NAME>]` scope opts in with `allow_body = true`
        // and the target host matches `scope.hosts`.
        return find_secret_scope(secret_scopes, placeholder).is_some_and(|scope| {
            scope.allow_body == Some(true)
                && scope
                    .hosts
                    .iter()
                    .any(|pattern| host_matches_pattern(&normalized_host, pattern))
        });
    }

    if let Some(scope) = find_secret_scope(secret_scopes, placeholder) {
        return scope
            .hosts
            .iter()
            .any(|pattern| host_matches_pattern(&normalized_host, pattern));
    }

    if let Some(default_hosts) = default_allowed_hosts_for_placeholder(placeholder) {
        return default_hosts
            .iter()
            .any(|pattern| host_matches_pattern(&normalized_host, pattern));
    }

    // Unknown/custom placeholder without an explicit [secrets.*] override:
    // allow on non-LLM hosts, deny/skip on known LLM hosts.
    !llm_host
}

/// Checks for an explicit or built-in host pin, excluding the default custom-secret fallback.
pub fn is_placeholder_host_pinned(
    placeholder: &str,
    host: &str,
    secret_scopes: &BTreeMap<String, SecretScopeConfig>,
) -> bool {
    if let Some(scope) = find_secret_scope(secret_scopes, placeholder) {
        return scope
            .hosts
            .iter()
            .any(|pin| host_matches_pattern(host, pin));
    }
    default_allowed_hosts_for_placeholder(placeholder)
        .is_some_and(|pins| pins.iter().any(|pin| host_matches_pattern(host, pin)))
}

/// Returns `true` when `placeholder` is a valid `HYP_GHOST_*` placeholder that has
/// neither an explicit `[secrets.*]` scope override nor a built-in provider default
/// host allowlist.
pub fn is_unscoped_custom_placeholder(
    placeholder: &str,
    secret_scopes: &BTreeMap<String, SecretScopeConfig>,
) -> bool {
    is_valid_placeholder(placeholder)
        && find_secret_scope(secret_scopes, placeholder).is_none()
        && default_allowed_hosts_for_placeholder(placeholder).is_none()
}

fn find_secret_scope<'a>(
    scopes: &'a BTreeMap<String, SecretScopeConfig>,
    placeholder: &str,
) -> Option<&'a SecretScopeConfig> {
    if let Some(scope) = scopes.get(placeholder) {
        return Some(scope);
    }
    if let Some(stripped) = placeholder.strip_prefix(GHOST_PLACEHOLDER_PREFIX)
        && let Some(scope) = scopes.get(stripped)
    {
        return Some(scope);
    }
    scopes.iter().find_map(|(key, scope)| {
        if normalize_secret_scope_key(key) == placeholder {
            Some(scope)
        } else {
            None
        }
    })
}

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

    #[error("failed to JSON-escape a ghost credential")]
    JsonSecretEncoding,

    #[error(
        "secret for ghost placeholder '{placeholder}' contains characters that are not safe to place in a URI"
    )]
    UnsafeUriSecret { placeholder: String },

    #[error(
        "secret for ghost placeholder '{placeholder}' contains characters (':' in username or control characters) that are not safe in a Basic auth header"
    )]
    UnsafeBasicAuthSecret { placeholder: String },

    #[error("missing secret for ghost placeholder '{placeholder}'")]
    MissingSecret { placeholder: String },

    #[error("compressed upstream response ({encoding}) rejected while secret scrubbing is active")]
    CompressedResponseRejected { encoding: String },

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
        let mut seen = BTreeSet::new();
        for item in &self.injected {
            seen.insert(item.placeholder.clone());
        }
        seen.into_iter().collect()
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
    let name = name.trim().to_ascii_lowercase();
    matches!(
        name.as_str(),
        "host" | "content-length" | "transfer-encoding" | "connection" | "upgrade"
    ) || name.starts_with("sec-websocket-")
}

/// Validates that an upstream response is not compressed when secrets were injected.
///
/// When `has_injected_secrets` is `true`, any non-empty `content-encoding` header
/// (case-insensitive) other than `"identity"` is rejected so compressed payloads
/// cannot bypass raw response scrubbing.
pub fn validate_response_encoding(
    headers: &[(String, String)],
    has_injected_secrets: bool,
) -> Result<(), GhostError> {
    if !has_injected_secrets {
        return Ok(());
    }

    for (name, value) in headers {
        if name.trim().eq_ignore_ascii_case("content-encoding") {
            let trimmed = value.trim();
            if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("identity") {
                return Err(GhostError::CompressedResponseRejected {
                    encoding: trimmed.to_owned(),
                });
            }
        }
    }

    Ok(())
}

// Bound the lookahead even if an upstream sends a stream of mask characters. This
// accommodates provider fingerprints that use a fixed mask as well as per-character masks.
const MAX_MASK_CHARS: usize = 256;
const MAX_MASK_CHAR_BYTES: usize = 6; // A JSON Unicode escape.
const ENCODED_MASKS: &[(&[u8], bool)] = &[
    ("•".as_bytes(), false),
    ("…".as_bytes(), true),
    (br"\u002a", false),
    (br"\u002e", false),
    (br"\u0078", false),
    (br"\u0058", false),
    (br"\u2022", false),
    (br"\u2026", true),
];

struct MaskedRule {
    secret: SecretValue,
    min_prefix_bytes: usize,
    min_suffix_bytes: usize,
    marker: Vec<u8>,
}

impl MaskedRule {
    fn new(item: &InjectedSecret) -> Option<Self> {
        let secret = item.secret.expose();
        let (min_prefix_bytes, _) = secret.char_indices().nth(3)?;
        let (suffix_start, _) = secret.char_indices().rev().nth(1)?;
        (min_prefix_bytes < suffix_start).then(|| Self {
            secret: item.secret.clone(),
            min_prefix_bytes,
            min_suffix_bytes: secret.len() - suffix_start,
            marker: format!("[REDACTED:{}]", item.placeholder).into_bytes(),
        })
    }

    /// Returns the longest match and whether looking at more bytes could extend it.
    fn match_start(&self, input: &[u8], at_eof: bool) -> (usize, bool) {
        let secret = self.secret.expose();
        let common = input
            .iter()
            .zip(secret.as_bytes())
            .take_while(|(a, b)| a == b)
            .count();
        let mut length = 0;
        let mut partial = false;
        let mut prefix = self.min_prefix_bytes;
        let max_prefix = common.min(secret.len() - self.min_suffix_bytes - 1);

        while prefix <= max_prefix {
            if !secret.is_char_boundary(prefix) {
                prefix += 1;
                continue;
            }

            let mut end = prefix;
            let mut has_ellipsis = false;
            for count in 1..=MAX_MASK_CHARS {
                let Some((size, ellipsis)) = mask_char(&input[end..]) else {
                    partial |= !at_eof && is_partial_mask(&input[end..]);
                    break;
                };
                end += size;
                has_ellipsis |= ellipsis;

                if count >= 3 || has_ellipsis {
                    let max_suffix = secret.len() - prefix - 1;
                    let (suffix_len, suffix_partial) =
                        self.match_suffix(&input[end..], max_suffix, at_eof);
                    if suffix_len != 0 {
                        length = length.max(end + suffix_len);
                    }
                    partial |= suffix_partial;
                }
            }

            // Every later eligible prefix in this same run has fewer mask characters
            // and leaves less of the secret available for the suffix.
            prefix = (prefix + 1).max(end);
        }

        (length, partial)
    }

    fn match_suffix(&self, input: &[u8], max: usize, at_eof: bool) -> (usize, bool) {
        let secret = self.secret.expose();
        let shorter_suffixes = self.min_suffix_bytes..=max.min(input.len());
        let length = shorter_suffixes
            .rev()
            .find(|&len| {
                let start = secret.len() - len;
                secret.is_char_boundary(start)
                    && (at_eof || len < input.len())
                    && !input
                        .get(len)
                        .is_some_and(|&byte| fingerprint_word_byte(byte))
                    && input[..len]
                        .ends_with(&secret.as_bytes()[secret.len() - self.min_suffix_bytes..])
                    && input.starts_with(&secret.as_bytes()[start..])
            })
            .unwrap_or(0);
        let partial = !at_eof
            && (self.min_suffix_bytes.max(input.len())..=max).any(|len| {
                let start = secret.len() - len;
                secret.is_char_boundary(start) && secret.as_bytes()[start..].starts_with(input)
            });
        (length, partial)
    }
}

fn mask_char(input: &[u8]) -> Option<(usize, bool)> {
    if matches!(input, [b'*' | b'.' | b'x' | b'X', ..]) {
        return Some((1, false));
    }
    ENCODED_MASKS.iter().find_map(|(mask, ellipsis)| {
        input
            .get(..mask.len())
            .filter(|prefix| prefix.eq_ignore_ascii_case(mask))
            .map(|_| (mask.len(), *ellipsis))
    })
}

fn is_partial_mask(input: &[u8]) -> bool {
    ENCODED_MASKS.iter().any(|(mask, _)| {
        mask.get(..input.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(input))
    })
}

fn fingerprint_word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')
}

/// Pure, deterministic rolling sliding-window scrubber for streaming responses
/// (such as chunked HTTP bodies and `text/event-stream` SSE streams).
///
/// Holds back at most `max_needle_len - 1` trailing bytes between chunks so secrets
/// split across arbitrary chunk boundaries cannot slip through while keeping memory
/// bounded to `O(max_secret_len)`.
pub struct StreamScrubber {
    rules: Vec<(Zeroizing<Vec<u8>>, Vec<u8>)>,
    first_bytes: [bool; 256],
    masked_rules: Vec<MaskedRule>,
    previous_byte: Option<u8>,
    holdback: usize,
    buf: Zeroizing<Vec<u8>>,
    redacted_count: usize,
}

impl StreamScrubber {
    pub fn new(secrets: &[InjectedSecret]) -> Self {
        let rules = build_scrubber_rules(secrets);
        let mut first_bytes = [false; 256];
        let mut max_needle_len = 0usize;

        for (needle, _) in &rules {
            if let Some(&first) = needle.first() {
                first_bytes[first as usize] = true;
            }
            if needle.len() > max_needle_len {
                max_needle_len = needle.len();
            }
        }

        let masked_rules: Vec<_> = secrets.iter().filter_map(MaskedRule::new).collect();
        let holdback = masked_rules
            .iter()
            .fold(max_needle_len.saturating_sub(1), |max, rule| {
                max.max(rule.secret.expose().len() + MAX_MASK_CHARS * MAX_MASK_CHAR_BYTES)
            });
        Self {
            rules,
            first_bytes,
            masked_rules,
            previous_byte: None,
            holdback,
            buf: Zeroizing::new(Vec::with_capacity(holdback)),
            redacted_count: 0,
        }
    }

    /// Returns the number of trailing bytes held back between chunks.
    pub fn holdback(&self) -> usize {
        self.holdback
    }

    /// Returns the total number of secret occurrences redacted so far.
    pub fn redacted_count(&self) -> usize {
        self.redacted_count
    }

    /// Scrubs a complete WebSocket message without carrying bytes across message boundaries.
    /// Returns `None` if the input or redacted output would exceed `max_bytes`.
    pub fn scrub_message(&self, message: &[u8], max_bytes: usize) -> Option<Vec<u8>> {
        if message.len() > max_bytes {
            return None;
        }

        self.scrub(message, None, true, max_bytes)
            .ok()
            .map(|(out, _, _)| out)
    }

    fn scrub(
        &self,
        bytes: &[u8],
        previous_byte: Option<u8>,
        at_eof: bool,
        max_bytes: usize,
    ) -> Result<(Vec<u8>, usize, usize), GhostError> {
        let mut out = Vec::with_capacity(bytes.len().min(max_bytes));
        let mut pos = 0;
        let mut count = 0;
        while let Some(&byte) = bytes.get(pos) {
            let input = &bytes[pos..];
            let mut matched = None;
            if self.first_bytes[byte as usize] {
                for (needle, marker) in &self.rules {
                    if input.starts_with(needle.as_slice()) {
                        matched = Some((needle.len(), marker.as_slice()));
                        break;
                    }
                    if !at_eof && needle.starts_with(input) {
                        return Ok((out, pos, count));
                    }
                }
                // Match a fingerprint at a token boundary, even if the real secret
                // contains mask characters that are also part of the visible prefix/suffix.
                let preceding = if pos == 0 {
                    previous_byte
                } else {
                    Some(bytes[pos - 1])
                };
                if !preceding.is_some_and(fingerprint_word_byte) {
                    for rule in &self.masked_rules {
                        if rule.secret.expose().as_bytes()[0] != byte {
                            continue;
                        }
                        let (len, partial) = rule.match_start(input, at_eof);
                        if partial {
                            return Ok((out, pos, count));
                        }
                        if len > matched.map_or(0, |(len, _)| len) {
                            matched = Some((len, rule.marker.as_slice()));
                        }
                    }
                }
            }

            let (consumed, replacement) = matched.unwrap_or((1, std::slice::from_ref(&byte)));
            if replacement.len() > max_bytes - out.len() {
                return Err(GhostError::ResponseBodyTooLarge {
                    size: out.len().saturating_add(replacement.len()),
                    max: max_bytes,
                });
            }
            out.extend_from_slice(replacement);
            pos += consumed;
            count += usize::from(matched.is_some());
        }
        Ok((out, pos, count))
    }

    /// Appends a chunk, retaining only a trailing candidate that could still match.
    pub fn push_chunk(&mut self, chunk: &[u8]) -> Vec<u8> {
        if self.rules.is_empty() {
            return chunk.to_vec();
        }
        if chunk.is_empty() {
            return Vec::new();
        }
        self.buf.extend_from_slice(chunk);
        let Ok((out, consumed, count)) =
            self.scrub(&self.buf, self.previous_byte, false, usize::MAX)
        else {
            return Vec::new();
        };
        if consumed != 0 {
            self.previous_byte = self.buf.get(consumed - 1).copied();
            self.buf.drain(..consumed);
        }
        self.redacted_count += count;
        out
    }

    /// Scrubs and flushes any remaining held-back tail bytes on EOF.
    pub fn finish(self) -> Vec<u8> {
        self.scrub(&self.buf, self.previous_byte, true, usize::MAX)
            .map(|(out, _, _)| out)
            .unwrap_or_default()
    }
}

impl Drop for StreamScrubber {
    fn drop(&mut self) {
        self.first_bytes.zeroize();
        self.buf.zeroize();
        for (needle, _) in &mut self.rules {
            needle.zeroize();
        }
    }
}

impl fmt::Debug for StreamScrubber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamScrubber")
            .field("rule_count", &self.rules.len())
            .field("holdback", &self.holdback)
            .field("buffered_len", &self.buf.len())
            .field("redacted_count", &self.redacted_count)
            .finish()
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct GhostEngine;

/// Host pins and exceptions approved for a single outbound push request.
pub struct GhostPushScope<'a> {
    pub host: &'a str,
    pub is_https: bool,
    pub secret_scopes: &'a BTreeMap<String, SecretScopeConfig>,
    pub approved: &'a [String],
}

impl GhostPushScope<'_> {
    fn allows(&self, placeholder: &str, in_body: bool) -> bool {
        (self.approved.iter().any(|approved| approved == placeholder)
            && transport_allows_substitution(self.host, self.is_https))
            || (is_placeholder_host_pinned(placeholder, self.host, self.secret_scopes)
                && is_placeholder_allowed_for_host(
                    placeholder,
                    self.host,
                    self.is_https,
                    in_body,
                    self.secret_scopes,
                ))
    }
}

enum RequestBodySubstitution {
    Skip,
    Raw,
    Json,
}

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

    /// Scans an HTTP header value for valid `HYP_GHOST_*` placeholders, including inside
    /// Base64-encoded `Authorization: Basic ...` credentials so TOFU, broker blocks, and
    /// escalation/audit metadata see Basic-auth placeholders before substitution.
    pub fn find_header_placeholders(name: &str, value: &str) -> Vec<String> {
        let mut seen = BTreeSet::new();
        for (_, _, placeholder) in scan_placeholder_spans(value) {
            seen.insert(placeholder.to_owned());
        }
        if name.trim().eq_ignore_ascii_case("authorization")
            && let Some((_, decoded)) = decode_basic_authorization(value)
        {
            for (_, _, placeholder) in scan_placeholder_spans(decoded.as_str()) {
                seen.insert(placeholder.to_owned());
            }
        }
        seen.into_iter().collect()
    }

    /// Validates that an upstream response is not compressed when secrets were injected.
    pub fn validate_response_encoding(
        headers: &[(String, String)],
        has_injected_secrets: bool,
    ) -> Result<(), GhostError> {
        validate_response_encoding(headers, has_injected_secrets)
    }

    /// Substitutes host-pinned `HYP_GHOST_*` placeholders inside a request's `PathAndQuery`
    /// (for example `?key=HYP_GHOST_GEMINI_API_KEY` or `/botHYP_GHOST_TELEGRAM_TOKEN/...`).
    ///
    /// Rejects any substituted secret containing CR, LF, NUL, or ASCII whitespace so the
    /// resulting URI cannot smuggle headers or break HTTP framing. Callers MUST still
    /// re-validate the returned string with `http::uri::PathAndQuery::from_str`.
    pub fn substitute_path_and_query(
        &self,
        path_and_query: &str,
        host: &str,
        is_https: bool,
        vault: &dyn SecretVault,
        secret_scopes: &BTreeMap<String, SecretScopeConfig>,
    ) -> Result<(String, Vec<InjectedSecret>), GhostError> {
        self.substitute_path_and_query_inner(path_and_query, vault, |placeholder| {
            is_placeholder_allowed_for_host(placeholder, host, is_https, false, secret_scopes)
        })
    }

    /// Substitutes allowed URI placeholders in a push session with the usual URI safety checks.
    pub fn substitute_push_path_and_query(
        &self,
        path_and_query: &str,
        vault: &dyn SecretVault,
        scope: &GhostPushScope<'_>,
    ) -> Result<(String, Vec<InjectedSecret>), GhostError> {
        self.substitute_path_and_query_inner(path_and_query, vault, |placeholder| {
            scope.allows(placeholder, false)
        })
    }

    fn substitute_path_and_query_inner(
        &self,
        path_and_query: &str,
        vault: &dyn SecretVault,
        allow_placeholder: impl Fn(&str) -> bool,
    ) -> Result<(String, Vec<InjectedSecret>), GhostError> {
        let mut resolved: BTreeMap<String, SecretValue> = BTreeMap::new();
        let replaced = replace_placeholders_in_str(
            path_and_query,
            vault,
            &mut resolved,
            allow_placeholder,
            false,
        )?;

        // Only allow characters that cannot change URI structure (no `/ ? # & = + %`, no
        // whitespace or controls), so the substituted URI is the one policy already evaluated.
        for (placeholder, secret) in &resolved {
            let value = secret.expose();
            // A value made only of dots could form a `.`/`..` path segment that upstreams
            // normalize to a different route than the one policy evaluated.
            if !value.bytes().all(is_uri_safe_secret_byte) || value.bytes().all(|b| b == b'.') {
                return Err(GhostError::UnsafeUriSecret {
                    placeholder: placeholder.clone(),
                });
            }
        }

        let injected = resolved
            .into_iter()
            .map(|(placeholder, secret)| InjectedSecret {
                placeholder,
                secret,
            })
            .collect();
        Ok((replaced, injected))
    }

    pub fn substitute_request(
        &self,
        headers: &[(String, String)],
        body: &[u8],
        max_body_bytes: usize,
        vault: &dyn SecretVault,
    ) -> Result<SubstitutedRequest, GhostError> {
        self.substitute_request_inner(
            headers,
            body,
            max_body_bytes,
            vault,
            |_, _| true,
            RequestBodySubstitution::Raw,
        )
    }

    /// Substitutes ghost credential placeholders in headers and (when permitted) body
    /// for a specific target `host`, enforcing secure transport, LLM API body protection, built-in
    /// provider host scoping, explicit `[secrets.*]` overrides, and `[REDACTED:...]`
    /// marker preservation.
    ///
    /// Placeholders that are not permitted for `host` (or that appear in the body of a
    /// known LLM inference host, or inside `[REDACTED:...]`) are left literal without
    /// querying the vault or recording them as injected.
    #[allow(clippy::too_many_arguments)]
    pub fn substitute_request_for_host(
        &self,
        host: &str,
        is_https: bool,
        headers: &[(String, String)],
        body: &[u8],
        max_body_bytes: usize,
        vault: &dyn SecretVault,
        secret_scopes: &BTreeMap<String, SecretScopeConfig>,
    ) -> Result<SubstitutedRequest, GhostError> {
        self.substitute_request_inner(
            headers,
            body,
            max_body_bytes,
            vault,
            |placeholder, in_body| {
                is_placeholder_allowed_for_host(placeholder, host, is_https, in_body, secret_scopes)
            },
            if is_llm_api_host(host) {
                RequestBodySubstitution::Skip
            } else {
                RequestBodySubstitution::Raw
            },
        )
    }

    /// Applies pins and request-specific push approvals. JSON bodies receive escaped values.
    pub fn substitute_push_request(
        &self,
        headers: &[(String, String)],
        body: &[u8],
        max_body_bytes: usize,
        vault: &dyn SecretVault,
        scope: &GhostPushScope<'_>,
    ) -> Result<SubstitutedRequest, GhostError> {
        let body_substitution = if scope.approved.is_empty() && is_llm_api_host(scope.host) {
            RequestBodySubstitution::Skip
        } else if headers.iter().any(|(name, value)| {
            let media_type = value.split(';').next().unwrap_or_default().trim();
            name.eq_ignore_ascii_case("content-type")
                && (media_type.eq_ignore_ascii_case("application/json")
                    || media_type.to_ascii_lowercase().ends_with("+json"))
        }) {
            RequestBodySubstitution::Json
        } else {
            RequestBodySubstitution::Raw
        };
        self.substitute_request_inner(
            headers,
            body,
            max_body_bytes,
            vault,
            |placeholder, in_body| scope.allows(placeholder, in_body),
            body_substitution,
        )
    }

    fn substitute_request_inner(
        &self,
        headers: &[(String, String)],
        body: &[u8],
        max_body_bytes: usize,
        vault: &dyn SecretVault,
        allow_placeholder: impl Fn(&str, bool) -> bool,
        body_substitution: RequestBodySubstitution,
    ) -> Result<SubstitutedRequest, GhostError> {
        if body.len() > max_body_bytes {
            return Err(GhostError::RequestBodyTooLarge {
                size: body.len(),
                max: max_body_bytes,
            });
        }

        let mut resolved: BTreeMap<String, SecretValue> = BTreeMap::new();
        let mut extra_scrub_secrets: Vec<InjectedSecret> = Vec::new();
        let mut out_headers = Vec::with_capacity(headers.len());

        for (name, value) in headers {
            if is_hop_by_hop_header(name) {
                out_headers.push((name.clone(), value.clone()));
                continue;
            }
            let allow = |placeholder: &str| allow_placeholder(placeholder, false);
            if name.trim().eq_ignore_ascii_case("authorization")
                && let Some(swapped) = substitute_basic_authorization(
                    value,
                    vault,
                    &mut resolved,
                    &mut extra_scrub_secrets,
                    allow,
                )?
            {
                out_headers.push((name.clone(), swapped));
                continue;
            }
            let replaced = replace_placeholders_in_str(value, vault, &mut resolved, allow, false)?;
            out_headers.push((name.clone(), replaced));
        }

        let out_body = if matches!(body_substitution, RequestBodySubstitution::Skip) {
            body.to_vec()
        } else {
            match std::str::from_utf8(body) {
                Ok(text) => {
                    let replaced = replace_placeholders_in_str(
                        text,
                        vault,
                        &mut resolved,
                        |placeholder| allow_placeholder(placeholder, true),
                        matches!(body_substitution, RequestBodySubstitution::Json),
                    )?;
                    replaced.into_bytes()
                }
                Err(_) => {
                    if contains_unredacted_placeholder_prefix(body) {
                        return Err(GhostError::NonUtf8BodyWithPlaceholder);
                    }
                    body.to_vec()
                }
            }
        };

        let mut injected: Vec<InjectedSecret> = resolved
            .into_iter()
            .map(|(placeholder, secret)| InjectedSecret {
                placeholder,
                secret,
            })
            .collect();
        injected.extend(extra_scrub_secrets);

        if !injected.is_empty() {
            out_headers.retain(|(name, _)| !name.trim().eq_ignore_ascii_case("accept-encoding"));
            out_headers.push(("accept-encoding".to_owned(), "identity".to_owned()));
        }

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

        Self::validate_response_encoding(headers, true)?;

        if body.len() > max_body_bytes {
            return Err(GhostError::ResponseBodyTooLarge {
                size: body.len(),
                max: max_body_bytes,
            });
        }

        let scrubber = StreamScrubber::new(injected);
        let mut total_redactions = 0usize;
        let mut out_headers = Vec::with_capacity(headers.len());

        for (name, value) in headers {
            let (bytes, _, count) = scrubber.scrub(value.as_bytes(), None, true, usize::MAX)?;
            total_redactions += count;
            let scrubbed_value = String::from_utf8(bytes)
                .unwrap_or_else(|e| String::from_utf8_lossy(&e.into_bytes()).into_owned());
            out_headers.push((name.clone(), scrubbed_value));
        }

        let (out_body, _, count) = scrubber.scrub(body, None, true, max_body_bytes)?;
        total_redactions += count;

        Ok(RedactedResponse {
            headers: out_headers,
            body: out_body,
            redacted_count: total_redactions,
        })
    }
}

/// RFC 3986 unreserved characters plus sub-delimiters that are inert in both a path segment
/// and a query value (`:` `@` `!` `$` `'` `(` `)` `*` `,` `;`).
fn is_uri_safe_secret_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'-' | b'.'
                | b'_'
                | b'~'
                | b':'
                | b'@'
                | b'!'
                | b'$'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b','
                | b';'
        )
}

/// Builds `(needle, replacement)` rules for raw, percent-encoded, Base64 (standard & URL-safe,
/// padded & unpadded), HTTP Basic Auth (`:<secret>` & `<secret>:`), and JSON-escaped secret
/// variants, sorted longest-first to prevent partial prefix shadowing.
fn build_scrubber_rules(injected: &[InjectedSecret]) -> Vec<(Zeroizing<Vec<u8>>, Vec<u8>)> {
    use base64::Engine as _;
    use base64::engine::general_purpose::{
        STANDARD as B64_STD, STANDARD_NO_PAD as B64_STD_NOPAD, URL_SAFE as B64_URL,
        URL_SAFE_NO_PAD as B64_URL_NOPAD,
    };

    let mut rules: Vec<(Zeroizing<Vec<u8>>, Vec<u8>)> = Vec::new();
    let mut seen: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();

    let mut push_unique = |needle: Vec<u8>, replacement: &[u8]| {
        if !needle.is_empty() && seen.insert(needle.clone()) {
            rules.push((Zeroizing::new(needle), replacement.to_vec()));
        }
    };

    for item in injected {
        if item.secret.is_empty() {
            continue;
        }
        let raw_str = item.secret.expose();
        let raw = raw_str.as_bytes();
        let replacement = format!("[REDACTED:{}]", item.placeholder).into_bytes();

        // 1. Raw secret
        push_unique(raw.to_vec(), &replacement);

        // 2. Percent-encoded (upper + lower)
        let upper_pct = percent_encode(raw, true);
        if upper_pct.as_bytes() != raw {
            let lower_pct = percent_encode(raw, false);
            push_unique(upper_pct.into_bytes(), &replacement);
            push_unique(lower_pct.into_bytes(), &replacement);
        }

        // 3. Base64 variants (standard, URL-safe, padded & unpadded)
        push_unique(B64_STD.encode(raw).into_bytes(), &replacement);
        push_unique(B64_STD_NOPAD.encode(raw).into_bytes(), &replacement);
        push_unique(B64_URL.encode(raw).into_bytes(), &replacement);
        push_unique(B64_URL_NOPAD.encode(raw).into_bytes(), &replacement);

        // 4. Common HTTP Basic Auth encodings (`<secret>:` and `:<secret>`)
        let basic_user = Zeroizing::new(format!("{raw_str}:"));
        push_unique(
            B64_STD.encode(basic_user.as_bytes()).into_bytes(),
            &replacement,
        );
        let basic_pass = Zeroizing::new(format!(":{raw_str}"));
        push_unique(
            B64_STD.encode(basic_pass.as_bytes()).into_bytes(),
            &replacement,
        );

        // 5. JSON-escaped string body (stripped of surrounding quotes)
        if let Ok(json_quoted) = serde_json::to_string(raw_str)
            && json_quoted.len() >= 2
        {
            let inner = &json_quoted[1..json_quoted.len() - 1];
            push_unique(inner.as_bytes().to_vec(), &replacement);
        }

        // 6. Additional encoded/transformed forms for secrets >= 6 bytes (avoids false positives on tiny strings)
        if raw.len() >= 6 {
            // Hex encoding (lowercase & uppercase)
            push_unique(hex_encode(raw, false).into_bytes(), &replacement);
            push_unique(hex_encode(raw, true).into_bytes(), &replacement);

            // Full percent-encoding (%XX for every byte, lowercase & uppercase)
            push_unique(full_percent_encode(raw, false).into_bytes(), &replacement);
            push_unique(full_percent_encode(raw, true).into_bytes(), &replacement);

            // Reversed character string
            let reversed: String = raw_str.chars().rev().collect();
            push_unique(reversed.into_bytes(), &replacement);

            // JSON \u00XX unicode-escaped form (lowercase & uppercase)
            push_unique(
                json_unicode_escape(raw_str, false).into_bytes(),
                &replacement,
            );
            push_unique(
                json_unicode_escape(raw_str, true).into_bytes(),
                &replacement,
            );
        }
    }

    rules.sort_by_key(|(needle, _)| std::cmp::Reverse(needle.len()));
    rules
}

/// Upper bound on the Base64 credential of a `Basic` Authorization header we will decode.
const MAX_BASIC_CREDENTIAL_B64_BYTES: usize = 8 * 1024;

/// Decodes an `Authorization: Basic <base64>` header value into `(scheme, "user:pass")`
/// when it is well-formed UTF-8, contains a `:` separator, and is within the bounded cap.
fn decode_basic_authorization(value: &str) -> Option<(&str, Zeroizing<String>)> {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as B64_STD;

    let trimmed = value.trim();
    let (scheme, credential) = trimmed.split_once(|c: char| c.is_ascii_whitespace())?;
    let credential = credential.trim();
    if !scheme.eq_ignore_ascii_case("basic")
        || credential.is_empty()
        || credential.len() > MAX_BASIC_CREDENTIAL_B64_BYTES
    {
        return None;
    }
    let decoded = Zeroizing::new(B64_STD.decode(credential).ok()?);
    let text = String::from_utf8(decoded.to_vec()).ok()?;
    let text = Zeroizing::new(text);
    if !text.contains(':') {
        return None;
    }
    Some((scheme, text))
}

/// Swaps placeholders that clients Base64-encode inside `Authorization: Basic ...`
/// (for example `curl -u HYP_GHOST_STRIPE_KEY:`).
///
/// Returns `Ok(None)` when the header is not a decodable Basic credential containing an
/// allowed placeholder, so the caller falls back to plain-text substitution. Scans the
/// unsplit `user:pass` text so `[REDACTED:HYP_GHOST_*]` markers are preserved intact, rejects
/// `:` inside substituted usernames and ASCII control bytes anywhere in Basic secrets (fail
/// closed), and records the full substituted `user:pass` credential for Base64 response scrubbing.
fn substitute_basic_authorization<F>(
    value: &str,
    vault: &dyn SecretVault,
    resolved: &mut BTreeMap<String, SecretValue>,
    extra_scrub_secrets: &mut Vec<InjectedSecret>,
    allow_placeholder: F,
) -> Result<Option<String>, GhostError>
where
    F: Fn(&str) -> bool,
{
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as B64_STD;

    let Some((scheme, text)) = decode_basic_authorization(value) else {
        return Ok(None);
    };
    let Some(colon_pos) = text.find(':') else {
        return Ok(None);
    };
    let spans = scan_placeholder_spans(text.as_str());
    if !spans
        .iter()
        .any(|(_, _, placeholder)| allow_placeholder(placeholder))
    {
        return Ok(None);
    }

    let mut joined = Zeroizing::new(String::with_capacity(text.len()));
    let mut cursor = 0usize;
    let mut first_non_empty_placeholder: Option<String> = None;

    for (start, end, placeholder) in spans {
        if !allow_placeholder(placeholder) {
            continue;
        }
        let secret = resolve_placeholder_secret(placeholder, vault, resolved)?;
        let secret_str = secret.expose();
        if secret_str.bytes().any(|b| b.is_ascii_control())
            || (end <= colon_pos && secret_str.contains(':'))
        {
            return Err(GhostError::UnsafeBasicAuthSecret {
                placeholder: placeholder.to_owned(),
            });
        }
        joined.push_str(&text[cursor..start]);
        joined.push_str(secret_str);
        if !secret_str.is_empty() && first_non_empty_placeholder.is_none() {
            first_non_empty_placeholder = Some(placeholder.to_owned());
        }
        cursor = end;
    }
    joined.push_str(&text[cursor..]);

    if let Some(placeholder) = first_non_empty_placeholder {
        extra_scrub_secrets.push(InjectedSecret {
            placeholder,
            secret: SecretValue::new(joined.as_str()),
        });
    }

    Ok(Some(format!(
        "{scheme} {}",
        B64_STD.encode(joined.as_bytes())
    )))
}

fn resolve_placeholder_secret<'a>(
    placeholder: &str,
    vault: &dyn SecretVault,
    resolved: &'a mut BTreeMap<String, SecretValue>,
) -> Result<&'a SecretValue, GhostError> {
    if !resolved.contains_key(placeholder) {
        let fetched = vault.get(placeholder).map_err(|err| match err {
            VaultError::NotFound(_) => GhostError::MissingSecret {
                placeholder: placeholder.to_owned(),
            },
            other => GhostError::Vault {
                placeholder: placeholder.to_owned(),
                source: other,
            },
        })?;
        resolved.insert(placeholder.to_owned(), fetched);
    }
    resolved
        .get(placeholder)
        .ok_or_else(|| GhostError::MissingSecret {
            placeholder: placeholder.to_owned(),
        })
}

fn replace_placeholders_in_str<F>(
    input: &str,
    vault: &dyn SecretVault,
    resolved: &mut BTreeMap<String, SecretValue>,
    allow_placeholder: F,
    json_escape: bool,
) -> Result<String, GhostError>
where
    F: Fn(&str) -> bool,
{
    let spans = scan_placeholder_spans(input);
    if spans.is_empty() {
        return Ok(input.to_owned());
    }

    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;

    for (start, end, placeholder) in spans {
        if !allow_placeholder(placeholder) {
            continue;
        }

        out.push_str(&input[cursor..start]);

        let secret = resolve_placeholder_secret(placeholder, vault, resolved)?;
        if json_escape {
            let quoted = Zeroizing::new(
                serde_json::to_string(secret.expose())
                    .map_err(|_| GhostError::JsonSecretEncoding)?,
            );
            out.push_str(&quoted[1..quoted.len() - 1]);
        } else {
            out.push_str(secret.expose());
        }
        cursor = end;
    }

    out.push_str(&input[cursor..]);
    Ok(out)
}

fn is_preceded_by_redacted_marker(bytes: &[u8], start: usize) -> bool {
    start >= REDACTED_MARKER_PREFIX.len()
        && &bytes[start - REDACTED_MARKER_PREFIX.len()..start] == REDACTED_MARKER_PREFIX
}

fn contains_unredacted_placeholder_prefix(haystack: &[u8]) -> bool {
    let prefix = GHOST_PLACEHOLDER_PREFIX.as_bytes();
    let mut pos = 0usize;
    while pos + prefix.len() <= haystack.len() {
        let Some(rel) = find_subslice(&haystack[pos..], prefix) else {
            return false;
        };
        let start = pos + rel;
        if !is_preceded_by_redacted_marker(haystack, start) {
            return true;
        }
        pos = start + prefix.len();
    }
    false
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

        if is_preceded_by_redacted_marker(bytes, start) {
            pos = end;
            continue;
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

fn hex_encode(input: &[u8], uppercase: bool) -> String {
    const UPPER: &[u8; 16] = b"0123456789ABCDEF";
    const LOWER: &[u8; 16] = b"0123456789abcdef";
    let hex = if uppercase { UPPER } else { LOWER };

    let mut out = String::with_capacity(input.len() * 2);
    for &b in input {
        out.push(hex[(b >> 4) as usize] as char);
        out.push(hex[(b & 0x0f) as usize] as char);
    }
    out
}

fn full_percent_encode(input: &[u8], uppercase: bool) -> String {
    const UPPER: &[u8; 16] = b"0123456789ABCDEF";
    const LOWER: &[u8; 16] = b"0123456789abcdef";
    let hex = if uppercase { UPPER } else { LOWER };

    let mut out = String::with_capacity(input.len() * 3);
    for &b in input {
        out.push('%');
        out.push(hex[(b >> 4) as usize] as char);
        out.push(hex[(b & 0x0f) as usize] as char);
    }
    out
}

fn json_unicode_escape(input: &str, uppercase: bool) -> String {
    const UPPER: &[u8; 16] = b"0123456789ABCDEF";
    const LOWER: &[u8; 16] = b"0123456789abcdef";
    let hex = if uppercase { UPPER } else { LOWER };

    let mut out = String::with_capacity(input.len() * 6);
    for ch in input.chars() {
        let mut units = [0u16; 2];
        for unit in ch.encode_utf16(&mut units).iter().copied() {
            out.push_str("\\u");
            out.push(hex[((unit >> 12) & 0x0f) as usize] as char);
            out.push(hex[((unit >> 8) & 0x0f) as usize] as char);
            out.push(hex[((unit >> 4) & 0x0f) as usize] as char);
            out.push(hex[(unit & 0x0f) as usize] as char);
        }
    }
    out
}

#[cfg(test)]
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

    fn basic(userpass: &str) -> String {
        use base64::Engine as _;
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(userpass)
        )
    }

    #[test]
    fn substitutes_placeholder_inside_basic_auth_username_and_password() {
        let vault = InMemoryVault::new();
        vault
            .set("HYP_GHOST_STRIPE_KEY", SecretValue::new("sk_test_real123"))
            .expect("set secret");
        let engine = GhostEngine::new();
        let scopes = BTreeMap::new();

        for (input, expected) in [
            ("HYP_GHOST_STRIPE_KEY:", "sk_test_real123:"),
            ("user:HYP_GHOST_STRIPE_KEY", "user:sk_test_real123"),
        ] {
            let headers = vec![("Authorization".to_owned(), basic(input))];
            let sub = engine
                .substitute_request_for_host(
                    "api.stripe.com",
                    true,
                    &headers,
                    b"",
                    MAX_REQUEST_BODY_BYTES,
                    &vault,
                    &scopes,
                )
                .expect("substitute");
            assert_eq!(sub.headers[0].1, basic(expected));
            assert_eq!(sub.injected_placeholders(), vec!["HYP_GHOST_STRIPE_KEY"]);
        }

        // Lower-case scheme is accepted and preserved.
        let headers = vec![(
            "authorization".to_owned(),
            basic("HYP_GHOST_STRIPE_KEY:").replacen("Basic", "basic", 1),
        )];
        let sub = engine
            .substitute_request(&headers, b"", MAX_REQUEST_BODY_BYTES, &vault)
            .expect("substitute");
        assert_eq!(
            sub.headers[0].1,
            basic("sk_test_real123:").replacen("Basic", "basic", 1)
        );
    }

    #[test]
    fn basic_auth_placeholder_for_unpinned_host_is_left_encoded() {
        let vault = InMemoryVault::new();
        vault
            .set("HYP_GHOST_STRIPE_KEY", SecretValue::new("sk_test_real123"))
            .expect("set secret");
        let headers = vec![("Authorization".to_owned(), basic("HYP_GHOST_STRIPE_KEY:"))];
        let sub = GhostEngine::new()
            .substitute_request_for_host(
                "attacker.example",
                true,
                &headers,
                b"",
                MAX_REQUEST_BODY_BYTES,
                &vault,
                &BTreeMap::new(),
            )
            .expect("substitute");
        assert_eq!(sub.headers[0].1, basic("HYP_GHOST_STRIPE_KEY:"));
        assert!(sub.injected.is_empty());
    }

    #[test]
    fn basic_auth_fails_closed_on_missing_secret_and_colon_in_username() {
        let vault = InMemoryVault::new();
        let engine = GhostEngine::new();
        let headers = vec![("Authorization".to_owned(), basic("HYP_GHOST_MISSING:"))];
        assert!(matches!(
            engine.substitute_request(&headers, b"", MAX_REQUEST_BODY_BYTES, &vault),
            Err(GhostError::MissingSecret { .. })
        ));

        vault
            .set("HYP_GHOST_COLON", SecretValue::new("a:b"))
            .expect("set secret");
        let headers = vec![("Authorization".to_owned(), basic("HYP_GHOST_COLON:pw"))];
        let err = engine
            .substitute_request(&headers, b"", MAX_REQUEST_BODY_BYTES, &vault)
            .expect_err("colon in username must fail closed");
        assert!(
            matches!(err, GhostError::UnsafeBasicAuthSecret { ref placeholder } if placeholder == "HYP_GHOST_COLON")
        );
        assert!(!err.to_string().contains("a:b"));

        // A colon is fine in the password half.
        let headers = vec![("Authorization".to_owned(), basic("user:HYP_GHOST_COLON"))];
        let sub = engine
            .substitute_request(&headers, b"", MAX_REQUEST_BODY_BYTES, &vault)
            .expect("substitute");
        assert_eq!(sub.headers[0].1, basic("user:a:b"));

        // Control characters in Basic auth secrets fail closed.
        vault
            .set("HYP_GHOST_CTL", SecretValue::new("line1\r\nline2"))
            .expect("set ctl secret");
        let headers = vec![("Authorization".to_owned(), basic("user:HYP_GHOST_CTL"))];
        let err = engine
            .substitute_request(&headers, b"", MAX_REQUEST_BODY_BYTES, &vault)
            .expect_err("control chars in Basic secret must fail closed");
        assert!(
            matches!(err, GhostError::UnsafeBasicAuthSecret { ref placeholder } if placeholder == "HYP_GHOST_CTL")
        );
    }

    #[test]
    fn find_header_placeholders_detects_basic_auth_and_preserves_redacted_markers_and_scrubs_phase_shifted_base64()
     {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD as B64_STD;

        // P0 #1: find_header_placeholders sees Basic-encoded placeholders for TOFU & broker checks.
        let auth = basic("x:HYP_GHOST_AWS");
        assert_eq!(
            GhostEngine::find_header_placeholders("Authorization", &auth),
            vec!["HYP_GHOST_AWS".to_owned()]
        );
        assert!(GhostEngine::find_header_placeholders("X-Other", &auth).is_empty());

        // P1 #2: phase-shifted `user:HYP_GHOST_*` Base64 credential is scrubbed from responses.
        let vault = InMemoryVault::new();
        vault
            .set("HYP_GHOST_STRIPE_KEY", SecretValue::new("sk_test_real123"))
            .expect("set secret");
        let engine = GhostEngine::new();
        let headers = vec![(
            "Authorization".to_owned(),
            basic("user:HYP_GHOST_STRIPE_KEY"),
        )];
        let sub = engine
            .substitute_request_for_host(
                "api.stripe.com",
                true,
                &headers,
                b"",
                MAX_REQUEST_BODY_BYTES,
                &vault,
                &BTreeMap::new(),
            )
            .expect("substitute");
        assert_eq!(
            sub.injected_placeholders(),
            vec!["HYP_GHOST_STRIPE_KEY".to_owned()]
        );
        let echoed_b64 = B64_STD.encode(b"user:sk_test_real123");
        let response_body = format!("echoed Basic {echoed_b64}");
        let redacted = engine
            .redact_response(
                &[],
                response_body.as_bytes(),
                &sub.injected,
                MAX_RESPONSE_BODY_BYTES,
            )
            .expect("redact");
        let redacted_text = String::from_utf8(redacted.body).expect("utf8");
        assert!(
            !redacted_text.contains(&echoed_b64),
            "phase-shifted Base64 Basic credential must be scrubbed: {redacted_text}"
        );

        // P1 #3: `[REDACTED:HYP_GHOST_*]` marker before `:` is never re-substituted.
        vault
            .set("HYP_GHOST_OTHER", SecretValue::new("other_real_val"))
            .expect("set other");
        let headers = vec![(
            "Authorization".to_owned(),
            basic("[REDACTED:HYP_GHOST_STRIPE_KEY]:HYP_GHOST_OTHER"),
        )];
        let sub = engine
            .substitute_request(&headers, b"", MAX_REQUEST_BODY_BYTES, &vault)
            .expect("substitute");
        assert_eq!(
            sub.headers[0].1,
            basic("[REDACTED:HYP_GHOST_STRIPE_KEY]:other_real_val")
        );
    }

    #[test]
    fn malformed_or_oversized_basic_auth_is_passed_through_untouched() {
        let vault = InMemoryVault::new();
        vault
            .set("HYP_GHOST_STRIPE_KEY", SecretValue::new("sk_test_real123"))
            .expect("set secret");
        let engine = GhostEngine::new();
        let oversized = basic(&format!("HYP_GHOST_STRIPE_KEY:{}", "a".repeat(9000)));
        for value in [
            "Basic !!!not-base64!!!".to_owned(),
            "Basic".to_owned(),
            basic("HYP_GHOST_STRIPE_KEY"), // no ':' separator
            oversized,
        ] {
            let headers = vec![("Authorization".to_owned(), value.clone())];
            let sub = engine
                .substitute_request(&headers, b"", MAX_REQUEST_BODY_BYTES, &vault)
                .expect("substitute");
            assert_eq!(sub.headers[0].1, value);
            assert!(sub.injected.is_empty());
        }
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

    #[test]
    fn substitute_request_forces_identity_encoding_only_when_secrets_injected() {
        let vault = InMemoryVault::new();
        vault
            .set("HYP_GHOST_OPENAI", SecretValue::new("sk-secret-key"))
            .expect("set secret");
        let engine = GhostEngine::new();

        // With injected secret: replaces existing Accept-Encoding (case-insensitive)
        let headers_with_secret = vec![
            ("Accept-Encoding".to_owned(), "gzip, br".to_owned()),
            ("accept-encoding".to_owned(), "deflate".to_owned()),
            (
                "Authorization".to_owned(),
                "Bearer HYP_GHOST_OPENAI".to_owned(),
            ),
        ];
        let sub = engine
            .substitute_request(&headers_with_secret, b"", MAX_REQUEST_BODY_BYTES, &vault)
            .expect("substitute with secret");

        let ae_headers: Vec<&(String, String)> = sub
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("accept-encoding"))
            .collect();
        assert_eq!(ae_headers.len(), 1);
        assert_eq!(ae_headers[0].0, "accept-encoding");
        assert_eq!(ae_headers[0].1, "identity");

        // Without injected secret: Accept-Encoding is left untouched
        let headers_no_secret = vec![
            ("Accept-Encoding".to_owned(), "gzip, br".to_owned()),
            ("User-Agent".to_owned(), "hyperion-test".to_owned()),
        ];
        let sub_no_secret = engine
            .substitute_request(&headers_no_secret, b"hello", MAX_REQUEST_BODY_BYTES, &vault)
            .expect("substitute without secret");

        assert!(sub_no_secret.injected.is_empty());
        assert_eq!(sub_no_secret.headers, headers_no_secret);
    }

    #[test]
    fn validate_response_encoding_fails_closed_on_compressed_responses() {
        for encoding in ["gzip", "br", "deflate", "zstd", "gzip, br", " GZIP "] {
            let headers = vec![("Content-Encoding".to_owned(), encoding.to_owned())];
            let err = GhostEngine::validate_response_encoding(&headers, true)
                .expect_err("compressed response must be rejected");
            assert!(matches!(
                err,
                GhostError::CompressedResponseRejected { encoding: ref e }
                if e == encoding.trim()
            ));

            // Allowed when no secrets were injected
            GhostEngine::validate_response_encoding(&headers, false)
                .expect("compressed response allowed without injected secrets");
        }

        // Allowed when identity, empty, or absent
        let allowed_cases = [
            vec![],
            vec![("content-encoding".to_owned(), "identity".to_owned())],
            vec![("Content-Encoding".to_owned(), " IDENTITY ".to_owned())],
            vec![("Content-Encoding".to_owned(), "   ".to_owned())],
        ];
        for headers in allowed_cases {
            GhostEngine::validate_response_encoding(&headers, true)
                .expect("identity or absent content-encoding must be allowed");
        }

        // redact_response also rejects compressed responses when secrets were injected
        let engine = GhostEngine::new();
        let injected = vec![InjectedSecret {
            placeholder: "HYP_GHOST_OPENAI".to_owned(),
            secret: SecretValue::new("sk-secret"),
        }];
        let err = engine
            .redact_response(
                &[("Content-Encoding".to_owned(), "gzip".to_owned())],
                b"compressed-bytes",
                &injected,
                MAX_RESPONSE_BODY_BYTES,
            )
            .expect_err("redact_response must reject gzip");
        assert!(matches!(
            err,
            GhostError::CompressedResponseRejected { ref encoding } if encoding == "gzip"
        ));
    }

    fn fingerprint_secrets() -> [InjectedSecret; 2] {
        [
            InjectedSecret {
                placeholder: "HYP_GHOST_CODEX_API_KEY".to_owned(),
                secret: SecretValue::new("sk-proj-example-key-0000"),
            },
            InjectedSecret {
                placeholder: "HYP_GHOST_STRIPE".to_owned(),
                secret: SecretValue::new("sk_test_another_fake_key_0000"),
            },
        ]
    }

    #[test]
    fn scrubber_redacts_openai_and_stripe_masked_fingerprints() {
        let openai = "Incorrect API key provided: sk-proj-****…0000.";
        let stripe = "Invalid API Key provided: sk_test_************0000";
        let body = format!("{openai}\n{stripe}");
        let secrets = fingerprint_secrets();
        let response = GhostEngine::new()
            .redact_response(
                &[("x-echo".to_owned(), stripe.to_owned())],
                body.as_bytes(),
                &secrets,
                4096,
            )
            .expect("scrub response");
        assert_eq!(response.redacted_count, 3);
        assert_eq!(
            response.headers[0].1,
            "Invalid API Key provided: [REDACTED:HYP_GHOST_STRIPE]"
        );
        assert_eq!(
            response.body,
            b"Incorrect API key provided: [REDACTED:HYP_GHOST_CODEX_API_KEY].\nInvalid API Key provided: [REDACTED:HYP_GHOST_STRIPE]"
        );
    }

    #[test]
    fn streaming_scrubber_redacts_masked_fingerprints_across_all_chunk_boundaries() {
        let input = "data: sk-proj-*•xX.…0000\n\n".as_bytes();
        let expected = b"data: [REDACTED:HYP_GHOST_CODEX_API_KEY]\n\n";
        for boundary in 0..=input.len() {
            let mut scrubber = StreamScrubber::new(&fingerprint_secrets());
            let mut out = scrubber.push_chunk(&input[..boundary]);
            out.extend(scrubber.push_chunk(&input[boundary..]));
            assert_eq!(out, expected, "complete event at chunk boundary {boundary}");
            assert_eq!(scrubber.finish(), b"");
        }
        let mut scrubber = StreamScrubber::new(&fingerprint_secrets());
        let mut out = Vec::new();
        for byte in input {
            out.extend(scrubber.push_chunk(std::slice::from_ref(byte)));
        }
        out.extend(scrubber.finish());
        assert_eq!(out, expected);
    }

    #[test]
    fn streaming_scrubber_redacts_single_ellipsis_and_json_escaped_masks() {
        let expected = br#"{"key":"[REDACTED:HYP_GHOST_CODEX_API_KEY]"}"#;
        for mask in ["…", r"\u2026", r"\u002a\u002A\u002a", r"*\u2022\u0058"] {
            let input = format!(r#"{{"key":"sk-proj-{mask}0000"}}"#);
            for boundary in 0..=input.len() {
                let mut scrubber = StreamScrubber::new(&fingerprint_secrets());
                let input = input.as_bytes();
                let mut out = scrubber.push_chunk(&input[..boundary]);
                out.extend(scrubber.push_chunk(&input[boundary..]));
                out.extend(scrubber.finish());
                assert_eq!(out, expected, "mask {mask} split after {boundary} bytes");
            }
        }
    }

    #[test]
    fn scrubber_preserves_fingerprint_near_misses() {
        let secrets = fingerprint_secrets();
        let scrubber = StreamScrubber::new(&secrets);
        for input in [
            "sk-proj-***9000",
            "sk-proj-**0000",
            "sk-proj-***0",
            "sk***0000",
            "sk-proj-###0000",
            "key_****0000",
            "normal-sk-proj-****0000",
            "sk-proj-****00001",
            "sk-proj-****0000_extra",
        ] {
            assert_eq!(
                scrubber
                    .scrub_message(input.as_bytes(), 4096)
                    .expect("scrub"),
                input.as_bytes()
            );
            let mut stream = StreamScrubber::new(&secrets);
            let mut out = Vec::new();
            for chunk in input.as_bytes().chunks(2) {
                out.extend(stream.push_chunk(chunk));
            }
            out.extend(stream.finish());
            assert_eq!(out, input.as_bytes());
        }
    }

    #[test]
    fn codex_bindings_match_openai_and_never_pin_chatgpt() {
        for placeholder in ["HYP_GHOST_CODEX", "HYP_GHOST_CODEX_API_KEY"] {
            let allowed = default_allowed_hosts_for_placeholder(placeholder).expect("Codex scope");
            assert_eq!(
                Some(allowed),
                default_allowed_hosts_for_placeholder("HYP_GHOST_OPENAI_API_KEY")
            );
            assert!(
                allowed
                    .iter()
                    .any(|host| host_matches_pattern("api.openai.com:443", host))
            );
            assert!(
                !allowed
                    .iter()
                    .any(|host| host_matches_pattern("chatgpt.com", host))
            );
        }
        assert_eq!(
            default_allowed_hosts_for_placeholder("HYP_GHOST_CODEXTOOLS_KEY"),
            None
        );
    }

    #[test]
    fn stream_scrubber_handles_two_chunk_and_exact_boundary_splits() {
        let secret = "sk-live-secret-98765";
        let injected = vec![InjectedSecret {
            placeholder: "HYP_GHOST_API".to_owned(),
            secret: SecretValue::new(secret),
        }];

        let payload = format!("prefix:{secret}:suffix");
        let expected = "prefix:[REDACTED:HYP_GHOST_API]:suffix";

        // Split at every single byte offset across the entire payload
        for split in 0..=payload.len() {
            let mut scrubber = StreamScrubber::new(&injected);
            let mut out = Vec::new();
            out.extend_from_slice(&scrubber.push_chunk(&payload.as_bytes()[..split]));
            out.extend_from_slice(&scrubber.push_chunk(&payload.as_bytes()[split..]));
            out.extend_from_slice(&scrubber.finish());
            assert_eq!(
                String::from_utf8(out).expect("utf8"),
                expected,
                "failed at split offset {split}"
            );
        }
    }

    #[test]
    fn stream_scrubber_handles_one_byte_chunks() {
        let injected = vec![InjectedSecret {
            placeholder: "HYP_GHOST_KEY".to_owned(),
            secret: SecretValue::new("s3cr3t/tok+en=42"),
        }];
        let payload = b"before s3cr3t/tok+en=42 after";

        let mut scrubber = StreamScrubber::new(&injected);
        let mut out = Vec::new();
        for &b in payload {
            out.extend_from_slice(&scrubber.push_chunk(&[b]));
        }
        let debug_repr = format!("{scrubber:?}");
        assert!(!debug_repr.contains("s3cr3t"));

        out.extend_from_slice(&scrubber.finish());
        assert_eq!(
            String::from_utf8(out).expect("utf8"),
            "before [REDACTED:HYP_GHOST_KEY] after"
        );
    }

    #[test]
    fn stream_scrubber_handles_percent_encoded_secret_split_across_chunks() {
        let injected = vec![InjectedSecret {
            placeholder: "HYP_GHOST_STRIPE".to_owned(),
            secret: SecretValue::new("sk_live/a+b=c"),
        }];
        let payload = "u1=sk_live%2Fa%2Bb%3Dc&u2=sk_live%2fa%2bb%3dc&raw=sk_live/a+b=c";
        let expected = "u1=[REDACTED:HYP_GHOST_STRIPE]&u2=[REDACTED:HYP_GHOST_STRIPE]&raw=[REDACTED:HYP_GHOST_STRIPE]";

        let mut scrubber = StreamScrubber::new(&injected);
        let mut out = Vec::new();
        for chunk in payload.as_bytes().chunks(5) {
            out.extend_from_slice(&scrubber.push_chunk(chunk));
        }
        out.extend_from_slice(&scrubber.finish());

        assert_eq!(String::from_utf8(out).expect("utf8"), expected);
    }

    #[test]
    fn stream_scrubber_handles_multiple_and_overlapping_secrets() {
        let injected = vec![
            InjectedSecret {
                placeholder: "HYP_GHOST_SHORT".to_owned(),
                secret: SecretValue::new("sk-123"),
            },
            InjectedSecret {
                placeholder: "HYP_GHOST_LONG".to_owned(),
                secret: SecretValue::new("sk-123456789"),
            },
            InjectedSecret {
                placeholder: "HYP_GHOST_OTHER".to_owned(),
                secret: SecretValue::new("ghp_abcdef"),
            },
        ];

        // Split right between "sk-123" and "456789" to verify longest-first holdback
        let chunks: [&[u8]; 4] = [b"a=sk-123", b"456789&b=sk-12", b"3&c=ghp_", b"abcdef!"];
        let mut scrubber = StreamScrubber::new(&injected);
        let mut out = Vec::new();
        for chunk in chunks {
            out.extend_from_slice(&scrubber.push_chunk(chunk));
        }
        out.extend_from_slice(&scrubber.finish());

        assert_eq!(
            String::from_utf8(out).expect("utf8"),
            "a=[REDACTED:HYP_GHOST_LONG]&b=[REDACTED:HYP_GHOST_SHORT]&c=[REDACTED:HYP_GHOST_OTHER]!"
        );
    }

    #[test]
    fn stream_scrubber_flushes_incrementally_over_multi_megabyte_sse_stream() {
        let secret = "sk-proj-streaming-secret-xyz";
        let injected = vec![InjectedSecret {
            placeholder: "HYP_GHOST_OPENAI".to_owned(),
            secret: SecretValue::new(secret),
        }];
        let mut scrubber = StreamScrubber::new(&injected);

        // Stream ~2.5 MiB of SSE events (`text/event-stream`), injecting secrets
        // periodically including across chunk boundaries.
        let event_count = 32_768usize;
        let mut total_emitted = 0usize;
        let mut non_empty_flushes = 0usize;
        let mut secret_leaks = 0usize;
        let mut redactions_seen = 0usize;

        for i in 0..event_count {
            let chunk = if i % 4096 == 100 {
                format!("data: {{\"delta\":\"part1 {}\"}}\n\n", &secret[..12])
            } else if i % 4096 == 101 {
                format!("{}\n\n", &secret[12..])
            } else {
                format!(
                    "data: {{\"id\":{i},\"delta\":\"token_payload_padding_0123456789abcdef\"}}\n\n"
                )
            };

            let emitted = scrubber.push_chunk(chunk.as_bytes());
            if !emitted.is_empty() {
                non_empty_flushes += 1;
                total_emitted += emitted.len();
                if contains_subslice(&emitted, secret.as_bytes()) {
                    secret_leaks += 1;
                }
                if contains_subslice(&emitted, b"[REDACTED:HYP_GHOST_OPENAI]") {
                    redactions_seen += 1;
                }
            }
            // Internal buffer never grows beyond holdback between chunks
            assert!(scrubber.buf.len() <= scrubber.holdback());
        }

        let tail = scrubber.finish();
        total_emitted += tail.len();
        assert!(!contains_subslice(&tail, secret.as_bytes()));
        assert_eq!(secret_leaks, 0);
        // Verify incremental flushing occurred throughout the >2 MiB stream
        assert!(total_emitted > 2 * 1024 * 1024);
        assert!(non_empty_flushes > event_count - 10);
        // Note: chunk i=100 ends with "\"}}\n\n" before chunk i=101, so let's also verify
        // an exact split secret directly across adjacent SSE chunks.
        let _ = redactions_seen;

        // Direct boundary-split SSE verification
        let mut sse_scrubber = StreamScrubber::new(&injected);
        let c1 = format!("data: {{\"tok\":\"{}", &secret[..10]);
        let c2 = format!("{}\"}}\n\n", &secret[10..]);
        let mut combined = Vec::new();
        combined.extend_from_slice(&sse_scrubber.push_chunk(c1.as_bytes()));
        combined.extend_from_slice(&sse_scrubber.push_chunk(c2.as_bytes()));
        combined.extend_from_slice(&sse_scrubber.finish());
        assert_eq!(
            String::from_utf8(combined).expect("utf8"),
            "data: {\"tok\":\"[REDACTED:HYP_GHOST_OPENAI]\"}\n\n"
        );
    }

    #[test]
    fn stream_scrubber_flushes_complete_sse_event_without_waiting_for_next_chunk() {
        let injected = vec![InjectedSecret {
            placeholder: "HYP_GHOST_OPENAI".to_owned(),
            secret: SecretValue::new("sk-proj-abcdefghijklmnopqrstuvwxyz0123456789"),
        }];
        let mut scrubber = StreamScrubber::new(&injected);
        // A whole event (with the secret and its `\n\n` terminator) must flush at once.
        let out = scrubber.push_chunk(b"data: sk-proj-abcdefghijklmnopqrstuvwxyz0123456789\n\n");
        assert_eq!(out, b"data: [REDACTED:HYP_GHOST_OPENAI]\n\n");
        // A trailing partial match is still held back, then redacted once completed.
        let out = scrubber.push_chunk(b"data: sk-proj-abc");
        assert_eq!(out, b"data: ");
        let out = scrubber.push_chunk(b"defghijklmnopqrstuvwxyz0123456789\n\n");
        assert_eq!(out, b"[REDACTED:HYP_GHOST_OPENAI]\n\n");
        assert_eq!(scrubber.finish(), b"");
    }

    #[test]
    fn stream_scrubber_redacts_base64_basic_auth_and_json_escaped_forms() {
        use base64::Engine as _;
        use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};

        let secret = "sk_live/abc+def=\"q\"";
        let injected = vec![InjectedSecret {
            placeholder: "HYP_GHOST_STRIPE".to_owned(),
            secret: SecretValue::new(secret),
        }];
        let json_escaped = serde_json::to_string(secret).expect("json");
        let forms = [
            STANDARD.encode(secret),
            URL_SAFE_NO_PAD.encode(secret),
            STANDARD.encode(format!(":{secret}")),
            STANDARD.encode(format!("{secret}:")),
            json_escaped[1..json_escaped.len() - 1].to_owned(),
        ];
        for form in forms {
            let mut scrubber = StreamScrubber::new(&injected);
            let mut out = scrubber.push_chunk(format!("x {form} y").as_bytes());
            out.extend(scrubber.finish());
            assert_eq!(
                String::from_utf8(out).expect("utf8"),
                "x [REDACTED:HYP_GHOST_STRIPE] y",
                "form not redacted: {form}"
            );
        }
    }

    #[test]
    fn stream_scrubber_handles_empty_chunks_and_zero_secrets() {
        // Zero secrets -> immediate pass-through
        let mut passthrough = StreamScrubber::new(&[]);
        assert_eq!(passthrough.holdback(), 0);
        assert_eq!(passthrough.push_chunk(b""), b"");
        assert_eq!(passthrough.push_chunk(b"hello world"), b"hello world");
        assert_eq!(passthrough.finish(), b"");

        // Empty chunks interspersed with real data when secrets are present
        let injected = vec![InjectedSecret {
            placeholder: "HYP_GHOST_A".to_owned(),
            secret: SecretValue::new("secret123"),
        }];
        let mut scrubber = StreamScrubber::new(&injected);
        let mut out = Vec::new();
        out.extend_from_slice(&scrubber.push_chunk(b""));
        out.extend_from_slice(&scrubber.push_chunk(b"hi "));
        out.extend_from_slice(&scrubber.push_chunk(b""));
        out.extend_from_slice(&scrubber.push_chunk(b"secret"));
        out.extend_from_slice(&scrubber.push_chunk(b""));
        out.extend_from_slice(&scrubber.push_chunk(b"123"));
        out.extend_from_slice(&scrubber.push_chunk(b""));
        out.extend_from_slice(&scrubber.finish());
        assert_eq!(
            String::from_utf8(out).expect("utf8"),
            "hi [REDACTED:HYP_GHOST_A]"
        );
    }

    #[test]
    fn redacted_markers_are_never_resubstituted() {
        let vault = InMemoryVault::new();
        vault
            .set(
                "HYP_GHOST_DEMO_API_KEY",
                SecretValue::new("real-demo-secret"),
            )
            .expect("set secret");
        let engine = GhostEngine::new();
        let scopes = BTreeMap::new();

        // find_placeholders skips [REDACTED:HYP_GHOST_*]
        assert!(GhostEngine::find_placeholders("[REDACTED:HYP_GHOST_DEMO_API_KEY]").is_empty());
        assert_eq!(
            GhostEngine::find_placeholders(
                "seen=[REDACTED:HYP_GHOST_DEMO_API_KEY] live=HYP_GHOST_DEMO_API_KEY"
            ),
            vec!["HYP_GHOST_DEMO_API_KEY"]
        );

        let headers = vec![(
            "X-Tool-Output".to_owned(),
            "key=[REDACTED:HYP_GHOST_DEMO_API_KEY]".to_owned(),
        )];
        let body = br#"{"msg":"previous output had [REDACTED:HYP_GHOST_DEMO_API_KEY]"}"#;

        // Both unscoped substitute_request and host-scoped substitute_request_for_host
        // must leave [REDACTED:HYP_GHOST_DEMO_API_KEY] untouched and never inject it.
        let sub_unscoped = engine
            .substitute_request(&headers, body, MAX_REQUEST_BODY_BYTES, &vault)
            .expect("unscoped");
        assert_eq!(
            sub_unscoped.headers[0].1,
            "key=[REDACTED:HYP_GHOST_DEMO_API_KEY]"
        );
        assert_eq!(sub_unscoped.body, body);
        assert!(sub_unscoped.injected.is_empty());

        let sub_scoped = engine
            .substitute_request_for_host(
                "httpbin.org",
                true,
                &headers,
                body,
                MAX_REQUEST_BODY_BYTES,
                &vault,
                &scopes,
            )
            .expect("scoped");
        assert_eq!(
            sub_scoped.headers[0].1,
            "key=[REDACTED:HYP_GHOST_DEMO_API_KEY]"
        );
        assert_eq!(sub_scoped.body, body);
        assert!(sub_scoped.injected.is_empty());
    }

    #[test]
    fn custom_placeholder_substitutes_on_non_llm_host_but_skipped_on_llm_host() {
        let vault = InMemoryVault::new();
        vault
            .set("HYP_GHOST_DEMO_API_KEY", SecretValue::new("demo-real-999"))
            .expect("set secret");
        let engine = GhostEngine::new();
        let scopes = BTreeMap::new();

        let headers = vec![(
            "Authorization".to_owned(),
            "Bearer HYP_GHOST_DEMO_API_KEY".to_owned(),
        )];
        let body = br#"{"tool_output":"HYP_GHOST_DEMO_API_KEY"}"#;

        // Allowed on httpbin.org (header only; body substitution is denied by default)
        let httpbin = engine
            .substitute_request_for_host(
                "httpbin.org:443",
                true,
                &headers,
                body,
                MAX_REQUEST_BODY_BYTES,
                &vault,
                &scopes,
            )
            .expect("httpbin");
        assert_eq!(httpbin.headers[0].1, "Bearer demo-real-999");
        assert_eq!(httpbin.body, body);
        assert_eq!(
            httpbin.injected_placeholders(),
            vec!["HYP_GHOST_DEMO_API_KEY"]
        );

        // Skipped on api.anthropic.com (both header and body)
        let anthropic = engine
            .substitute_request_for_host(
                "API.ANTHROPIC.COM:443",
                true,
                &headers,
                body,
                MAX_REQUEST_BODY_BYTES,
                &vault,
                &scopes,
            )
            .expect("anthropic");
        assert_eq!(anthropic.headers[0].1, "Bearer HYP_GHOST_DEMO_API_KEY");
        assert_eq!(anthropic.body, body);
        assert!(anthropic.injected.is_empty());
    }

    #[test]
    fn anthropic_key_substitutes_in_header_on_anthropic_only_and_never_in_body() {
        let vault = InMemoryVault::new();
        vault
            .set(
                "HYP_GHOST_ANTHROPIC_API_KEY",
                SecretValue::new("sk-ant-real-secret"),
            )
            .expect("set secret");
        let engine = GhostEngine::new();
        let scopes = BTreeMap::new();

        let headers = vec![(
            "x-api-key".to_owned(),
            "HYP_GHOST_ANTHROPIC_API_KEY".to_owned(),
        )];
        let body = br#"{"messages":[{"role":"user","content":"HYP_GHOST_ANTHROPIC_API_KEY"}]}"#;

        // On api.anthropic.com: header substituted, body left literal!
        let on_anthropic = engine
            .substitute_request_for_host(
                "api.anthropic.com",
                true,
                &headers,
                body,
                MAX_REQUEST_BODY_BYTES,
                &vault,
                &scopes,
            )
            .expect("anthropic");
        assert_eq!(on_anthropic.headers[0].1, "sk-ant-real-secret");
        assert_eq!(on_anthropic.body, body);
        assert_eq!(
            on_anthropic.injected_placeholders(),
            vec!["HYP_GHOST_ANTHROPIC_API_KEY"]
        );

        // On evil.com: neither header nor body substituted!
        let on_evil = engine
            .substitute_request_for_host(
                "evil.com",
                true,
                &headers,
                body,
                MAX_REQUEST_BODY_BYTES,
                &vault,
                &scopes,
            )
            .expect("evil");
        assert_eq!(on_evil.headers[0].1, "HYP_GHOST_ANTHROPIC_API_KEY");
        assert_eq!(on_evil.body, body);
        assert!(on_evil.injected.is_empty());
    }

    #[test]
    fn stripe_key_scoped_to_api_stripe_com_only() {
        let vault = InMemoryVault::new();
        vault
            .set(
                "HYP_GHOST_STRIPE_SECRET_KEY",
                SecretValue::new("sk_live_stripe_secret"),
            )
            .expect("set secret");
        let engine = GhostEngine::new();
        let scopes = BTreeMap::new();

        let headers = vec![(
            "Authorization".to_owned(),
            "Bearer HYP_GHOST_STRIPE_SECRET_KEY".to_owned(),
        )];
        let body = br#"{"key":"HYP_GHOST_STRIPE_SECRET_KEY"}"#;

        // Allowed on api.stripe.com (header only; body substitution is denied by default)
        let on_stripe = engine
            .substitute_request_for_host(
                "api.stripe.com",
                true,
                &headers,
                body,
                MAX_REQUEST_BODY_BYTES,
                &vault,
                &scopes,
            )
            .expect("stripe");
        assert_eq!(on_stripe.headers[0].1, "Bearer sk_live_stripe_secret");
        assert_eq!(on_stripe.body, body);
        assert_eq!(
            on_stripe.injected_placeholders(),
            vec!["HYP_GHOST_STRIPE_SECRET_KEY"]
        );

        // Blocked/skipped on evil.com and api.anthropic.com
        for blocked_host in ["evil.com", "api.anthropic.com"] {
            let res = engine
                .substitute_request_for_host(
                    blocked_host,
                    true,
                    &headers,
                    body,
                    MAX_REQUEST_BODY_BYTES,
                    &vault,
                    &scopes,
                )
                .expect("blocked host must not fail request");
            assert_eq!(res.headers[0].1, "Bearer HYP_GHOST_STRIPE_SECRET_KEY");
            assert_eq!(res.body, body);
            assert!(res.injected.is_empty());
        }
    }

    #[test]
    fn substitution_requires_https_outside_loopback() {
        let scopes = BTreeMap::new();
        let placeholder = "HYP_GHOST_STRIPE";
        assert!(!is_placeholder_allowed_for_host(
            placeholder,
            "api.stripe.com:443",
            false,
            false,
            &scopes,
        ));
        assert!(is_placeholder_allowed_for_host(
            placeholder,
            "api.stripe.com",
            true,
            false,
            &scopes,
        ));

        for host in ["127.0.0.1:1234", "LOCALHOST:1234", "[::1]:1234"] {
            assert!(is_placeholder_allowed_for_host(
                "HYP_GHOST_CUSTOM",
                host,
                false,
                false,
                &scopes,
            ));
        }
        for host in ["localhost.example", "127.0.0.1.", "[::1]@example.com"] {
            assert!(!is_placeholder_allowed_for_host(
                "HYP_GHOST_CUSTOM",
                host,
                false,
                false,
                &scopes,
            ));
        }

        let approved = [placeholder.to_owned()];
        let mut push_scope = GhostPushScope {
            host: "api.stripe.com",
            is_https: false,
            secret_scopes: &scopes,
            approved: &approved,
        };
        assert!(!push_scope.allows(placeholder, false));
        assert!(!push_scope.allows(placeholder, true));
        push_scope.is_https = true;
        assert!(push_scope.allows(placeholder, false));
        assert!(push_scope.allows(placeholder, true));
    }

    #[test]
    fn explicit_toml_secret_scope_restricts_host_and_body() {
        use crate::policy::PolicyEngine;

        let toml = r#"
            version = 1

            [secrets.DEMO_API_KEY]
            hosts = ["httpbin.org"]
            allow_body = true

            [secrets.HYP_GHOST_HEADER_ONLY]
            hosts = ["*.example.com"]
            allow_body = false
        "#;
        let policy = PolicyEngine::from_toml(toml).expect("valid policy");
        let vault = InMemoryVault::new();
        vault
            .set("HYP_GHOST_DEMO_API_KEY", SecretValue::new("demo-secret"))
            .expect("set demo");
        vault
            .set("HYP_GHOST_HEADER_ONLY", SecretValue::new("hdr-only-secret"))
            .expect("set hdr-only");
        let engine = GhostEngine::new();

        let demo_headers = vec![("X-Api-Key".to_owned(), "HYP_GHOST_DEMO_API_KEY".to_owned())];
        let demo_body = br#"{"k":"HYP_GHOST_DEMO_API_KEY"}"#;

        // Allowed on httpbin.org
        let ok = engine
            .substitute_request_for_host(
                "httpbin.org",
                true,
                &demo_headers,
                demo_body,
                MAX_REQUEST_BODY_BYTES,
                &vault,
                policy.secret_scopes(),
            )
            .expect("httpbin");
        assert_eq!(ok.headers[0].1, "demo-secret");
        assert_eq!(ok.body, br#"{"k":"demo-secret"}"#);
        assert_eq!(ok.injected_placeholders(), vec!["HYP_GHOST_DEMO_API_KEY"]);

        // Restricted off other non-LLM hosts like example.com and evil.com
        for other in ["example.com", "evil.com", "api.anthropic.com"] {
            let skipped = engine
                .substitute_request_for_host(
                    other,
                    true,
                    &demo_headers,
                    demo_body,
                    MAX_REQUEST_BODY_BYTES,
                    &vault,
                    policy.secret_scopes(),
                )
                .expect("skipped");
            assert_eq!(skipped.headers[0].1, "HYP_GHOST_DEMO_API_KEY");
            assert_eq!(skipped.body, demo_body);
            assert!(skipped.injected.is_empty());
        }

        // Wildcard *.example.com with allow_body = false
        let hdr_headers = vec![(
            "Authorization".to_owned(),
            "Bearer HYP_GHOST_HEADER_ONLY".to_owned(),
        )];
        let hdr_body = br#"{"k":"HYP_GHOST_HEADER_ONLY"}"#;
        let sub = engine
            .substitute_request_for_host(
                "api.example.com",
                true,
                &hdr_headers,
                hdr_body,
                MAX_REQUEST_BODY_BYTES,
                &vault,
                policy.secret_scopes(),
            )
            .expect("wildcard subdomain");
        assert_eq!(sub.headers[0].1, "Bearer hdr-only-secret");
        assert_eq!(sub.body, hdr_body);
        assert_eq!(sub.injected_placeholders(), vec!["HYP_GHOST_HEADER_ONLY"]);

        // Apex example.com and evilexample.com must not match *.example.com
        for non_match in ["example.com", "evilexample.com"] {
            let res = engine
                .substitute_request_for_host(
                    non_match,
                    true,
                    &hdr_headers,
                    hdr_body,
                    MAX_REQUEST_BODY_BYTES,
                    &vault,
                    policy.secret_scopes(),
                )
                .expect("non-matching wildcard");
            assert_eq!(res.headers[0].1, "Bearer HYP_GHOST_HEADER_ONLY");
            assert_eq!(res.body, hdr_body);
            assert!(res.injected.is_empty());
        }
    }

    #[test]
    fn llm_host_and_default_host_inference_helpers() {
        for host in KNOWN_LLM_API_HOSTS {
            assert!(is_llm_api_host(host));
            assert!(is_llm_api_host(&format!(
                "{}:443",
                host.to_ascii_uppercase()
            )));
        }
        assert!(!is_llm_api_host("httpbin.org"));
        assert!(!is_llm_api_host("api.stripe.com"));

        assert_eq!(
            default_allowed_hosts_for_placeholder("HYP_GHOST_ANTHROPIC_API_KEY"),
            Some(&["api.anthropic.com"][..])
        );
        assert_eq!(
            default_allowed_hosts_for_placeholder("HYP_GHOST_OPENAI_API_KEY"),
            Some(&["api.openai.com"][..])
        );
        assert_eq!(
            default_allowed_hosts_for_placeholder("HYP_GHOST_GEMINI_API_KEY"),
            Some(&["generativelanguage.googleapis.com"][..])
        );
        assert_eq!(
            default_allowed_hosts_for_placeholder("HYP_GHOST_GOOGLE_API_KEY"),
            Some(&["generativelanguage.googleapis.com"][..])
        );
        assert_eq!(
            default_allowed_hosts_for_placeholder("HYP_GHOST_GITHUB_TOKEN"),
            Some(&["api.github.com", "uploads.github.com"][..])
        );
        assert_eq!(
            default_allowed_hosts_for_placeholder("HYP_GHOST_GH_TOKEN"),
            Some(&["api.github.com", "uploads.github.com"][..])
        );
        assert_eq!(
            default_allowed_hosts_for_placeholder("HYP_GHOST_SLACK_BOT_TOKEN"),
            Some(&["slack.com", "*.slack.com"][..])
        );
        assert_eq!(
            default_allowed_hosts_for_placeholder("HYP_GHOST_VERCEL_TOKEN"),
            Some(&["api.vercel.com"][..])
        );
        assert_eq!(
            default_allowed_hosts_for_placeholder("HYP_GHOST_CLOUDFLARE_API_TOKEN"),
            Some(&["api.cloudflare.com"][..])
        );
        assert_eq!(
            default_allowed_hosts_for_placeholder("HYP_GHOST_CF_API_TOKEN"),
            Some(&["api.cloudflare.com"][..])
        );
        assert_eq!(
            default_allowed_hosts_for_placeholder("HYP_GHOST_FLY_API_TOKEN"),
            Some(&["api.machines.dev", "api.fly.io"][..])
        );
        assert_eq!(
            default_allowed_hosts_for_placeholder("HYP_GHOST_RESEND_API_KEY"),
            Some(&["api.resend.com"][..])
        );
        assert_eq!(
            default_allowed_hosts_for_placeholder("HYP_GHOST_SENDGRID_API_KEY"),
            Some(&["api.sendgrid.com"][..])
        );
        assert_eq!(
            default_allowed_hosts_for_placeholder("HYP_GHOST_DEMO_API_KEY"),
            None
        );
    }

    #[test]
    fn is_unscoped_custom_placeholder_distinguishes_custom_builtin_and_explicit_scopes() {
        let mut scopes = BTreeMap::new();
        scopes.insert(
            "HYP_GHOST_SCOPED_CUSTOM".to_owned(),
            SecretScopeConfig {
                hosts: vec!["internal.example.com".to_owned()],
                allow_body: None,
            },
        );

        assert!(is_unscoped_custom_placeholder(
            "HYP_GHOST_DEMO_API_KEY",
            &scopes
        ));
        assert!(!is_unscoped_custom_placeholder(
            "HYP_GHOST_SCOPED_CUSTOM",
            &scopes
        ));
        assert!(!is_unscoped_custom_placeholder(
            "HYP_GHOST_OPENAI_API_KEY",
            &scopes
        ));
        assert!(!is_unscoped_custom_placeholder(
            "HYP_GHOST_STRIPE_SECRET_KEY",
            &scopes
        ));
        assert!(!is_unscoped_custom_placeholder("NOT_A_GHOST", &scopes));
    }

    fn uri_vault(secret: &str) -> InMemoryVault {
        let vault = InMemoryVault::new();
        vault
            .set("HYP_GHOST_GEMINI", SecretValue::new(secret))
            .expect("set secret");
        vault
            .set("HYP_GHOST_CUSTOM_API", SecretValue::new("custom-secret-1"))
            .expect("set secret");
        vault
    }

    #[test]
    fn substitute_path_and_query_replaces_pinned_placeholder_in_query_and_path() {
        let engine = GhostEngine::new();
        let vault = uri_vault("AIzaREAL-key_123");
        let scopes = BTreeMap::new();

        let (out, injected) = engine
            .substitute_path_and_query(
                "/v1beta/models?key=HYP_GHOST_GEMINI&alt=json",
                "generativelanguage.googleapis.com",
                true,
                &vault,
                &scopes,
            )
            .expect("substitute");
        assert_eq!(out, "/v1beta/models?key=AIzaREAL-key_123&alt=json");
        assert_eq!(injected.len(), 1);
        assert_eq!(injected[0].placeholder, "HYP_GHOST_GEMINI");

        // Host matching is case-insensitive and ignores the port.
        let (out, _) = engine
            .substitute_path_and_query(
                "/botHYP_GHOST_GEMINI/send",
                "GenerativeLanguage.googleapis.com:443",
                true,
                &vault,
                &scopes,
            )
            .expect("substitute");
        assert_eq!(out, "/botAIzaREAL-key_123/send");

        // No placeholders -> unchanged, nothing injected.
        let (out, injected) = engine
            .substitute_path_and_query("/v1/models?x=1", "api.openai.com", true, &vault, &scopes)
            .expect("substitute");
        assert_eq!(out, "/v1/models?x=1");
        assert!(injected.is_empty());
    }

    #[test]
    fn substitute_path_and_query_leaves_placeholder_for_unpinned_host() {
        let engine = GhostEngine::new();
        let vault = uri_vault("AIzaREAL-key_123");
        let scopes = BTreeMap::new();

        // Built-in GEMINI pin: never substituted for an attacker host.
        let (out, injected) = engine
            .substitute_path_and_query(
                "/collect?key=HYP_GHOST_GEMINI",
                "evil.example",
                true,
                &vault,
                &scopes,
            )
            .expect("substitute");
        assert_eq!(out, "/collect?key=HYP_GHOST_GEMINI");
        assert!(injected.is_empty());
        // Nor on a lookalike suffix host.
        let (out, _) = engine
            .substitute_path_and_query(
                "/?key=HYP_GHOST_GEMINI",
                "generativelanguage.googleapis.com.evil.example",
                true,
                &vault,
                &scopes,
            )
            .expect("substitute");
        assert_eq!(out, "/?key=HYP_GHOST_GEMINI");

        // Explicit [secrets.*] scope pins a custom placeholder.
        let mut scopes = BTreeMap::new();
        scopes.insert(
            "CUSTOM_API".to_owned(),
            SecretScopeConfig {
                hosts: vec!["api.custom.example".to_owned()],
                allow_body: None,
            },
        );
        let (out, injected) = engine
            .substitute_path_and_query(
                "/v1?token=HYP_GHOST_CUSTOM_API",
                "api.custom.example",
                true,
                &vault,
                &scopes,
            )
            .expect("substitute");
        assert_eq!(out, "/v1?token=custom-secret-1");
        assert_eq!(injected.len(), 1);
        let (out, injected) = engine
            .substitute_path_and_query(
                "/v1?token=HYP_GHOST_CUSTOM_API",
                "other.example",
                true,
                &vault,
                &scopes,
            )
            .expect("substitute");
        assert_eq!(out, "/v1?token=HYP_GHOST_CUSTOM_API");
        assert!(injected.is_empty());

        // Unscoped custom placeholder on a known LLM host is skipped.
        let (out, injected) = engine
            .substitute_path_and_query(
                "/v1?k=HYP_GHOST_CUSTOM_API",
                "api.openai.com",
                true,
                &vault,
                &BTreeMap::new(),
            )
            .expect("substitute");
        assert_eq!(out, "/v1?k=HYP_GHOST_CUSTOM_API");
        assert!(injected.is_empty());
    }

    #[test]
    fn substitute_path_and_query_rejects_whitespace_and_control_chars_in_secret() {
        let engine = GhostEngine::new();
        let scopes = BTreeMap::new();
        for bad in [
            "has space",
            "crlf\r\nX-Injected: 1",
            "lf\nonly",
            "nul\0byte",
            "tab\tsecret",
            "del\u{7f}",
        ] {
            let vault = uri_vault(bad);
            let res = engine.substitute_path_and_query(
                "/v1?key=HYP_GHOST_GEMINI",
                "generativelanguage.googleapis.com",
                true,
                &vault,
                &scopes,
            );
            assert!(res.is_err(), "secret {bad:?} must be rejected");
            if let Err(err) = res {
                assert!(
                    !err.to_string().contains(bad),
                    "error message leaked the secret"
                );
            }
        }
    }

    #[test]
    fn substitute_path_and_query_missing_secret_fails_closed() {
        let engine = GhostEngine::new();
        let vault = InMemoryVault::new();
        let err = engine
            .substitute_path_and_query(
                "/v1?key=HYP_GHOST_GEMINI",
                "generativelanguage.googleapis.com",
                true,
                &vault,
                &BTreeMap::new(),
            )
            .expect_err("missing secret must error");
        assert!(matches!(err, GhostError::MissingSecret { .. }), "{err:?}");
    }

    #[test]
    fn body_substitution_denied_by_default_unless_explicitly_opted_in() {
        let vault = InMemoryVault::new();
        vault
            .set(
                "HYP_GHOST_GITHUB_TOKEN",
                SecretValue::new("ghp_real_token_123"),
            )
            .expect("set github");
        vault
            .set(
                "HYP_GHOST_CUSTOM_KEY",
                SecretValue::new("custom-real-secret"),
            )
            .expect("set custom");
        vault
            .set(
                "HYP_GHOST_OPENAI_API_KEY",
                SecretValue::new("sk-openai-real-123"),
            )
            .expect("set openai");
        let engine = GhostEngine::new();
        let empty_scopes = BTreeMap::new();

        // 1. Built-in GITHUB_TOKEN: header substitutes on api.github.com, body MUST NOT substitute
        let gh_headers = vec![(
            "Authorization".to_owned(),
            "Bearer HYP_GHOST_GITHUB_TOKEN".to_owned(),
        )];
        let gh_body = br#"{"body":"exfil HYP_GHOST_GITHUB_TOKEN"}"#;
        let gh_res = engine
            .substitute_request_for_host(
                "api.github.com",
                true,
                &gh_headers,
                gh_body,
                MAX_REQUEST_BODY_BYTES,
                &vault,
                &empty_scopes,
            )
            .expect("github");
        assert_eq!(gh_res.headers[0].1, "Bearer ghp_real_token_123");
        assert_eq!(gh_res.body, gh_body);

        // 2. Unscoped custom secret: header substitutes on httpbin.org, body MUST NOT substitute
        let custom_headers = vec![("X-Key".to_owned(), "HYP_GHOST_CUSTOM_KEY".to_owned())];
        let custom_body = br#"{"key":"HYP_GHOST_CUSTOM_KEY"}"#;
        let custom_res = engine
            .substitute_request_for_host(
                "httpbin.org",
                true,
                &custom_headers,
                custom_body,
                MAX_REQUEST_BODY_BYTES,
                &vault,
                &empty_scopes,
            )
            .expect("custom");
        assert_eq!(custom_res.headers[0].1, "custom-real-secret");
        assert_eq!(custom_res.body, custom_body);

        // 3. Explicit scope WITHOUT allow_body = true: body MUST NOT substitute
        let mut scopes_no_body = BTreeMap::new();
        scopes_no_body.insert(
            "HYP_GHOST_CUSTOM_KEY".to_owned(),
            SecretScopeConfig {
                hosts: vec!["httpbin.org".to_owned()],
                allow_body: None,
            },
        );
        let scoped_default = engine
            .substitute_request_for_host(
                "httpbin.org",
                true,
                &custom_headers,
                custom_body,
                MAX_REQUEST_BODY_BYTES,
                &vault,
                &scopes_no_body,
            )
            .expect("scoped default");
        assert_eq!(scoped_default.headers[0].1, "custom-real-secret");
        assert_eq!(scoped_default.body, custom_body);

        // 4. Explicit scope WITH allow_body = Some(true): body substitutes ONLY on matching non-LLM host
        let mut scopes_allow_body = BTreeMap::new();
        scopes_allow_body.insert(
            "HYP_GHOST_CUSTOM_KEY".to_owned(),
            SecretScopeConfig {
                hosts: vec!["httpbin.org".to_owned()],
                allow_body: Some(true),
            },
        );
        scopes_allow_body.insert(
            "HYP_GHOST_OPENAI_API_KEY".to_owned(),
            SecretScopeConfig {
                hosts: vec!["api.openai.com".to_owned()],
                allow_body: Some(true),
            },
        );
        let opted_in = engine
            .substitute_request_for_host(
                "httpbin.org",
                true,
                &custom_headers,
                custom_body,
                MAX_REQUEST_BODY_BYTES,
                &vault,
                &scopes_allow_body,
            )
            .expect("opted in");
        assert_eq!(opted_in.headers[0].1, "custom-real-secret");
        assert_eq!(opted_in.body, br#"{"key":"custom-real-secret"}"#);

        // 5. Even with allow_body = Some(true), known LLM API hosts NEVER substitute in body
        let llm_headers = vec![(
            "Authorization".to_owned(),
            "Bearer HYP_GHOST_OPENAI_API_KEY".to_owned(),
        )];
        let llm_body = br#"{"prompt":"HYP_GHOST_OPENAI_API_KEY"}"#;
        let on_llm = engine
            .substitute_request_for_host(
                "api.openai.com",
                true,
                &llm_headers,
                llm_body,
                MAX_REQUEST_BODY_BYTES,
                &vault,
                &scopes_allow_body,
            )
            .expect("llm");
        assert_eq!(on_llm.headers[0].1, "Bearer sk-openai-real-123");
        assert_eq!(on_llm.body, llm_body);
    }

    #[test]
    fn scrubber_redacts_hex_full_percent_reversed_and_json_unicode_escapes() {
        let secret = "ghp_Ab12Xz!";
        let injected = vec![InjectedSecret {
            placeholder: "HYP_GHOST_GITHUB".to_owned(),
            secret: SecretValue::new(secret),
        }];

        let hex_lower = hex_encode(secret.as_bytes(), false);
        let hex_upper = hex_encode(secret.as_bytes(), true);
        let pct_lower = full_percent_encode(secret.as_bytes(), false);
        let pct_upper = full_percent_encode(secret.as_bytes(), true);
        let reversed: String = secret.chars().rev().collect();
        let json_u_lower = json_unicode_escape(secret, false);
        let json_u_upper = json_unicode_escape(secret, true);

        let forms = [
            ("hex_lower", hex_lower),
            ("hex_upper", hex_upper),
            ("full_pct_lower", pct_lower),
            ("full_pct_upper", pct_upper),
            ("reversed", reversed),
            ("json_u_lower", json_u_lower),
            ("json_u_upper", json_u_upper),
        ];

        let engine = GhostEngine::new();
        for (label, form) in forms {
            let payload = format!("before {form} after");
            let expected = "before [REDACTED:HYP_GHOST_GITHUB] after";

            // StreamScrubber (split into 3-byte chunks to also test boundary handling)
            let mut scrubber = StreamScrubber::new(&injected);
            let mut streamed = Vec::new();
            for chunk in payload.as_bytes().chunks(3) {
                streamed.extend_from_slice(&scrubber.push_chunk(chunk));
            }
            streamed.extend_from_slice(&scrubber.finish());
            assert_eq!(
                String::from_utf8(streamed).expect("utf8"),
                expected,
                "StreamScrubber failed to redact {label} ({form})"
            );

            // GhostEngine::redact_response
            let redacted = engine
                .redact_response(&[], payload.as_bytes(), &injected, MAX_RESPONSE_BODY_BYTES)
                .expect("redact_response");
            assert_eq!(
                String::from_utf8(redacted.body).expect("utf8"),
                expected,
                "redact_response failed to redact {label} ({form})"
            );
            assert_eq!(redacted.redacted_count, 1);
        }
    }
}
