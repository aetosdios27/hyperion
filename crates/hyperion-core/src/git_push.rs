//! Git smart-HTTP push inspection: `[git_guard]` config and a bounded pkt-line parser for the
//! ref-update command list at the front of a `git-receive-pack` request body.
//!
//! The command list always precedes the packfile, so the parser reads only up to the first
//! flush packet and never looks at (or needs) the pack itself.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Largest pkt-line git ever sends (`LARGE_PACKET_MAX`).
pub const MAX_PKT_LINE_BYTES: usize = 65_520;
/// Upper bound on ref updates (and `shallow` lines) in one push.
pub const MAX_RECEIVE_PACK_COMMANDS: usize = 4_096;
/// Upper bound on configured protected ref patterns.
pub const MAX_PROTECTED_REFS: usize = 256;
/// Rule id recorded when a push to a protected ref is frozen.
pub const GIT_FORCE_PUSH_RULE_ID: &str = "git-force-push-guard";

fn default_protected_refs() -> Vec<String> {
    vec!["refs/heads/main".to_owned(), "refs/heads/master".to_owned()]
}

/// `[git_guard]` section. On by default; `enabled = false` turns it off.
///
/// `enabled` stays an `Option` so an *explicit* `enabled = true` can be told apart from the
/// default: only the explicit form also forces TLS inspection over `splice_unmatched_tls`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitGuardConfig {
    #[serde(default)]
    pub enabled: Option<bool>,
    /// Exact ref names, or a prefix ending in `*` (e.g. `refs/heads/release/*`).
    #[serde(default = "default_protected_refs")]
    pub protected_refs: Vec<String>,
}

impl Default for GitGuardConfig {
    fn default() -> Self {
        Self {
            enabled: None,
            protected_refs: default_protected_refs(),
        }
    }
}

impl GitGuardConfig {
    /// On unless the policy says `enabled = false`.
    pub fn is_enabled(&self) -> bool {
        self.enabled.unwrap_or(true)
    }

    /// True only for an explicit `enabled = true` in the policy.
    pub fn is_explicitly_enabled(&self) -> bool {
        self.enabled == Some(true)
    }

    /// Case-insensitive, so a server with a case-insensitive ref store cannot alias a
    /// protected ref (`refs/heads/MAIN`).
    pub fn is_protected(&self, refname: &str) -> bool {
        let refname = refname.to_ascii_lowercase();
        self.protected_refs.iter().any(|pattern| {
            let pattern = pattern.to_ascii_lowercase();
            match pattern.strip_suffix('*') {
                Some(prefix) => refname.starts_with(prefix),
                None => refname == pattern,
            }
        })
    }
}

/// Validates `[git_guard]`.
pub fn validate_git_guard_config(cfg: &GitGuardConfig) -> Result<(), String> {
    if cfg.protected_refs.len() > MAX_PROTECTED_REFS {
        return Err(format!(
            "protected_refs has more than {MAX_PROTECTED_REFS} entries"
        ));
    }
    for pattern in &cfg.protected_refs {
        let body = pattern.strip_suffix('*').unwrap_or(pattern);
        if !body.starts_with("refs/")
            || body.contains('*')
            || body
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err(
                "protected_refs entries must start with refs/ and may only end in *".to_owned(),
            );
        }
    }
    Ok(())
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum GitPushError {
    #[error("receive-pack request ended before the command list was complete")]
    Truncated,
    #[error("invalid pkt-line length")]
    BadLength,
    #[error("malformed receive-pack command")]
    Malformed,
    #[error("too many receive-pack commands")]
    TooManyCommands,
    #[error("malformed signed push certificate")]
    PushCert,
}

/// One `<old-oid> <new-oid> <ref>` update.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefUpdate {
    pub old: String,
    pub new: String,
    pub refname: String,
}

impl RefUpdate {
    pub fn is_create(&self) -> bool {
        is_zero_oid(&self.old)
    }

    pub fn is_delete(&self) -> bool {
        is_zero_oid(&self.new)
    }
}

pub fn is_zero_oid(oid: &str) -> bool {
    !oid.is_empty() && oid.bytes().all(|b| b == b'0')
}

fn is_oid(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64)
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn parse_pkt_len(hex: &[u8]) -> Result<usize, GitPushError> {
    let mut len = 0usize;
    for &b in hex {
        let digit = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => return Err(GitPushError::BadLength),
        };
        len = len * 16 + usize::from(digit);
    }
    Ok(len)
}

/// Upper bound on push-certificate header lines.
const MAX_PUSH_CERT_HEADER_LINES: usize = 64;

/// Reads one pkt-line with its payload untouched: `Ok(None)` for a flush packet.
fn next_raw_pkt<'a>(rest: &mut &'a [u8]) -> Result<Option<&'a [u8]>, GitPushError> {
    let Some((len_hex, after)) = rest.split_first_chunk::<4>() else {
        return Err(GitPushError::Truncated);
    };
    let len = parse_pkt_len(len_hex)?;
    if len == 0 {
        *rest = after;
        return Ok(None);
    }
    if !(4..=MAX_PKT_LINE_BYTES).contains(&len) {
        return Err(GitPushError::BadLength);
    }
    let payload_len = len - 4;
    if after.len() < payload_len {
        return Err(GitPushError::Truncated);
    }
    let (payload, next) = after.split_at(payload_len);
    *rest = next;
    Ok(Some(payload))
}

/// Reads one pkt-line minus a trailing LF: `Ok(None)` for a flush packet.
fn next_pkt<'a>(rest: &mut &'a [u8]) -> Result<Option<&'a [u8]>, GitPushError> {
    Ok(next_raw_pkt(rest)?.map(|p| p.strip_suffix(b"\n").unwrap_or(p)))
}

/// Parses `<old> <new> <ref>`.
fn parse_command(command: &str) -> Result<RefUpdate, GitPushError> {
    let mut parts = command.splitn(3, ' ');
    let (Some(old), Some(new), Some(refname)) = (parts.next(), parts.next(), parts.next()) else {
        return Err(GitPushError::Malformed);
    };
    if !is_oid(old) || !is_oid(new) || old.len() != new.len() || !is_valid_refname(refname) {
        return Err(GitPushError::Malformed);
    }
    Ok(RefUpdate {
        old: old.to_owned(),
        new: new.to_owned(),
        refname: refname.to_owned(),
    })
}

/// Parses the ref-update commands of a receive-pack request, stopping at the first flush.
///
/// A signed push (`push-cert`) carries its commands inside the certificate; those are parsed
/// (see [`parse_push_cert`]) so protected-ref rules still apply. Fails closed: a missing
/// flush (truncated input), any malformed line, a delimiter packet, an unparseable
/// certificate, or more than [`MAX_RECEIVE_PACK_COMMANDS`] lines is an error.
pub fn parse_receive_pack_commands(body: &[u8]) -> Result<Vec<RefUpdate>, GitPushError> {
    let mut rest = body;
    let mut commands = Vec::new();
    let mut lines = 0usize;
    while let Some(payload) = next_pkt(&mut rest)? {
        lines += 1;
        if lines > MAX_RECEIVE_PACK_COMMANDS {
            return Err(GitPushError::TooManyCommands);
        }
        // Capabilities follow a NUL on the first command only.
        let (command, had_caps) = match payload.iter().position(|&b| b == 0) {
            Some(nul) if commands.is_empty() => (&payload[..nul], true),
            Some(_) => return Err(GitPushError::Malformed),
            None => (payload, false),
        };
        let command = std::str::from_utf8(command).map_err(|_| GitPushError::Malformed)?;
        if command == "push-cert" && had_caps {
            return parse_push_cert(&mut rest, lines);
        }
        if command.starts_with("push-cert") {
            return Err(GitPushError::PushCert);
        }
        if let Some(oid) = command.strip_prefix("shallow ") {
            if !commands.is_empty() || !is_oid(oid) {
                return Err(GitPushError::Malformed);
            }
            continue;
        }
        commands.push(parse_command(command)?);
    }
    Ok(commands)
}

/// Upper bound on the concatenated push certificate.
const MAX_PUSH_CERT_BYTES: usize = 1 << 20;

/// Parses a push certificate after its `push-cert\0<caps>` line the way receive-pack does:
/// packet payloads are concatenated, unmodified, up to a packet that is exactly
/// `push-cert-end\n`, which must be followed by a flush. The text is then split into lines:
/// `certificate version 0.1`, header lines up to the first blank line, `<old> <new> <ref>`
/// commands, and one signature starting with a `-----BEGIN` line. Anything ambiguous (no or
/// several signature starts, a lookalike end marker, an unterminated line, NUL, over-size)
/// is [`GitPushError::PushCert`].
fn parse_push_cert(rest: &mut &[u8], mut lines: usize) -> Result<Vec<RefUpdate>, GitPushError> {
    let mut cert = Vec::new();
    loop {
        lines += 1;
        if lines > MAX_RECEIVE_PACK_COMMANDS {
            return Err(GitPushError::TooManyCommands);
        }
        let payload = next_raw_pkt(rest)?.ok_or(GitPushError::PushCert)?;
        if payload == b"push-cert-end\n" {
            break;
        }
        if payload.starts_with(b"push-cert-end") || cert.len() + payload.len() > MAX_PUSH_CERT_BYTES
        {
            return Err(GitPushError::PushCert);
        }
        cert.extend_from_slice(payload);
    }
    if next_pkt(rest)?.is_some() {
        return Err(GitPushError::PushCert);
    }
    parse_cert_text(&cert)
}

fn parse_cert_text(cert: &[u8]) -> Result<Vec<RefUpdate>, GitPushError> {
    let text = std::str::from_utf8(cert).map_err(|_| GitPushError::PushCert)?;
    if text.contains('\0') || !text.ends_with('\n') {
        return Err(GitPushError::PushCert);
    }
    let all: Vec<&str> = text.split_terminator('\n').collect();
    // Exactly one signature start, anywhere: Git looks for it across the whole buffer.
    let mut starts = all
        .iter()
        .enumerate()
        .filter(|(_, l)| l.starts_with("-----BEGIN"));
    let (Some((sig_at, _)), None) = (starts.next(), starts.next()) else {
        return Err(GitPushError::PushCert);
    };
    if all.first() != Some(&"certificate version 0.1") {
        return Err(GitPushError::PushCert);
    }
    let blank = all
        .iter()
        .position(|l| l.is_empty())
        .ok_or(GitPushError::PushCert)?;
    if blank > MAX_PUSH_CERT_HEADER_LINES || blank > sig_at {
        return Err(GitPushError::PushCert);
    }
    all.get(blank + 1..sig_at)
        .ok_or(GitPushError::PushCert)?
        .iter()
        .map(|line| parse_command(line).map_err(|_| GitPushError::PushCert))
        .collect()
}

/// `git check-ref-format` rules for a full ref name: starts with `refs/`, no empty component,
/// no component starting with `.` or ending in `.lock`, no `..`, no `@{`, no control
/// characters or any of ` ~^:?*[\\`, and no trailing `/` or `.`.
pub fn is_valid_refname(refname: &str) -> bool {
    if !refname.starts_with("refs/")
        || refname.ends_with('/')
        || refname.ends_with('.')
        || refname.contains("..")
        || refname.contains("@{")
        || refname == "@"
    {
        return false;
    }
    if refname.bytes().any(|b| {
        b.is_ascii_control() || matches!(b, b' ' | b'~' | b'^' | b':' | b'?' | b'*' | b'[' | b'\\')
    }) {
        return false;
    }
    refname
        .split('/')
        .all(|c| !c.is_empty() && !c.starts_with('.') && !c.ends_with(".lock"))
}

/// Percent-decodes once; `None` on an invalid escape.
fn percent_decode(raw: &str) -> Option<Vec<u8>> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        if b == b'%' {
            let hex = bytes.get(i + 1..i + 3)?;
            if !hex.iter().all(u8::is_ascii_hexdigit) {
                return None;
            }
            let hex = std::str::from_utf8(hex).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(b);
            i += 1;
        }
    }
    Some(out)
}

/// Removes `//`, `/./` and `/../` segments.
fn normalize_segments(path: &str) -> Vec<&str> {
    let mut segments: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            other => segments.push(other),
        }
    }
    segments
}

/// How a request path relates to the smart-HTTP push endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushEndpoint {
    /// Not a push.
    NotGit,
    /// A clean `POST .../git-receive-pack`.
    Push,
    /// An ambiguously encoded path shaped like receive-pack: frozen without parsing the body.
    Ambiguous,
}

/// Maximum percent-decoding rounds for an ambiguous path.
const MAX_DECODE_ROUNDS: usize = 4;

/// Classifies a request against the smart-HTTP push endpoint (`POST .../git-receive-pack`).
///
/// A cleanly decoded, `//` / `/./` / `/../`-normalised path whose final segment is
/// `git-receive-pack` (any case) is [`PushEndpoint::Push`]. A path that stays ambiguous
/// (invalid escapes, invalid UTF-8, encoded `/` or `\\`, backslashes, nested encodings) is
/// [`PushEndpoint::Ambiguous`] only when some decoding of it (decoded until stable, bounded,
/// or with every `%` dropped) contains `git-receive-pack` or has a `receive-pack` segment.
pub fn classify_push_endpoint(method: &str, path: &str) -> PushEndpoint {
    if !method.eq_ignore_ascii_case("POST") {
        return PushEndpoint::NotGit;
    }
    let raw = path.split(['?', '#']).next().unwrap_or(path);
    let lower_raw = raw.to_ascii_lowercase();
    let decoded_bytes = percent_decode(raw);
    let invalid_utf8 = decoded_bytes
        .as_deref()
        .is_some_and(|b| std::str::from_utf8(b).is_err());
    let decoded = decoded_bytes.map(|b| String::from_utf8_lossy(&b).into_owned());
    if let Some(decoded) = decoded.as_deref()
        && normalize_segments(decoded)
            .last()
            .is_some_and(|last| last.eq_ignore_ascii_case("git-receive-pack"))
    {
        return PushEndpoint::Push;
    }
    let ambiguous = decoded.is_none()
        || invalid_utf8
        || lower_raw.contains("%2f")
        || lower_raw.contains("%5c")
        || raw.contains('\\')
        || decoded
            .as_deref()
            .is_some_and(|d| d.contains('%') || d.contains('\\'));
    if !ambiguous {
        return PushEndpoint::NotGit;
    }
    let mut variants = vec![raw.replace('%', ""), raw.to_owned()];
    let mut current = lenient_percent_decode(raw);
    variants.push(current.clone());
    for _ in 0..MAX_DECODE_ROUNDS {
        let Some(next) = percent_decode(&current) else {
            break;
        };
        let next = String::from_utf8_lossy(&next).into_owned();
        if next == current {
            break;
        }
        variants.push(next.clone());
        current = next;
    }
    if variants.iter().any(|v| has_receive_pack_shape(v)) {
        PushEndpoint::Ambiguous
    } else {
        PushEndpoint::NotGit
    }
}

/// True unless [`classify_push_endpoint`] says [`PushEndpoint::NotGit`].
pub fn is_receive_pack_request(method: &str, path: &str) -> bool {
    classify_push_endpoint(method, path) != PushEndpoint::NotGit
}

/// Decodes valid `%XX` escapes and keeps invalid ones literally, as lenient servers do.
fn lenient_percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        let escaped = (b == b'%')
            .then(|| bytes.get(i + 1..i + 3))
            .flatten()
            .filter(|hex| hex.iter().all(u8::is_ascii_hexdigit))
            .and_then(|hex| std::str::from_utf8(hex).ok())
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());
        match escaped {
            Some(decoded) => {
                out.push(decoded);
                i += 3;
            }
            None => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn has_receive_pack_shape(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.contains("git-receive-pack") || lower.split(['/', '\\']).any(|seg| seg == "receive-pack")
}

/// Parents from a verified commit body, read the way Git does: the first line must be
/// `tree <oid>`, and parents are only the contiguous `parent <oid>` lines right after it
/// (parsing stops at the first other line). Object ids must be lowercase hex of the repo's
/// width (40 for SHA-1, 64 for SHA-256).
pub fn parse_commit_parents(body: &[u8], oid_len: usize) -> Option<Vec<String>> {
    let is_oid = |b: &[u8]| {
        b.len() == oid_len
            && b.iter()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c))
    };
    // Like Git's parse_commit_buffer: every accepted line is `<name> <oid>\n` and is followed
    // by more bytes; a header cut short is unproven rather than guessed at.
    let entry = |rest: &[u8], name: &[u8]| -> Option<usize> {
        let end = name.len() + oid_len;
        let oid = rest.get(name.len()..end)?;
        (rest.len() > end + 1 && rest.get(end) == Some(&b'\n') && is_oid(oid)).then_some(end)
    };
    if !body.starts_with(b"tree ") {
        return None;
    }
    let mut rest = body.get(entry(body, b"tree ")? + 1..)?;
    let mut parents = Vec::new();
    while rest.starts_with(b"parent ") {
        let end = entry(rest, b"parent ")?;
        parents.push(String::from_utf8(rest.get(7..end)?.to_vec()).ok()?);
        rest = rest.get(end + 1..)?;
    }
    Some(parents)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const A: &str = "1111111111111111111111111111111111111111";
    const B: &str = "2222222222222222222222222222222222222222";
    const Z: &str = "0000000000000000000000000000000000000000";

    fn pkt(s: &[u8]) -> Vec<u8> {
        let mut out = format!("{:04x}", s.len() + 4).into_bytes();
        out.extend_from_slice(s);
        out
    }

    fn body(lines: &[Vec<u8>], pack: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        for l in lines {
            out.extend(pkt(l));
        }
        out.extend_from_slice(b"0000");
        out.extend_from_slice(pack);
        out
    }

    #[test]
    fn parses_commands_and_ignores_the_pack() {
        let b = body(
            &[
                format!("{A} {B} refs/heads/main\0report-status side-band-64k\n").into_bytes(),
                format!("{Z} {B} refs/heads/feature\n").into_bytes(),
                format!("{A} {Z} refs/tags/v1\n").into_bytes(),
            ],
            b"PACK\0\0\0\x02garbage-pack-bytes",
        );
        let cmds = parse_receive_pack_commands(&b).expect("parse");
        assert_eq!(cmds.len(), 3);
        assert_eq!(cmds[0].refname, "refs/heads/main");
        assert!(cmds[1].is_create());
        assert!(cmds[2].is_delete());
    }

    #[test]
    fn rejects_malformed_truncated_and_signed_pushes() {
        let good = format!("{A} {B} refs/heads/main\n").into_bytes();
        // No flush: truncated.
        assert_eq!(
            parse_receive_pack_commands(&pkt(&good)),
            Err(GitPushError::Truncated)
        );
        assert_eq!(
            parse_receive_pack_commands(b"00"),
            Err(GitPushError::Truncated)
        );
        assert_eq!(
            parse_receive_pack_commands(b"zzzz"),
            Err(GitPushError::BadLength)
        );
        assert_eq!(
            parse_receive_pack_commands(b"0001"),
            Err(GitPushError::BadLength)
        );
        assert_eq!(
            parse_receive_pack_commands(b"fff1abc"),
            Err(GitPushError::BadLength)
        );
        assert_eq!(
            parse_receive_pack_commands(b"0040short"),
            Err(GitPushError::Truncated)
        );
        for bad in [
            format!("{A} {B}\n"),
            format!("{A} XYZ refs/heads/main\n"),
            format!("{A} {B} refs/heads/a b\n"),
            format!("{A} {}{} refs/heads/main\n", B, "22222222222222222222222c"),
        ] {
            assert_eq!(
                parse_receive_pack_commands(&body(&[bad.into_bytes()], b"")),
                Err(GitPushError::Malformed)
            );
        }
        assert_eq!(
            parse_receive_pack_commands(&body(&[b"push-cert\0caps\n".to_vec()], b"")),
            Err(GitPushError::PushCert)
        );
        // NUL after the first command.
        assert_eq!(
            parse_receive_pack_commands(&body(
                &[
                    good.clone(),
                    format!("{A} {B} refs/heads/x\0caps\n").into_bytes()
                ],
                b""
            )),
            Err(GitPushError::Malformed)
        );
        let many: Vec<Vec<u8>> = (0..=MAX_RECEIVE_PACK_COMMANDS)
            .map(|_| good.clone())
            .collect();
        assert_eq!(
            parse_receive_pack_commands(&body(&many, b"")),
            Err(GitPushError::TooManyCommands)
        );
    }

    #[test]
    fn shallow_lines_are_skipped_and_sha256_oids_accepted() {
        let old = "a".repeat(64);
        let new = "b".repeat(64);
        let b = body(
            &[
                format!("shallow {A}").into_bytes(),
                format!("{old} {new} refs/heads/main\0caps").into_bytes(),
            ],
            b"",
        );
        let cmds = parse_receive_pack_commands(&b).expect("parse");
        assert_eq!(cmds.len(), 1);
        assert_eq!(cmds[0].old, old);
    }

    #[test]
    fn protected_ref_matching_and_validation() {
        let cfg = GitGuardConfig::default();
        assert!(cfg.is_protected("refs/heads/main"));
        assert!(cfg.is_protected("refs/heads/master"));
        assert!(!cfg.is_protected("refs/heads/main2"));
        let cfg = GitGuardConfig {
            enabled: Some(true),
            protected_refs: vec!["refs/heads/release/*".to_owned()],
        };
        assert!(cfg.is_protected("refs/heads/release/1.0"));
        assert!(!cfg.is_protected("refs/heads/main"));
        assert!(validate_git_guard_config(&cfg).is_ok());
        for bad in ["heads/main", "refs/*/main", "refs/heads/a b"] {
            assert!(
                validate_git_guard_config(&GitGuardConfig {
                    enabled: Some(true),
                    protected_refs: vec![bad.to_owned()],
                })
                .is_err()
            );
        }
    }

    fn cert_body(cert_lines: &[&str]) -> Vec<u8> {
        let mut lines = vec![b"push-cert\0report-status push-cert=nonce\n".to_vec()];
        lines.extend(cert_lines.iter().map(|l| format!("{l}\n").into_bytes()));
        body(&lines, b"PACK")
    }

    #[test]
    fn signed_push_commands_are_parsed_from_the_certificate() {
        let del = format!("{A} {Z} refs/heads/main");
        let feat = format!("{A} {B} refs/heads/feature");
        let good = [
            "certificate version 0.1",
            "pusher Someone <s@example.invalid> 0 +0000",
            "pushee https://git.example.com/repo.git",
            "nonce 123",
            "",
            del.as_str(),
            feat.as_str(),
            "-----BEGIN SSH SIGNATURE-----",
            "AAAA",
            "-----END SSH SIGNATURE-----",
            "push-cert-end",
        ];
        let cmds = parse_receive_pack_commands(&cert_body(&good)).expect("signed push parses");
        assert_eq!(cmds.len(), 2);
        assert!(cmds[0].is_delete() && cmds[0].refname == "refs/heads/main");

        // Unsigned, unterminated, wrong version, junk command, or data after the end: refused.
        let mut no_sig = good.to_vec();
        no_sig.retain(|l| !l.starts_with("-----") && *l != "AAAA");
        let mut no_end = good.to_vec();
        no_end.pop();
        let mut bad_version = good.to_vec();
        bad_version[0] = "certificate version 9";
        let mut junk = good.to_vec();
        junk[5] = "not a command";
        for bad in [no_sig, no_end, bad_version, junk] {
            assert_eq!(
                parse_receive_pack_commands(&cert_body(&bad)),
                Err(GitPushError::PushCert)
            );
        }
        let mut trailing = cert_body(&good);
        let flush_at = trailing.len() - 4 - 4; // before "0000PACK"
        trailing.splice(flush_at..flush_at, b"0008junk".iter().copied());
        assert!(parse_receive_pack_commands(&trailing).is_err());
        let many_headers: Vec<String> = std::iter::once("certificate version 0.1".to_owned())
            .chain((0..=MAX_PUSH_CERT_HEADER_LINES).map(|i| format!("x-{i} y")))
            .collect();
        let refs: Vec<&str> = many_headers.iter().map(String::as_str).collect();
        assert_eq!(
            parse_receive_pack_commands(&cert_body(&refs)),
            Err(GitPushError::PushCert)
        );
    }

    #[test]
    fn push_cert_is_parsed_as_one_concatenated_stream() {
        let del = format!("{A} {Z} refs/heads/main\n");
        let feat = format!("{A} {B} refs/heads/feature\n");
        let head = "certificate version 0.1\npusher P <p@example.invalid> 0 +0000\n\n";
        let sig = "-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n";
        let raw = |payloads: &[&str]| {
            let mut lines = vec![b"push-cert\0report-status\n".to_vec()];
            lines.extend(payloads.iter().map(|p| p.as_bytes().to_vec()));
            lines.push(b"push-cert-end\n".to_vec());
            body(&lines, b"PACK")
        };
        // Two commands in one packet, and one command split across packets, both count.
        let both = format!("{del}{feat}");
        let cmds = parse_receive_pack_commands(&raw(&[head, &both, sig])).expect("parses");
        assert_eq!(cmds.len(), 2);
        assert!(cmds[0].is_delete() && cmds[0].refname == "refs/heads/main");
        let (front, back) = del.split_at(30);
        let cmds = parse_receive_pack_commands(&raw(&[head, front, back, sig])).expect("parses");
        assert_eq!(cmds.len(), 1);
        assert!(cmds[0].is_delete());
        // Ambiguous signature boundary or end marker: refused.
        let two_sigs = format!("{sig}{sig}");
        let in_header = "certificate version 0.1\n-----BEGIN PGP SIGNATURE-----\n\n";
        let unterminated = format!("{A} {Z} refs/heads/main");
        for bad in [
            raw(&[head, &del, &two_sigs]),
            raw(&[in_header, &del, sig]),
            raw(&[head, &del, sig, "push-cert-end"]),
            raw(&[head, &del, &sig[..sig.len() - 1]]),
            raw(&[head, &unterminated]),
        ] {
            assert_eq!(
                parse_receive_pack_commands(&bad),
                Err(GitPushError::PushCert)
            );
        }
    }

    #[test]
    fn undecodable_git_ish_paths_fail_closed() {
        assert!(is_receive_pack_request("POST", "/repo/git-rece%ive-pack"));
        assert!(is_receive_pack_request("POST", "/repo%2f%zz/receive-pack"));
        assert!(is_receive_pack_request("POST", "/repo/git-receive-p%ack"));
        assert!(!is_receive_pack_request("POST", "/api/%zz/upload"));
    }

    #[test]
    fn endpoint_classifier_is_tri_state_and_ignores_generic_pack_paths() {
        assert_eq!(
            classify_push_endpoint("POST", "/repo/git-receive-pack"),
            PushEndpoint::Push
        );
        assert_eq!(
            classify_push_endpoint("POST", "/repo/git-%2572eceive-pack"),
            PushEndpoint::Ambiguous
        );
        assert_eq!(
            classify_push_endpoint("POST", "/repo%5creceive-pack/%zz"),
            PushEndpoint::Ambiguous
        );
        for unrelated in [
            "/api/package%2Fmetadata",
            "/api/%zz/pack",
            "/receive%2Fstatus",
            "/packages%5cmeta",
        ] {
            assert_eq!(
                classify_push_endpoint("POST", unrelated),
                PushEndpoint::NotGit,
                "{unrelated}"
            );
        }
    }

    #[test]
    fn refnames_follow_check_ref_format() {
        for ok in [
            "refs/heads/main",
            "refs/heads/feature/x-1",
            "refs/tags/v1.0",
        ] {
            assert!(is_valid_refname(ok), "{ok}");
        }
        for bad in [
            "heads/main",
            "refs/heads//main",
            "refs/heads/a..b",
            "refs/heads/a@{1}",
            "refs/heads/main.lock",
            "refs/heads/main/",
            "refs/heads/main.",
            "refs/heads/.hidden",
            "refs/heads/a\x01b",
            "refs/heads/a~1",
            "refs/heads/a:b",
            "refs/heads/a\\b",
        ] {
            assert!(!is_valid_refname(bad), "{bad}");
            assert_eq!(
                parse_receive_pack_commands(&body(&[format!("{A} {B} {bad}\n").into_bytes()], b"")),
                Err(GitPushError::Malformed),
                "{bad}"
            );
        }
    }

    #[test]
    fn protected_refs_match_case_insensitively() {
        let cfg = GitGuardConfig::default();
        assert!(cfg.is_protected("refs/heads/MAIN"));
        assert!(cfg.is_protected("REFS/HEADS/Master"));
        assert!(cfg.is_enabled() && !cfg.is_explicitly_enabled());
        let off = GitGuardConfig {
            enabled: Some(false),
            ..GitGuardConfig::default()
        };
        assert!(!off.is_enabled());
    }

    #[test]
    fn receive_pack_endpoint_detection() {
        assert!(is_receive_pack_request(
            "POST",
            "/org/repo.git/git-receive-pack"
        ));
        assert!(is_receive_pack_request(
            "post",
            "/repo/git-receive-pack?x=1"
        ));
        assert!(!is_receive_pack_request("GET", "/repo/git-receive-pack"));
        assert!(!is_receive_pack_request("POST", "/repo/git-upload-pack"));
        assert!(!is_receive_pack_request(
            "GET",
            "/repo/info/refs?service=git-receive-pack"
        ));
        // B3: encodings, dot segments and case cannot hide the endpoint.
        for evasive in [
            "/repo/git-receive-pack/",
            "/repo/GIT-Receive-Pack",
            "/repo/git-%72eceive-pack",
            "/repo/x/../git-receive-pack",
            "/repo//./git-receive-pack",
            "/repo/git-receive-pack/.",
            "/repo%2fgit-receive-pack",
            "/repo%5cgit-receive-pack",
            "/repo\\git-receive-pack",
            "/repo/git-%2572eceive-pack",
            "/repo/git-receive-pack%zz",
        ] {
            assert!(is_receive_pack_request("POST", evasive), "{evasive}");
        }
        assert!(!is_receive_pack_request(
            "POST",
            "/repo/git-receive-pack/../info"
        ));
        assert!(!is_receive_pack_request("POST", "/api/v3/repos"));
    }

    proptest! {
        #[test]
        fn parser_never_panics(buf in proptest::collection::vec(any::<u8>(), 0..1024)) {
            let _ = parse_receive_pack_commands(&buf);
        }

        #[test]
        fn roundtrips_generated_commands(
            cmds in proptest::collection::vec(("[0-9a-f]{40}", "[0-9a-f]{40}", "refs/heads/[a-z0-9][a-z0-9_-]{0,20}(/[a-z0-9][a-z0-9_-]{0,10}){0,3}"), 1..20),
            pack in proptest::collection::vec(any::<u8>(), 0..64),
        ) {
            let lines: Vec<Vec<u8>> = cmds.iter().enumerate().map(|(i, (o, n, r))| {
                if i == 0 { format!("{o} {n} {r}\0report-status\n").into_bytes() } else { format!("{o} {n} {r}\n").into_bytes() }
            }).collect();
            let parsed = parse_receive_pack_commands(&body(&lines, &pack)).expect("parse");
            prop_assert_eq!(parsed.len(), cmds.len());
            for (p, (o, n, r)) in parsed.iter().zip(cmds.iter()) {
                prop_assert_eq!(&p.old, o);
                prop_assert_eq!(&p.new, n);
                prop_assert_eq!(&p.refname, r);
            }
        }
    }
}
