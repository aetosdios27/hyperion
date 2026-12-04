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
    #[error("signed pushes (push-cert) are not inspected")]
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

/// Parses the ref-update commands of a receive-pack request, stopping at the first flush.
///
/// Fails closed: a missing flush (truncated input), any malformed line, a delimiter packet, a
/// push certificate, or more than [`MAX_RECEIVE_PACK_COMMANDS`] lines is an error.
pub fn parse_receive_pack_commands(body: &[u8]) -> Result<Vec<RefUpdate>, GitPushError> {
    let mut rest = body;
    let mut commands = Vec::new();
    let mut lines = 0usize;
    loop {
        let Some((len_hex, after)) = rest.split_first_chunk::<4>() else {
            return Err(GitPushError::Truncated);
        };
        let len = parse_pkt_len(len_hex)?;
        if len == 0 {
            return Ok(commands);
        }
        if !(4..=MAX_PKT_LINE_BYTES).contains(&len) {
            return Err(GitPushError::BadLength);
        }
        let payload_len = len - 4;
        if after.len() < payload_len {
            return Err(GitPushError::Truncated);
        }
        let (payload, next) = after.split_at(payload_len);
        rest = next;
        lines += 1;
        if lines > MAX_RECEIVE_PACK_COMMANDS {
            return Err(GitPushError::TooManyCommands);
        }

        let payload = payload.strip_suffix(b"\n").unwrap_or(payload);
        // Capabilities follow a NUL on the first command only.
        let command = match payload.iter().position(|&b| b == 0) {
            Some(nul) if commands.is_empty() => &payload[..nul],
            Some(_) => return Err(GitPushError::Malformed),
            None => payload,
        };
        let command = std::str::from_utf8(command).map_err(|_| GitPushError::Malformed)?;
        if command.starts_with("push-cert") {
            return Err(GitPushError::PushCert);
        }
        if let Some(oid) = command.strip_prefix("shallow ") {
            if !commands.is_empty() || !is_oid(oid) {
                return Err(GitPushError::Malformed);
            }
            continue;
        }
        let mut parts = command.splitn(3, ' ');
        let (Some(old), Some(new), Some(refname)) = (parts.next(), parts.next(), parts.next())
        else {
            return Err(GitPushError::Malformed);
        };
        if !is_oid(old) || !is_oid(new) || old.len() != new.len() || !is_valid_refname(refname) {
            return Err(GitPushError::Malformed);
        }
        commands.push(RefUpdate {
            old: old.to_owned(),
            new: new.to_owned(),
            refname: refname.to_owned(),
        });
    }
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

/// True for the smart-HTTP push endpoint (`POST .../git-receive-pack`).
///
/// The path is percent-decoded and `//`, `/./`, `/../` are normalised before a
/// case-insensitive match on the final `git-receive-pack` segment. A path that stays
/// ambiguous (encoded `/` or `\\`, backslashes, invalid or nested encodings) counts as a push
/// whenever any decoding of it mentions `receive-pack`, so the guard errs towards escalation.
pub fn is_receive_pack_request(method: &str, path: &str) -> bool {
    if !method.eq_ignore_ascii_case("POST") {
        return false;
    }
    let raw = path.split(['?', '#']).next().unwrap_or(path);
    let lower_raw = raw.to_ascii_lowercase();
    let decoded = percent_decode(raw).map(|b| String::from_utf8_lossy(&b).into_owned());
    let ambiguous = decoded.is_none()
        || lower_raw.contains("%2f")
        || lower_raw.contains("%5c")
        || raw.contains('\\')
        || decoded
            .as_deref()
            .is_some_and(|d| d.contains('%') || d.contains('\\'));
    if let Some(decoded) = decoded.as_deref()
        && normalize_segments(decoded)
            .last()
            .is_some_and(|last| last.eq_ignore_ascii_case("git-receive-pack"))
    {
        return true;
    }
    if !ambiguous {
        return false;
    }
    // Decode repeatedly (bounded) and look for the endpoint name anywhere.
    let mut current = raw.to_owned();
    for _ in 0..4 {
        if current.to_ascii_lowercase().contains("receive-pack") {
            return true;
        }
        match percent_decode(&current) {
            Some(next) => current = String::from_utf8_lossy(&next).into_owned(),
            None => break,
        }
    }
    current.to_ascii_lowercase().contains("receive-pack")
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
