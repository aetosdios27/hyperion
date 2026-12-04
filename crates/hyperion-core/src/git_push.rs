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

/// `[git_guard]` section. Off unless `enabled = true`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitGuardConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Exact ref names, or a prefix ending in `*` (e.g. `refs/heads/release/*`).
    #[serde(default = "default_protected_refs")]
    pub protected_refs: Vec<String>,
}

impl Default for GitGuardConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            protected_refs: default_protected_refs(),
        }
    }
}

impl GitGuardConfig {
    pub fn is_protected(&self, refname: &str) -> bool {
        self.protected_refs.iter().any(|pattern| {
            pattern
                .strip_suffix('*')
                .map_or(pattern == refname, |prefix| refname.starts_with(prefix))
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
        if !is_oid(old)
            || !is_oid(new)
            || old.len() != new.len()
            || refname.is_empty()
            || refname
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err(GitPushError::Malformed);
        }
        commands.push(RefUpdate {
            old: old.to_owned(),
            new: new.to_owned(),
            refname: refname.to_owned(),
        });
    }
}

/// True for the smart-HTTP push endpoint (`POST .../git-receive-pack`).
pub fn is_receive_pack_request(method: &str, path: &str) -> bool {
    let path = path.split(['?', '#']).next().unwrap_or(path);
    method.eq_ignore_ascii_case("POST") && path.trim_end_matches('/').ends_with("/git-receive-pack")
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
            enabled: true,
            protected_refs: vec!["refs/heads/release/*".to_owned()],
        };
        assert!(cfg.is_protected("refs/heads/release/1.0"));
        assert!(!cfg.is_protected("refs/heads/main"));
        assert!(validate_git_guard_config(&cfg).is_ok());
        for bad in ["heads/main", "refs/*/main", "refs/heads/a b"] {
            assert!(
                validate_git_guard_config(&GitGuardConfig {
                    enabled: true,
                    protected_refs: vec![bad.to_owned()],
                })
                .is_err()
            );
        }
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
    }

    proptest! {
        #[test]
        fn parser_never_panics(buf in proptest::collection::vec(any::<u8>(), 0..1024)) {
            let _ = parse_receive_pack_commands(&buf);
        }

        #[test]
        fn roundtrips_generated_commands(
            cmds in proptest::collection::vec(("[0-9a-f]{40}", "[0-9a-f]{40}", "refs/heads/[a-z0-9/._-]{1,40}"), 1..20),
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
