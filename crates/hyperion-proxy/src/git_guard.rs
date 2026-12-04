//! Force-push guard for git smart-HTTP pushes (v0.4, `[git_guard]`).
//!
//! A `POST .../git-receive-pack` body starts with pkt-line ref-update commands followed by the
//! packfile. The guard reads only the command list (decoding at most
//! [`MAX_DECODED_COMMAND_BYTES`] of a compressed body) and flags, for every protected ref:
//! deletions, and updates it cannot *prove* are fast-forwards. Proof is
//! `git merge-base --is-ancestor <old> <new>` in the local repository (the directory `hyp run`
//! started the child in); a missing object, timeout, or any git error counts as unproven.
//! When in doubt, the push is escalated.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use hyperion_core::git_push::{RefUpdate, is_receive_pack_request, parse_receive_pack_commands};
use hyperion_core::{GIT_FORCE_PUSH_RULE_ID, GitGuardConfig};

/// Upper bound on decompressed bytes read to find the command list.
pub const MAX_DECODED_COMMAND_BYTES: u64 = 1024 * 1024;
/// Upper bound on ancestry checks per push; beyond it updates count as unproven.
const MAX_ANCESTRY_CHECKS: usize = 16;
const GIT_CHECK_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_LISTED_REFS: usize = 4;

/// Why a push must be frozen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardHit {
    pub rule_id: String,
    pub description: String,
}

/// Checks a request against `[git_guard]`; `None` means the guard has nothing to say.
pub async fn assess_push(
    cfg: &GitGuardConfig,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Option<GuardHit> {
    let repo_dir = std::env::current_dir().ok();
    assess_push_in(cfg, method, path, headers, body, repo_dir).await
}

/// [`assess_push`] with an explicit repository directory (`None` = no local repo: every
/// protected update is unproven).
pub async fn assess_push_in(
    cfg: &GitGuardConfig,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
    repo_dir: Option<PathBuf>,
) -> Option<GuardHit> {
    if !cfg.enabled || !is_receive_pack_request(method, path) {
        return None;
    }
    let decoded = match decode_command_prefix(headers, body) {
        Ok(bytes) => bytes,
        Err(reason) => return Some(hit(format!("Git push Hyperion cannot inspect: {reason}"))),
    };
    let commands = match parse_receive_pack_commands(&decoded) {
        Ok(cmds) => cmds,
        Err(err) => return Some(hit(format!("Git push Hyperion cannot inspect: {err}"))),
    };

    let mut flagged: Vec<String> = Vec::new();
    let mut checks = 0usize;
    for cmd in commands.iter().filter(|c| cfg.is_protected(&c.refname)) {
        let finding = if cmd.is_delete() {
            Some("deletion")
        } else if cmd.is_create() {
            None
        } else {
            checks += 1;
            let proven = checks <= MAX_ANCESTRY_CHECKS
                && match repo_dir.as_deref() {
                    Some(dir) => is_fast_forward(dir, cmd).await,
                    None => false,
                };
            (!proven).then_some("not a provable fast-forward")
        };
        if let Some(what) = finding {
            flagged.push(format!("{} ({what})", cmd.refname));
        }
    }
    if flagged.is_empty() {
        return None;
    }
    let total = flagged.len();
    flagged.truncate(MAX_LISTED_REFS);
    let more = if total > MAX_LISTED_REFS {
        format!(" and {} more", total - MAX_LISTED_REFS)
    } else {
        String::new()
    };
    Some(hit(format!(
        "Possible force-push to protected ref: {}{more}",
        flagged.join(", ")
    )))
}

fn hit(description: String) -> GuardHit {
    GuardHit {
        rule_id: GIT_FORCE_PUSH_RULE_ID.to_owned(),
        description,
    }
}

/// Returns the (decoded) front of the body that holds the command list.
fn decode_command_prefix(headers: &[(String, String)], body: &[u8]) -> Result<Vec<u8>, String> {
    let encoding = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("content-encoding"))
        .map(|(_, v)| v.trim().to_ascii_lowercase())
        .collect::<Vec<_>>();
    let mut out = Vec::new();
    let read = match encoding.as_slice() {
        [] => return Ok(body.to_vec()),
        [e] if e == "identity" => return Ok(body.to_vec()),
        [e] if e == "gzip" || e == "x-gzip" => flate2::read::GzDecoder::new(body)
            .take(MAX_DECODED_COMMAND_BYTES)
            .read_to_end(&mut out),
        [e] if e == "deflate" => flate2::read::ZlibDecoder::new(body)
            .take(MAX_DECODED_COMMAND_BYTES)
            .read_to_end(&mut out),
        _ => return Err("unsupported content-encoding".to_owned()),
    };
    // A truncated stream is fine as long as the commands decoded; the parser fails closed if not.
    match read {
        Ok(_) => Ok(out),
        Err(_) if !out.is_empty() => Ok(out),
        Err(_) => Err("undecodable body".to_owned()),
    }
}

/// `git merge-base --is-ancestor old new`, hardened against repository tricks that could fake
/// ancestry (replace refs, grafts) and bounded by a timeout. Any failure is "not proven".
async fn is_fast_forward(repo_dir: &Path, cmd: &RefUpdate) -> bool {
    // Parser guarantees both are hex object ids, so neither can be read as an option.
    let mut git = tokio::process::Command::new("git");
    git.arg("--no-replace-objects")
        .args(["-c", "core.fsmonitor=false"])
        .args(["merge-base", "--is-ancestor", &cmd.old, &cmd.new])
        .current_dir(repo_dir)
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_GRAFT_FILE", "/nonexistent/hyperion-no-grafts")
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let Ok(child) = git.spawn() else {
        return false;
    };
    match tokio::time::timeout(GIT_CHECK_TIMEOUT, child.wait_with_output()).await {
        Ok(Ok(output)) => output.status.success(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    const PATH: &str = "/org/repo.git/git-receive-pack";

    fn enabled() -> GitGuardConfig {
        GitGuardConfig {
            enabled: true,
            ..GitGuardConfig::default()
        }
    }

    fn push_body(cmds: &[(&str, &str, &str)]) -> Vec<u8> {
        let mut out = Vec::new();
        for (i, (old, new, r)) in cmds.iter().enumerate() {
            let line = if i == 0 {
                format!("{old} {new} {r}\0report-status\n")
            } else {
                format!("{old} {new} {r}\n")
            };
            out.extend(format!("{:04x}", line.len() + 4).into_bytes());
            out.extend(line.into_bytes());
        }
        out.extend_from_slice(b"0000PACK\0\0\0\x02");
        out
    }

    fn git(dir: &Path, args: &[&str]) -> String {
        let out = std::process::Command::new("git")
            .args(["-c", "commit.gpgsign=false"])
            .args(args)
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@example.invalid")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@example.invalid")
            .output()
            .expect("git runs");
        assert!(out.status.success(), "git {args:?} failed");
        String::from_utf8(out.stdout)
            .expect("utf8")
            .trim()
            .to_owned()
    }

    /// Repo with base -> ff (main line) and base -> diverged (rewritten history).
    fn repo() -> (tempfile::TempDir, String, String, String) {
        let dir = tempfile::tempdir().expect("tempdir");
        let p = dir.path();
        git(p, &["init", "-q"]);
        git(p, &["commit", "-q", "--allow-empty", "-m", "base"]);
        let base = git(p, &["rev-parse", "HEAD"]);
        git(p, &["commit", "-q", "--allow-empty", "-m", "ff"]);
        let ff = git(p, &["rev-parse", "HEAD"]);
        git(p, &["checkout", "-q", "--detach", &base]);
        git(p, &["commit", "-q", "--allow-empty", "-m", "diverged"]);
        let diverged = git(p, &["rev-parse", "HEAD"]);
        (dir, base, ff, diverged)
    }

    #[tokio::test]
    async fn fast_forward_to_main_passes_and_force_push_escalates() {
        let (dir, base, ff, diverged) = repo();
        let d = Some(dir.path().to_path_buf());
        let ok = push_body(&[(&base, &ff, "refs/heads/main")]);
        assert_eq!(
            assess_push_in(&enabled(), "POST", PATH, &[], &ok, d.clone()).await,
            None
        );
        let forced = push_body(&[(&ff, &diverged, "refs/heads/main")]);
        let hit = assess_push_in(&enabled(), "POST", PATH, &[], &forced, d.clone())
            .await
            .expect("force-push escalates");
        assert_eq!(hit.rule_id, GIT_FORCE_PUSH_RULE_ID);
        assert!(hit.description.contains("refs/heads/main"));
        // Unprotected refs may be rewritten freely.
        let feature = push_body(&[(&ff, &diverged, "refs/heads/feature")]);
        assert_eq!(
            assess_push_in(&enabled(), "POST", PATH, &[], &feature, d).await,
            None
        );
    }

    #[tokio::test]
    async fn deletion_unknown_objects_and_missing_repo_escalate() {
        let (dir, base, ff, _) = repo();
        let zero = "0".repeat(40);
        let d = Some(dir.path().to_path_buf());
        let del = push_body(&[(&ff, &zero, "refs/heads/master")]);
        let hit = assess_push_in(&enabled(), "POST", PATH, &[], &del, d.clone())
            .await
            .expect("deletion escalates");
        assert!(hit.description.contains("deletion"));
        let unknown = "f".repeat(40);
        let body = push_body(&[(&unknown, &ff, "refs/heads/main")]);
        assert!(
            assess_push_in(&enabled(), "POST", PATH, &[], &body, d.clone())
                .await
                .is_some()
        );
        let ok = push_body(&[(&base, &ff, "refs/heads/main")]);
        assert!(
            assess_push_in(&enabled(), "POST", PATH, &[], &ok, None)
                .await
                .is_some(),
            "no local repo means unproven"
        );
        // Creating a protected ref is not destructive.
        let create = push_body(&[(&zero, &ff, "refs/heads/main")]);
        assert_eq!(
            assess_push_in(&enabled(), "POST", PATH, &[], &create, None).await,
            None
        );
    }

    #[tokio::test]
    async fn malformed_or_uninspectable_pushes_escalate() {
        for (headers, body) in [
            (vec![], b"garbage".to_vec()),
            (vec![], b"0040truncated".to_vec()),
            (
                vec![("Content-Encoding".to_owned(), "br".to_owned())],
                push_body(&[]),
            ),
            (
                vec![("content-encoding".to_owned(), "gzip".to_owned())],
                b"not gzip".to_vec(),
            ),
        ] {
            assert!(
                assess_push_in(&enabled(), "POST", PATH, &headers, &body, None)
                    .await
                    .is_some()
            );
        }
    }

    #[tokio::test]
    async fn gzip_bodies_are_inspected() {
        let a = "1".repeat(40);
        let zero = "0".repeat(40);
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        enc.write_all(&push_body(&[(&a, &zero, "refs/heads/main")]))
            .expect("gzip");
        let gz = enc.finish().expect("gzip");
        let headers = vec![("Content-Encoding".to_owned(), "gzip".to_owned())];
        let hit = assess_push_in(&enabled(), "POST", PATH, &headers, &gz, None)
            .await
            .expect("escalate");
        assert!(hit.description.contains("deletion"));
    }

    #[tokio::test]
    async fn guard_is_inert_when_disabled_or_not_a_push() {
        let zero = "0".repeat(40);
        let a = "1".repeat(40);
        let del = push_body(&[(&a, &zero, "refs/heads/main")]);
        assert_eq!(
            assess_push_in(&GitGuardConfig::default(), "POST", PATH, &[], &del, None).await,
            None
        );
        assert_eq!(
            assess_push_in(&enabled(), "POST", "/repo/git-upload-pack", &[], &del, None).await,
            None
        );
    }
}
