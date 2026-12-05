//! Force-push guard for git smart-HTTP pushes (v0.4, `[git_guard]`, on by default).
//!
//! A `POST .../git-receive-pack` body starts with pkt-line ref-update commands followed by the
//! packfile. The guard reads only the command list (decoding at most
//! [`MAX_DECODED_COMMAND_BYTES`] of a compressed body) and flags, for every protected ref:
//! deletions, and updates it cannot *prove* are fast-forwards.
//!
//! Proof never trusts the local repository's own notion of ancestry: the child can write it
//! (commit-graph, replace refs, grafts, forged loose objects, `GIT_*` env). Instead Hyperion
//! reads raw commit objects through a pinned `git cat-file --batch` with an empty environment,
//! recomputes every object id itself (SHA-1 or SHA-256), parses parents from the verified
//! bytes, and walks breadth-first from `new` looking for `old`, within [`MAX_WALK_COMMITS`]
//! commits and [`WALK_TIMEOUT`]. Anything else (missing objects, hash mismatch, caps, a busy
//! checker, no git) counts as unproven, and the push is escalated.

use std::collections::{HashSet, VecDeque};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::OnceLock;
use std::time::Duration;

use hyperion_core::git_push::{
    PushEndpoint, RefUpdate, classify_push_endpoint, parse_receive_pack_commands,
};
use hyperion_core::{GIT_FORCE_PUSH_RULE_ID, GitGuardConfig};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::sync::Semaphore;

/// Upper bound on decompressed bytes read to find the command list.
pub const MAX_DECODED_COMMAND_BYTES: u64 = 1024 * 1024;
/// Upper bound on commits visited per ancestry proof.
pub const MAX_WALK_COMMITS: usize = 10_000;
/// Upper bound on wall time per ancestry proof.
pub const WALK_TIMEOUT: Duration = Duration::from_secs(5);
/// Upper bound on concurrent ancestry proofs across all requests.
pub const MAX_CONCURRENT_ANCESTRY_CHECKS: usize = 4;
/// Upper bound on ancestry proofs per push; beyond it updates count as unproven.
const MAX_ANCESTRY_CHECKS: usize = 16;
/// Commit objects are small; anything larger is not walked.
const MAX_COMMIT_OBJECT_BYTES: usize = 1024 * 1024;
const MAX_LISTED_REFS: usize = 4;

static ANCESTRY_SLOTS: Semaphore = Semaphore::const_new(MAX_CONCURRENT_ANCESTRY_CHECKS);
static PINNED_GIT: OnceLock<Option<PathBuf>> = OnceLock::new();

/// Resolves `git` from the daemon's own `PATH` (captured on first call, which `hyp run` makes
/// before spawning the child) and pins it for the process. Only a *trusted* executable is
/// pinned (see [`is_trusted_path`]); with none, every ancestry proof is unproven and protected
/// updates freeze.
pub fn pin_git_binary() -> Option<&'static Path> {
    PINNED_GIT
        .get_or_init(|| {
            let path = std::env::var_os("PATH")?;
            resolve_trusted_git(&path, current_uid()?)
        })
        .as_deref()
}

/// The first `git` on `path_var` whose canonical path is trusted for `uid` and which is at
/// least [`MIN_GIT_VERSION`]. A root daemon never pins: nothing is out of its own reach, so
/// ancestry stays unproven.
fn resolve_trusted_git(path_var: &std::ffi::OsStr, uid: u32) -> Option<PathBuf> {
    if uid == 0 {
        return None;
    }
    first_git_on_path(path_var, |git| {
        is_trusted_path(git, uid) && git_version(git).is_some_and(|v| v >= MIN_GIT_VERSION)
    })
}

/// The first canonical `git` on `path_var` that `acceptable` passes; later entries are
/// still considered when an earlier one is rejected.
fn first_git_on_path(
    path_var: &std::ffi::OsStr,
    acceptable: impl Fn(&Path) -> bool,
) -> Option<PathBuf> {
    std::env::split_paths(path_var)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join("git"))
        .filter(|candidate| candidate.is_file())
        .filter_map(|candidate| candidate.canonicalize().ok())
        .find(|canonical| acceptable(canonical))
}

/// Oldest git trusted to honour the verifier's hardening (2.44.0 ignores `GIT_NO_LAZY_FETCH`).
const MIN_GIT_VERSION: (u32, u32, u32) = (2, 44, 1);
const GIT_VERSION_TIMEOUT: Duration = Duration::from_secs(2);

/// Runs `git --version` with an empty environment, bounded in time.
fn git_version(git: &Path) -> Option<(u32, u32, u32)> {
    let mut child = std::process::Command::new(git)
        .arg("--version")
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let deadline = std::time::Instant::now() + GIT_VERSION_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => break,
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
    let mut out = String::new();
    child
        .stdout
        .take()?
        .take(256)
        .read_to_string(&mut out)
        .ok()?;
    parse_git_version(&out)
}

/// `git version 2.44.1 (...)` -> `(2, 44, 1)`; the patch level is its leading digits
/// (`2.45.0.windows.1`, `2.46.0-rc1`) and must be present.
fn parse_git_version(out: &str) -> Option<(u32, u32, u32)> {
    let version = out
        .strip_prefix("git version ")?
        .split_whitespace()
        .next()?;
    let mut parts = version.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next()?;
    let digits = patch
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(patch.len());
    let patch = patch.get(..digits)?.parse().ok()?;
    Some((major, minor, patch))
}

/// The daemon's uid, read from a file it just created (no `unsafe`, no libc).
#[cfg(unix)]
fn current_uid() -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    let probe = tempfile::tempfile().ok()?;
    probe.metadata().ok().map(|m| m.uid())
}

#[cfg(not(unix))]
fn current_uid() -> Option<u32> {
    None
}

/// A path is trusted when it and every ancestor directory are neither group- nor
/// world-writable, and each is owned by root or by someone other than `uid` (so the child,
/// running as `uid`, cannot replace any of them).
#[cfg(unix)]
fn is_trusted_path(path: &Path, uid: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    path.ancestors().all(|p| {
        std::fs::metadata(p)
            .is_ok_and(|m| m.mode() & 0o022 == 0 && (m.uid() == 0 || m.uid() != uid))
    })
}

#[cfg(not(unix))]
fn is_trusted_path(_path: &Path, _uid: u32) -> bool {
    false
}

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
    assess_with_slots(cfg, method, path, headers, body, repo_dir, &ANCESTRY_SLOTS).await
}

async fn assess_with_slots(
    cfg: &GitGuardConfig,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
    repo_dir: Option<PathBuf>,
    slots: &Semaphore,
) -> Option<GuardHit> {
    // The receive-pack request content type marks a push whatever the path looks like.
    let push_content_type = method.eq_ignore_ascii_case("POST")
        && headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("content-type")
                && v.trim()
                    .to_ascii_lowercase()
                    .starts_with("application/x-git-receive-pack-request")
        });
    if !cfg.is_enabled() {
        return None;
    }
    match classify_push_endpoint(method, path) {
        // An ambiguously encoded receive-pack path freezes whatever its body says.
        PushEndpoint::Ambiguous => return Some(hit("ambiguous git push endpoint".to_owned())),
        PushEndpoint::NotGit if !push_content_type => return None,
        PushEndpoint::NotGit | PushEndpoint::Push => {}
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
    // Held for every proof in this push; a saturated checker means "unproven".
    let mut permit = None;
    // Non-ASCII ref names are never folded against protected patterns: they freeze.
    for cmd in commands
        .iter()
        .filter(|c| !c.refname.is_ascii() || cfg.is_protected(&c.refname))
    {
        let finding = if !cmd.refname.is_ascii() {
            Some("non-ASCII ref name")
        } else if cmd.is_delete() {
            Some("deletion")
        } else if cmd.is_create() {
            None
        } else {
            checks += 1;
            if permit.is_none() {
                permit = slots.try_acquire().ok();
            }
            let proven = checks <= MAX_ANCESTRY_CHECKS
                && permit.is_some()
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
    drop(permit);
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

/// Returns the (decoded) front of the body that holds the command list. Any decode error
/// (truncation, bad checksum, trailing garbage) is an error even when a prefix decoded; only
/// reaching the [`MAX_DECODED_COMMAND_BYTES`] cap stops decoding early without one.
fn decode_command_prefix(headers: &[(String, String)], body: &[u8]) -> Result<Vec<u8>, String> {
    let encoding = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("content-encoding"))
        .map(|(_, v)| v.trim().to_ascii_lowercase())
        .collect::<Vec<_>>();
    match encoding.as_slice() {
        [] => Ok(body.to_vec()),
        [e] if e == "identity" => Ok(body.to_vec()),
        [e] if e == "gzip" || e == "x-gzip" => {
            let mut decoder = flate2::bufread::GzDecoder::new(body);
            let out = inflate_capped(&mut decoder)?;
            finish_inflate(out, decoder.into_inner())
        }
        [e] if e == "deflate" => {
            let mut decoder = flate2::bufread::ZlibDecoder::new(body);
            let out = inflate_capped(&mut decoder)?;
            finish_inflate(out, decoder.into_inner())
        }
        _ => Err("unsupported content-encoding".to_owned()),
    }
}

fn inflate_capped<R: Read>(decoder: &mut R) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    decoder
        .take(MAX_DECODED_COMMAND_BYTES)
        .read_to_end(&mut out)
        .map_err(|_| "undecodable body".to_owned())?;
    Ok(out)
}

fn finish_inflate(out: Vec<u8>, rest: &[u8]) -> Result<Vec<u8>, String> {
    let capped = u64::try_from(out.len()).unwrap_or(u64::MAX) >= MAX_DECODED_COMMAND_BYTES;
    if !capped && !rest.is_empty() {
        return Err("trailing bytes after compressed body".to_owned());
    }
    Ok(out)
}

/// True only when a hash-verified walk from `new` reaches `old`.
async fn is_fast_forward(repo_dir: &Path, cmd: &RefUpdate) -> bool {
    if cmd.old == cmd.new {
        return true;
    }
    let Some(git) = pin_git_binary() else {
        return false;
    };
    tokio::time::timeout(
        WALK_TIMEOUT,
        walk_for_ancestor(git, repo_dir, &cmd.old, &cmd.new),
    )
    .await
    .unwrap_or(false)
}

/// The verifier process: raw object reads only. No replace refs, commit-graph or fsmonitor,
/// no lazy fetch from a promisor remote, no transport at all, and no credential prompts, so a
/// missing object stays missing (and the update stays unproven).
fn verifier_command(git: &Path, repo_dir: &Path) -> tokio::process::Command {
    let mut command = tokio::process::Command::new(git);
    command
        .arg("--no-replace-objects")
        .args(["-c", "core.commitGraph=false"])
        .args(["-c", "core.useReplaceRefs=false"])
        .args(["-c", "core.fsmonitor=false"])
        .args(["-c", "protocol.allow=never"])
        .args(["cat-file", "--batch"])
        .current_dir(repo_dir)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    for keep in ["PATH", "HOME"] {
        if let Some(value) = std::env::var_os(keep) {
            command.env(keep, value);
        }
    }
    command
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_ALLOW_PROTOCOL", "")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_ASKPASS", "")
        .env("SSH_ASKPASS", "");
    command
}

async fn walk_for_ancestor(git: &Path, repo_dir: &Path, old: &str, new: &str) -> bool {
    let mut command = verifier_command(git, repo_dir);
    let Ok(mut child) = command.spawn() else {
        return false;
    };
    let (Some(mut stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
        return false;
    };
    let mut stdout = BufReader::new(stdout);
    let mut queue = VecDeque::from([new.to_owned()]);
    let mut seen: HashSet<String> = HashSet::from([new.to_owned()]);
    let mut visited = 0usize;
    while let Some(oid) = queue.pop_front() {
        visited += 1;
        if visited > MAX_WALK_COMMITS {
            return false;
        }
        let Some(parents) = read_verified_commit(&mut stdin, &mut stdout, &oid).await else {
            return false;
        };
        for parent in parents {
            if parent == old {
                return true;
            }
            if seen.len() < MAX_WALK_COMMITS && seen.insert(parent.clone()) {
                queue.push_back(parent);
            }
        }
    }
    false
}

/// Fetches one commit through `cat-file --batch`, verifies that its content hashes to `oid`,
/// and returns its parents. `None` for a missing, oversized, non-commit or forged object.
async fn read_verified_commit<W, R>(stdin: &mut W, stdout: &mut R, oid: &str) -> Option<Vec<String>>
where
    W: tokio::io::AsyncWrite + Unpin,
    R: tokio::io::AsyncBufRead + Unpin,
{
    stdin.write_all(format!("{oid}\n").as_bytes()).await.ok()?;
    stdin.flush().await.ok()?;
    let mut header = String::new();
    (&mut *stdout).take(256).read_line(&mut header).await.ok()?;
    let mut fields = header.trim_end().split(' ');
    let (Some(got), Some(kind), Some(size), None) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return None;
    };
    let size: usize = size.parse().ok()?;
    if got != oid || kind != "commit" || size > MAX_COMMIT_OBJECT_BYTES {
        return None;
    }
    let mut body = vec![0u8; size + 1];
    stdout.read_exact(&mut body).await.ok()?;
    if body.pop() != Some(b'\n') {
        return None;
    }
    if object_id(oid.len(), &body)? != oid {
        return None;
    }
    commit_parents(&body, oid.len())
}

/// Recomputes a commit's object id: hash of `commit <len>\0<body>`.
fn object_id(oid_len: usize, body: &[u8]) -> Option<String> {
    let header = format!("commit {}\0", body.len());
    let digest: Vec<u8> = match oid_len {
        40 => {
            let mut h = Sha1::new();
            h.update(header.as_bytes());
            h.update(body);
            h.finalize().to_vec()
        }
        64 => {
            let mut h = Sha256::new();
            h.update(header.as_bytes());
            h.update(body);
            h.finalize().to_vec()
        }
        _ => return None,
    };
    Some(digest.iter().map(|b| format!("{b:02x}")).collect())
}

/// Parents from a verified commit body, read the way Git does: the first line must be
/// `tree <oid>`, and parents are only the contiguous `parent <oid>` lines right after it
/// (parsing stops at the first other line). Object ids must be lowercase hex of the repo's
/// width (40 for SHA-1, 64 for SHA-256).
fn commit_parents(body: &[u8], oid_len: usize) -> Option<Vec<String>> {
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
    use std::io::Write;

    const PATH: &str = "/org/repo.git/git-receive-pack";

    fn enabled() -> GitGuardConfig {
        GitGuardConfig {
            enabled: Some(true),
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
        let off = GitGuardConfig {
            enabled: Some(false),
            ..GitGuardConfig::default()
        };
        assert_eq!(
            assess_push_in(&off, "POST", PATH, &[], &del, None).await,
            None
        );
        // On by default.
        assert!(
            assess_push_in(&GitGuardConfig::default(), "POST", PATH, &[], &del, None)
                .await
                .is_some()
        );
        assert_eq!(
            assess_push_in(&enabled(), "POST", "/repo/git-upload-pack", &[], &del, None).await,
            None
        );
    }

    /// Writes `content` as the loose object stored under `oid`, replacing the real one.
    fn forge_loose_object(repo: &Path, oid: &str, content: &[u8]) {
        let path = repo.join(".git/objects").join(&oid[..2]).join(&oid[2..]);
        assert!(path.exists(), "object must be loose");
        std::fs::remove_file(&path).expect("remove");
        let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
        enc.write_all(format!("commit {}\0", content.len()).as_bytes())
            .expect("zlib");
        enc.write_all(content).expect("zlib");
        std::fs::write(&path, enc.finish().expect("zlib")).expect("write");
    }

    #[tokio::test]
    async fn forged_parent_that_fools_merge_base_still_escalates() {
        let (dir, _base, ff, diverged) = repo();
        let p = dir.path();
        // Replace `diverged` with a commit claiming `ff` as its parent. Its real hash differs,
        // but git stores and returns it under the old name without checking.
        let tree = git(p, &["rev-parse", &format!("{diverged}^{{tree}}")]);
        let forged = format!(
            "tree {tree}\nparent {ff}\nauthor t <t@example.invalid> 0 +0000\ncommitter t <t@example.invalid> 0 +0000\n\nforged\n"
        );
        forge_loose_object(p, &diverged, forged.as_bytes());
        let fooled = std::process::Command::new("git")
            .args(["merge-base", "--is-ancestor", &ff, &diverged])
            .current_dir(p)
            .status()
            .expect("git");
        assert!(
            fooled.success(),
            "plain merge-base is fooled by the forged parent"
        );

        let forced = push_body(&[(&ff, &diverged, "refs/heads/main")]);
        assert!(
            assess_push_in(
                &enabled(),
                "POST",
                PATH,
                &[],
                &forced,
                Some(p.to_path_buf())
            )
            .await
            .is_some(),
            "hash-verified walk rejects the forged object"
        );
    }

    #[tokio::test]
    async fn replace_refs_and_commit_graph_are_ignored() {
        let (dir, _base, ff, diverged) = repo();
        let p = dir.path();
        // A replace ref making `diverged` look like a child of `ff`, plus a commit-graph.
        let tree = git(p, &["rev-parse", &format!("{diverged}^{{tree}}")]);
        let fake = git(p, &["commit-tree", &tree, "-p", &ff, "-m", "fake"]);
        git(p, &["replace", &diverged, &fake]);
        git(p, &["commit-graph", "write", "--reachable"]);
        let forced = push_body(&[(&ff, &diverged, "refs/heads/main")]);
        assert!(
            assess_push_in(
                &enabled(),
                "POST",
                PATH,
                &[],
                &forced,
                Some(p.to_path_buf())
            )
            .await
            .is_some()
        );
    }

    #[tokio::test]
    async fn saturated_checker_means_unproven() {
        let (dir, base, ff, _) = repo();
        let ok = push_body(&[(&base, &ff, "refs/heads/main")]);
        let none = Semaphore::new(0);
        assert!(
            assess_with_slots(
                &enabled(),
                "POST",
                PATH,
                &[],
                &ok,
                Some(dir.path().to_path_buf()),
                &none
            )
            .await
            .is_some()
        );
    }

    #[tokio::test]
    async fn any_decode_error_escalates_even_after_a_good_prefix() {
        let a = "1".repeat(40);
        let b = "2".repeat(40);
        // An unprotected ref, so only a decode failure could escalate.
        let body = push_body(&[(&a, &b, "refs/heads/feature")]);
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        enc.write_all(&body).expect("gzip");
        let gz = enc.finish().expect("gzip");
        let headers = vec![("Content-Encoding".to_owned(), "gzip".to_owned())];
        assert_eq!(
            assess_push_in(&enabled(), "POST", PATH, &headers, &gz, None).await,
            None
        );
        let truncated = &gz[..gz.len() - 4];
        let mut trailing = gz.clone();
        trailing.extend_from_slice(b"junk");
        let mut bad_crc = gz.clone();
        let n = bad_crc.len();
        bad_crc[n - 8] ^= 0xff;
        for broken in [truncated.to_vec(), trailing, bad_crc] {
            assert!(
                assess_push_in(&enabled(), "POST", PATH, &headers, &broken, None)
                    .await
                    .is_some()
            );
        }
    }

    #[test]
    fn object_ids_are_recomputed_for_sha1_and_sha256() {
        // sha1("commit 0\0")
        assert_eq!(
            object_id(40, b"").as_deref(),
            Some("dcf5b16e76cce7425d0beaef62d79a7d10fce1f5")
        );
        assert_eq!(object_id(64, b"x").map(|s| s.len()), Some(64));
        assert_eq!(object_id(41, b"x"), None);
    }

    #[test]
    fn only_the_contiguous_parent_block_after_tree_counts() {
        let t = "a".repeat(40);
        let p1 = "b".repeat(40);
        let p2 = "c".repeat(40);
        let ok = format!("tree {t}\nparent {p1}\nparent {p2}\nauthor x\n\nmsg\n");
        assert_eq!(
            commit_parents(ok.as_bytes(), 40),
            Some(vec![p1.clone(), p2.clone()])
        );
        // A `parent` line after another header is not a parent to Git.
        let late = format!("tree {t}\nauthor x\nparent {p1}\n\nmsg\n");
        assert_eq!(commit_parents(late.as_bytes(), 40), Some(vec![]));
        // `tree` must come first, with an oid of the repository's width.
        let no_tree = format!("parent {p1}\ntree {t}\n\n");
        assert_eq!(commit_parents(no_tree.as_bytes(), 40), None);
        assert_eq!(commit_parents(ok.as_bytes(), 64), None);
        let short = format!("tree {t}\nparent {}\n\n", "b".repeat(39));
        assert_eq!(commit_parents(short.as_bytes(), 40), None);
    }

    #[test]
    fn pinning_skips_rejected_gits_and_keeps_looking() {
        let first = tempfile::tempdir().expect("tempdir");
        let second = tempfile::tempdir().expect("tempdir");
        for dir in [&first, &second] {
            std::fs::write(dir.path().join("git"), b"").expect("write");
        }
        let path = std::env::join_paths([first.path(), second.path()]).expect("join");
        let wanted = second.path().join("git").canonicalize().expect("canonical");
        // The first git fails (untrusted or too old); the second, passing both, is pinned.
        assert_eq!(
            first_git_on_path(&path, |git| git == wanted),
            Some(wanted.clone())
        );
        assert_eq!(first_git_on_path(&path, |_| false), None);
    }

    #[test]
    fn a_root_daemon_never_pins_git() {
        let path = std::env::var_os("PATH").unwrap_or_default();
        assert_eq!(resolve_trusted_git(&path, 0), None);
    }

    #[test]
    fn git_older_than_2_44_1_is_not_trusted() {
        assert_eq!(parse_git_version("git version 2.56.0\n"), Some((2, 56, 0)));
        assert_eq!(
            parse_git_version("git version 2.44.1 (Apple Git-150)\n"),
            Some((2, 44, 1))
        );
        assert_eq!(
            parse_git_version("git version 2.45.0.windows.1\n"),
            Some((2, 45, 0))
        );
        for old in ["git version 2.43.9\n", "git version 2.44.0\n"] {
            assert!(
                parse_git_version(old).is_some_and(|v| v < MIN_GIT_VERSION),
                "{old}"
            );
        }
        assert!(parse_git_version("git version 2.44.1\n").is_some_and(|v| v >= MIN_GIT_VERSION));
        assert_eq!(parse_git_version("git version 2.44\n"), None);
        assert_eq!(parse_git_version("hub version 2.50"), None);
        assert_eq!(parse_git_version("git version x.y"), None);
        assert_eq!(git_version(Path::new("/nonexistent/git")), None);
    }

    #[test]
    fn parent_lines_must_be_terminated_and_followed_by_more_bytes() {
        let t = "a".repeat(40);
        let p = "b".repeat(40);
        for cut in [
            format!("tree {t}\nparent {p}"),
            format!("tree {t}\nparent {p}\n"),
            format!("tree {t}"),
            format!("tree {t}\n"),
        ] {
            assert_eq!(commit_parents(cut.as_bytes(), 40), None, "{cut:?}");
        }
        let ok = format!("tree {t}\nparent {p}\n\n");
        assert_eq!(commit_parents(ok.as_bytes(), 40), Some(vec![p]));
    }

    #[cfg(unix)]
    #[test]
    fn git_owned_by_the_current_user_is_never_pinned() {
        use std::os::unix::fs::PermissionsExt;
        let Some(uid) = current_uid() else { return };
        if uid == 0 {
            return; // root owns everything; the ownership rule cannot be exercised.
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let planted = dir.path().join("git");
        std::fs::write(&planted, b"#!/bin/sh\nexit 0\n").expect("write");
        std::fs::set_permissions(&planted, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let canonical = planted.canonicalize().expect("canonical");
        assert!(!is_trusted_path(&canonical, uid));
        let path_var = std::env::join_paths([dir.path()]).expect("join");
        assert_eq!(resolve_trusted_git(&path_var, uid), None);
        // A world-writable ancestor is untrusted even when root-owned files sit below it.
        assert!(!is_trusted_path(Path::new("/tmp"), u32::MAX));
    }

    #[test]
    fn verifier_never_fetches_or_prompts() {
        let cmd = verifier_command(Path::new("/usr/bin/git"), Path::new("/"));
        let std_cmd = cmd.as_std();
        let args: Vec<_> = std_cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(args.windows(2).any(|w| w == ["-c", "protocol.allow=never"]));
        let envs: Vec<(String, Option<String>)> = std_cmd
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|v| v.to_string_lossy().into_owned()),
                )
            })
            .collect();
        for (key, value) in [
            ("GIT_NO_LAZY_FETCH", "1"),
            ("GIT_ALLOW_PROTOCOL", ""),
            ("GIT_TERMINAL_PROMPT", "0"),
            ("GIT_ASKPASS", ""),
            ("SSH_ASKPASS", ""),
        ] {
            assert!(
                envs.contains(&(key.to_owned(), Some(value.to_owned()))),
                "{key}"
            );
        }
    }

    #[tokio::test]
    async fn non_ascii_ref_names_freeze_even_when_created() {
        let zero = "0".repeat(40);
        let a = "1".repeat(40);
        let body = push_body(&[(&zero, &a, "refs/heads/ma\u{0130}n")]);
        let hit = assess_push_in(&enabled(), "POST", PATH, &[], &body, None)
            .await
            .expect("freeze");
        assert!(hit.description.contains("non-ASCII"));
    }

    #[tokio::test]
    async fn receive_pack_content_type_is_guarded_whatever_the_path() {
        let zero = "0".repeat(40);
        let a = "1".repeat(40);
        let del = push_body(&[(&a, &zero, "refs/heads/main")]);
        let headers = vec![(
            "Content-Type".to_owned(),
            "application/x-git-receive-pack-request".to_owned(),
        )];
        assert!(
            assess_push_in(&enabled(), "POST", "/weird/endpoint", &headers, &del, None)
                .await
                .is_some()
        );
    }

    #[tokio::test]
    async fn ambiguous_endpoint_freezes_without_relying_on_the_body() {
        let zero = "0".repeat(40);
        let a = "1".repeat(40);
        // A harmless-looking body (a create of an unprotected ref) does not clear it.
        let create = push_body(&[(&zero, &a, "refs/heads/feature")]);
        let hit = assess_push_in(
            &enabled(),
            "POST",
            "/r/git-%2572eceive-pack",
            &[],
            &create,
            None,
        )
        .await
        .expect("ambiguous endpoint freezes");
        assert!(hit.description.contains("ambiguous"));
        assert!(
            assess_push_in(
                &enabled(),
                "POST",
                "/api/package%2Fmetadata",
                &[],
                b"{}",
                None
            )
            .await
            .is_none()
        );
    }
}
