//! Differential tests against the real `git` (run with `cargo test -- --ignored`).
//!
//! 1. Commit parents: random commit objects (odd headers, extra/late parent lines, gpgsig,
//!    CRLF, missing LF, truncation) are written with `git hash-object -t commit --literally`;
//!    Hyperion's [`parse_commit_parents`] must agree with `git rev-list --parents -n1`
//!    whenever Hyperion accepts the object.
//! 2. Push commands: random receive-pack requests (plain and signed `push-cert`, odd
//!    framing) are fed to `git receive-pack --stateless-rpc` with a `pre-receive` hook that
//!    records the commands Git would execute and then declines. Whenever Git hands commands to
//!    the hook, Hyperion's [`parse_receive_pack_commands`] must either fail (closed) or return
//!    exactly those commands.

mod diff_support;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use diff_support::{Tally, cases, have, rng, skip};
use hyperion_core::git_push::{parse_commit_parents, parse_receive_pack_commands};
use rand::Rng;
use rand::rngs::StdRng;
use rand::seq::SliceRandom;

struct Repo {
    _dir: tempfile::TempDir,
    git_dir: PathBuf,
    home: PathBuf,
}

impl Repo {
    fn new(object_format: &str) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().to_path_buf();
        let git_dir = dir.path().join("srv.git");
        let repo = Self {
            _dir: dir,
            git_dir,
            home,
        };
        let out = repo
            .git_in(&repo.home)
            .args(["init", "-q", "--bare"])
            .arg(format!("--object-format={object_format}"))
            .arg(&repo.git_dir)
            .output()
            .expect("git init");
        assert!(out.status.success(), "{out:?}");
        repo
    }

    fn git_in(&self, cwd: &Path) -> Command {
        let mut c = Command::new("git");
        c.current_dir(cwd)
            .env("HOME", &self.home)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .env("GIT_AUTHOR_NAME", "a")
            .env("GIT_AUTHOR_EMAIL", "a@example.com")
            .env("GIT_COMMITTER_NAME", "a")
            .env("GIT_COMMITTER_EMAIL", "a@example.com")
            .env("GIT_AUTHOR_DATE", "1700000000 +0000")
            .env("GIT_COMMITTER_DATE", "1700000000 +0000");
        c
    }

    fn git(&self) -> Command {
        let mut c = self.git_in(&self.git_dir);
        c.env("GIT_DIR", &self.git_dir);
        c
    }

    fn run(&self, args: &[&str], stdin: &[u8]) -> Option<String> {
        let mut child = self
            .git()
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn git");
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(stdin)
            .expect("write stdin");
        let out = child.wait_with_output().expect("git output");
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
    }

    fn empty_tree(&self) -> String {
        self.run(&["hash-object", "-t", "tree", "-w", "--stdin"], b"")
            .expect("empty tree")
            .trim()
            .to_owned()
    }

    fn commit(&self, tree: &str, msg: &str) -> String {
        self.run(&["commit-tree", tree], msg.as_bytes())
            .expect("commit-tree")
            .trim()
            .to_owned()
    }
}

fn pick<'a, T>(rng: &mut StdRng, items: &'a [T]) -> &'a T {
    items.choose(rng).expect("non-empty")
}

/// A random commit body built from real object ids, with header-level quirks.
fn random_commit(rng: &mut StdRng, tree: &str, parents: &[String]) -> Vec<u8> {
    let nl = |rng: &mut StdRng| -> &'static str {
        match rng.gen_range(0..20) {
            0 => "\r\n",
            1 => "",
            2 => " \n",
            _ => "\n",
        }
    };
    let oid_variant = |rng: &mut StdRng, oid: &str| -> String {
        match rng.gen_range(0..12) {
            0 => oid.to_ascii_uppercase(),
            1 => oid[..oid.len() - 1].to_owned(),
            2 => format!("{oid}0"),
            3 => format!(" {oid}"),
            _ => oid.to_owned(),
        }
    };
    let gpgsig = "gpgsig -----BEGIN PGP SIGNATURE-----\n \n iQEz\n -----END PGP SIGNATURE-----\n";
    let mut lines: Vec<String> = Vec::new();
    match rng.gen_range(0..15) {
        0 => {}
        1 => lines.push(format!("tree {}{}", oid_variant(rng, tree), nl(rng))),
        2 => lines.push(format!("Tree {tree}\n")),
        _ => lines.push(format!("tree {tree}\n")),
    }
    if rng.gen_bool(0.05) {
        lines.push(format!("tree {tree}\n"));
    }
    if rng.gen_bool(0.1) {
        lines.push(gpgsig.to_owned());
    }
    let n = rng.gen_range(0..=3);
    for i in 0..n {
        let p = pick(rng, parents).clone();
        lines.push(format!("parent {}{}", oid_variant(rng, &p), nl(rng)));
        if i + 1 < n && rng.gen_bool(0.1) {
            lines
                .push(pick(rng, &["author a <a@b> 0 +0000\n", "encoding x\n", gpgsig]).to_string());
        }
    }
    if rng.gen_bool(0.1) {
        lines.push(format!("parentx {}\n", pick(rng, parents)));
    }
    lines.push("author a <a@example.com> 1700000000 +0000\n".to_owned());
    if rng.gen_bool(0.15) {
        lines.push(format!("parent {}\n", pick(rng, parents)));
    }
    lines.push("committer a <a@example.com> 1700000000 +0000\n".to_owned());
    if rng.gen_bool(0.1) {
        lines.push(gpgsig.to_owned());
    }
    match rng.gen_range(0..6) {
        0 => {}
        1 => lines.push("\n".to_owned()),
        2 => lines.push("\nmsg".to_owned()),
        _ => lines.push("\nmsg\n".to_owned()),
    }
    let mut body = lines.concat().into_bytes();
    if rng.gen_bool(0.08) && !body.is_empty() {
        let cut = rng.gen_range(0..body.len());
        body.truncate(cut);
    }
    body
}

fn commit_parents_agree_with_git(object_format: &str, width: usize) {
    let name = format!("git-commit-parents-{object_format}");
    if !have("git") {
        return skip(&name, "git not found");
    }
    let mut rng = rng(&name);
    let repo = Repo::new(object_format);
    let tree = repo.empty_tree();
    assert_eq!(tree.len(), width);
    let root = repo.commit(&tree, "root\n");
    let mut parents = vec![root.clone()];
    for i in 0..4 {
        let p = repo
            .run(
                &["commit-tree", &tree, "-p", &root],
                format!("c{i}\n").as_bytes(),
            )
            .expect("commit-tree")
            .trim()
            .to_owned();
        parents.push(p);
    }
    let mut tally = Tally::default();
    for case in 0..cases() {
        let body = random_commit(&mut rng, &tree, &parents);
        let Some(oid) = repo.run(
            &[
                "hash-object",
                "-t",
                "commit",
                "--literally",
                "-w",
                "--stdin",
            ],
            &body,
        ) else {
            continue;
        };
        let oid = oid.trim().to_owned();
        let git = repo
            .run(&["rev-list", "--parents", "-n1", &oid], b"")
            .map(|line| {
                let mut ids: Vec<String> = line.split_whitespace().map(str::to_owned).collect();
                assert_eq!(ids.first(), Some(&oid));
                ids.remove(0);
                ids
            });
        let ours = parse_commit_parents(&body, width);
        let shown = String::from_utf8_lossy(&body);
        match (&ours, &git) {
            (Some(h), Some(g)) => {
                assert_eq!(h, g, "case {case}: parents differ for {shown:?}");
                tally.agree += 1;
            }
            (Some(h), None) => panic!(
                "case {case}: Hyperion read parents {h:?} from a commit Git rejects: {shown:?}"
            ),
            (None, Some(_)) => tally.stricter += 1,
            (None, None) => tally.both_reject += 1,
        }
    }
    tally.report(&name);
    assert!(tally.agree > 0, "no accepted commits were generated");
}

#[test]
#[ignore = "differential: needs the real git (cargo test -- --ignored)"]
fn commit_parents_match_git_sha1() {
    commit_parents_agree_with_git("sha1", 40);
}

#[test]
#[ignore = "differential: needs the real git (cargo test -- --ignored)"]
fn commit_parents_match_git_sha256() {
    commit_parents_agree_with_git("sha256", 64);
}

// ------------------------------------------------------------------------------------------
// receive-pack commands
// ------------------------------------------------------------------------------------------

fn pkt(payload: &[u8]) -> Vec<u8> {
    let mut out = format!("{:04x}", payload.len() + 4).into_bytes();
    out.extend_from_slice(payload);
    out
}

fn empty_pack() -> Vec<u8> {
    use sha1::Digest as _;
    let mut pack = b"PACK".to_vec();
    pack.extend_from_slice(&2u32.to_be_bytes());
    pack.extend_from_slice(&0u32.to_be_bytes());
    let digest = sha1::Sha1::digest(&pack);
    pack.extend_from_slice(&digest);
    pack
}

const REFS: &[&str] = &[
    "refs/heads/main",
    "refs/heads/dev",
    "refs/tags/v1",
    "refs/heads/feature/x",
];
const BAD_REFS: &[&str] = &[
    "refs/heads/a..b",
    "refs/heads/x.lock",
    "refs/heads/@{x}",
    "HEAD",
    "refs/heads/sp ace",
    "refs/heads/",
];

fn random_command(rng: &mut StdRng, zero: &str, oids: &[String]) -> String {
    let oid = |rng: &mut StdRng| -> String {
        match rng.gen_range(0..10) {
            0 => zero.to_owned(),
            1 => pick(rng, oids).to_ascii_uppercase(),
            _ => pick(rng, oids).clone(),
        }
    };
    let old = oid(rng);
    let new = oid(rng);
    let sep = if rng.gen_bool(0.05) { "  " } else { " " };
    let refname = if rng.gen_bool(0.85) {
        pick(rng, REFS)
    } else {
        pick(rng, BAD_REFS)
    };
    format!("{old}{sep}{new} {refname}")
}

fn line_end(rng: &mut StdRng) -> &'static str {
    match rng.gen_range(0..16) {
        0 => "",
        1 => "\r\n",
        2 => "\n\n",
        _ => "\n",
    }
}

/// A random receive-pack request body and whether it carries a pack.
fn random_push(rng: &mut StdRng, zero: &str, oids: &[String]) -> Vec<u8> {
    let caps = *pick(
        rng,
        &[
            "report-status",
            "report-status side-band-64k",
            "report-status atomic",
        ],
    );
    let n = rng.gen_range(1..=3);
    let mut body = Vec::new();
    if rng.gen_bool(0.5) {
        // Signed push: commands inside a certificate, split into packets at random points.
        let mut text = String::from("certificate version 0.1\n");
        text.push_str("pusher a <a@example.com> 1700000000 +0000\n");
        if rng.gen_bool(0.9) {
            text.push('\n');
        }
        for _ in 0..n {
            text.push_str(&random_command(rng, zero, oids));
            text.push_str(line_end(rng));
        }
        if rng.gen_bool(0.1) {
            text.push_str(&random_command(rng, zero, oids));
            text.push('\n');
            text.push_str("-----BEGIN PGP SIGNATURE-----\n");
        }
        text.push_str("-----BEGIN PGP SIGNATURE-----\nx\n-----END PGP SIGNATURE-----\n");
        if rng.gen_bool(0.1) {
            text.push_str(&random_command(rng, zero, oids));
            text.push('\n');
        }
        body.extend(pkt(format!("push-cert\0{caps}\n").as_bytes()));
        let bytes = text.into_bytes();
        let mut at = 0;
        while at < bytes.len() {
            let len = if rng.gen_bool(0.7) {
                bytes[at..]
                    .iter()
                    .position(|&b| b == b'\n')
                    .map_or(bytes.len() - at, |p| p + 1)
            } else {
                rng.gen_range(1..=bytes.len() - at)
            };
            body.extend(pkt(&bytes[at..at + len]));
            at += len;
        }
        let end: &[u8] = match rng.gen_range(0..12) {
            0 => b"push-cert-end",
            1 => b"push-cert-end\r\n",
            _ => b"push-cert-end\n",
        };
        body.extend(pkt(end));
    } else {
        for i in 0..n {
            let mut line = random_command(rng, zero, oids);
            if i == 0 {
                line.push('\0');
                line.push_str(caps);
            }
            line.push_str(line_end(rng));
            body.extend(pkt(line.as_bytes()));
        }
    }
    if rng.gen_bool(0.95) {
        body.extend_from_slice(b"0000");
    }
    body.extend(empty_pack());
    body
}

/// Commands git hands to `pre-receive`, or `None` when the hook did not run.
fn git_receive_pack(repo: &Repo, hook_out: &Path, body: &[u8]) -> Option<Vec<String>> {
    let _ = std::fs::remove_file(hook_out);
    let mut child = repo
        .git_in(&repo.home)
        .args(["receive-pack", "--stateless-rpc"])
        .arg(&repo.git_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn receive-pack");
    // receive-pack may stop reading early; a broken pipe is fine.
    let _ = child.stdin.take().expect("stdin").write_all(body);
    let _ = child.wait();
    let text = std::fs::read_to_string(hook_out).ok()?;
    Some(text.lines().map(str::to_owned).collect())
}

#[test]
#[ignore = "differential: needs the real git (cargo test -- --ignored)"]
fn receive_pack_commands_match_git() {
    let name = "git-receive-pack";
    if !have("git") {
        return skip(name, "git not found");
    }
    let mut rng = rng(name);
    let repo = Repo::new("sha1");
    let tree = repo.empty_tree();
    let oids: Vec<String> = (0..3)
        .map(|i| repo.commit(&tree, &format!("c{i}\n")))
        .collect();
    let zero = "0".repeat(40);
    let hooks = repo.home.join("hooks");
    std::fs::create_dir_all(&hooks).expect("hooks dir");
    let hook_out = repo.home.join("pre-receive.out");
    let hook = hooks.join("pre-receive");
    std::fs::write(
        &hook,
        format!("#!/bin/sh\ncat > '{}'\nexit 1\n", hook_out.display()),
    )
    .expect("hook");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }
    for (k, v) in [
        ("core.hooksPath", hooks.display().to_string()),
        ("receive.certNonceSeed", "hyperion-diff".to_owned()),
        ("receive.advertisePushOptions", "false".to_owned()),
    ] {
        assert!(repo.run(&["config", k, &v], b"").is_some());
    }
    let mut tally = Tally::default();
    for case in 0..cases() {
        let body = random_push(&mut rng, &zero, &oids);
        let git = git_receive_pack(&repo, &hook_out, &body);
        let ours = parse_receive_pack_commands(&body);
        let shown = String::from_utf8_lossy(&body);
        match (&ours, &git) {
            (Ok(updates), Some(g)) => {
                let h: Vec<String> = updates
                    .iter()
                    .map(|u| format!("{} {} {}", u.old, u.new, u.refname))
                    .collect();
                assert_eq!(&h, g, "case {case}: commands differ for {shown:?}");
                tally.agree += 1;
            }
            (Ok(updates), None) => {
                // Git refused before running hooks: nothing is updated, so accepting is safe.
                let _ = updates;
                tally.both_reject += 1;
            }
            (Err(e), Some(g)) => {
                if std::env::var_os("HYP_DIFF_VERBOSE").is_some() {
                    eprintln!("stricter ({e}): git ran {g:?} for {shown:?}");
                }
                tally.stricter += 1;
            }
            (Err(_), None) => tally.both_reject += 1,
        }
    }
    tally.report(name);
    assert!(
        tally.agree > 0,
        "no request reached the hook in both parsers"
    );
}
