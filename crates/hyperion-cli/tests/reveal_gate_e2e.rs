//! Commands that reveal real vault values need a confirmation on the controlling terminal.

#![cfg(unix)]

mod support;

use std::fs;
use std::path::Path;
use std::process::{Command, Output, Stdio};

const SECRET: &str = "sk_live_reveal_gate_canary_123";
const GHOSTED: &str = "PORT=HYP_GHOST_PORT\nSTRIPE_API_KEY=HYP_GHOST_STRIPE_API_KEY\n";
const NO_TTY_CHILD: &str = "HYP_TEST_REVEAL_NO_TTY_CHILD";

/// `env -i`: no `HYPERION_ACTIVE` or any other session marker survives.
fn stripped_cmd(root: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyperion"));
    cmd.args(args)
        .current_dir(root)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", root)
        .env("HYPERION_HOME", root.join("hyp-home"))
        .env("HYPERION_NO_KEYRING", "1")
        .env("HYPERION_NO_POPUP", "1");
    cmd
}

fn ghosted_project() -> tempfile::TempDir {
    let root = tempfile::tempdir().expect("project");
    fs::write(
        root.path().join(".env"),
        format!("PORT=3000\nSTRIPE_API_KEY={SECRET}\n"),
    )
    .expect("write .env");
    let out = stripped_cmd(root.path(), &["env", "ghost", ".env", "--all"])
        .output()
        .expect("env ghost");
    assert!(out.status.success());
    assert_eq!(read_env(root.path()), GHOSTED);
    root
}

fn read_env(root: &Path) -> String {
    fs::read_to_string(root.join(".env")).expect("read .env")
}

fn assert_refused(root: &Path, out: &Output, expected: &str) {
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stdout}\n{stderr}");
    assert!(stderr.contains(expected), "{stderr}");
    assert!(!stdout.contains(SECRET) && !stderr.contains(SECRET));
    assert_eq!(read_env(root), GHOSTED);
    assert!(!root.join("out.hyp-lease").exists());
}

/// Every reveal command, with a self-chosen recipient and signing key for `env share`.
fn reveal_commands(root: &Path) -> Vec<Command> {
    let keygen = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(root.join("id"))
        .status()
        .expect("ssh-keygen");
    assert!(keygen.success());
    [
        &["env", "unghost", ".env", "--allow-secret", "STRIPE_API_KEY"][..],
        &["secret", "export", "STRIPE_API_KEY"],
        &[
            "env",
            "share",
            "./id.pub",
            "--identity",
            "id",
            "--keys",
            "STRIPE_API_KEY",
            "--out",
            "out.hyp-lease",
        ],
    ]
    .iter()
    .map(|args| stripped_cmd(root, args))
    .collect()
}

#[test]
fn no_controlling_terminal_refuses_even_with_markers_stripped() {
    // Re-run this test in a child that leaves its session, so the commands below have no
    // controlling terminal even when `cargo test` was started from one.
    if std::env::var_os(NO_TTY_CHILD).is_none() {
        let out = Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--exact",
                "no_controlling_terminal_refuses_even_with_markers_stripped",
                "--nocapture",
            ])
            .env(NO_TTY_CHILD, "1")
            .output()
            .expect("run detached test");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stdout}\n{stderr}");
        assert!(stdout.contains("1 passed"), "test did not run: {stdout}");
        return;
    }
    rustix::process::setsid().expect("leave the controlling terminal");

    let root = ghosted_project();
    for mut cmd in reveal_commands(root.path()) {
        // A piped answer is never read.
        let answer = root.path().join("answer");
        fs::write(&answer, "reveal\n").expect("write answer");
        let out = cmd
            .stdin(Stdio::from(fs::File::open(&answer).expect("open answer")))
            .output()
            .expect("run reveal command");
        assert_refused(root.path(), &out, "interactive controlling terminal");
    }

    // Non-secret config still restores without a terminal.
    let out = stripped_cmd(root.path(), &["env", "unghost", ".env", "--config"])
        .stdin(Stdio::null())
        .output()
        .expect("unghost --config");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        read_env(root.path()),
        "PORT=3000\nSTRIPE_API_KEY=HYP_GHOST_STRIPE_API_KEY\n"
    );
}

#[test]
fn a_wrong_answer_reveals_nothing() {
    let root = ghosted_project();
    for cmd in reveal_commands(root.path()) {
        let out = support::run_on_terminal(&cmd, "yes");
        assert_refused(root.path(), &out, "was not confirmed");
    }
}

#[test]
fn share_is_refused_inside_a_session_before_any_prompt() {
    let root = ghosted_project();
    let mut share = reveal_commands(root.path()).pop().expect("share command");
    let out = share
        .env("HYPERION_ACTIVE", "1")
        .stdin(Stdio::null())
        .output()
        .expect("share inside session");
    assert_refused(
        root.path(),
        &out,
        "disabled inside a Hyperion-managed session",
    );
}
