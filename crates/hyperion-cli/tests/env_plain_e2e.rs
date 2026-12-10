#![forbid(unsafe_code)]
//! End-to-end: a value that only looks like config is ghosted until a human, on the
//! controlling terminal, says it is plain.

#![cfg(unix)]

mod support;

use std::fs;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use support::{run_on_terminal, run_with_terminal};
use tempfile::TempDir;

const NO_TTY_CHILD: &str = "HYP_TEST_PLAIN_NO_TTY_CHILD";
/// Prints what the child process received.
const SHOW: &str = r#"echo "DOOR=${DOOR-<unset>} FLAG=${FLAG-<unset>}""#;
const GHOSTED: &str = "DOOR=HYP_GHOST_DOOR FLAG=HYP_GHOST_FLAG\n";
const PLAIN: &str = "DOOR=4821 FLAG=false\n";

struct Sandbox {
    tmp: TempDir,
}

impl Sandbox {
    fn new() -> Self {
        let sandbox = Self {
            tmp: tempfile::tempdir().expect("tempdir"),
        };
        sandbox.project("work", "DOOR=4821\nFLAG=false\nPORT=3000\n");
        sandbox
    }

    fn project(&self, name: &str, env: &str) -> PathBuf {
        let dir = self.tmp.path().join(name);
        fs::create_dir_all(&dir).expect("project dir");
        fs::write(dir.join(".env"), env).expect("write .env");
        dir
    }

    fn cmd_in(&self, project: &str, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyperion"));
        cmd.args(args)
            .current_dir(self.tmp.path().join(project))
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", self.tmp.path())
            .env("HYPERION_HOME", self.tmp.path().join("hyp-home"))
            .env("HYPERION_NO_KEYRING", "1")
            .env("HYPERION_NO_POPUP", "1");
        cmd
    }

    fn cmd(&self, args: &[&str]) -> Command {
        self.cmd_in("work", args)
    }

    fn launch(&self) -> Command {
        self.cmd(&["run", "--", "sh", "-c", SHOW])
    }

    fn decisions(&self) -> PathBuf {
        self.tmp.path().join("hyp-home/plain-env.json")
    }

    fn env_file(&self) -> String {
        fs::read_to_string(self.tmp.path().join("work/.env")).expect("read .env")
    }
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn assert_ok(out: &Output) {
    assert!(out.status.success(), "{}\n{}", stdout(out), stderr(out));
}

/// Runs `command` without letting it reach a terminal, with `y` waiting on stdin.
fn without_terminal(mut command: Command, scratch: &Path) -> Output {
    let answer = scratch.join("answer");
    fs::write(&answer, "y\ny\n").expect("write answer");
    command
        .process_group(0)
        .stdin(Stdio::from(fs::File::open(&answer).expect("open answer")))
        .output()
        .expect("run hyperion")
}

#[test]
fn no_terminal_ghosts_prints_the_hint_and_ignores_stdin() {
    // Re-run in a child that leaves its session, so there is no controlling terminal at all.
    if std::env::var_os(NO_TTY_CHILD).is_none() {
        let out = Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--exact",
                "no_terminal_ghosts_prints_the_hint_and_ignores_stdin",
                "--nocapture",
            ])
            .env(NO_TTY_CHILD, "1")
            .output()
            .expect("run detached test");
        assert_ok(&out);
        assert!(stdout(&out).contains("1 passed"), "{}", stdout(&out));
        return;
    }
    rustix::process::setsid().expect("leave the controlling terminal");

    let sandbox = Sandbox::new();
    let scratch = sandbox.tmp.path();
    let out = without_terminal(sandbox.launch(), scratch);
    assert_ok(&out);
    assert_eq!(stdout(&out), GHOSTED);
    let said = stderr(&out);
    assert!(
        said.contains("DOOR FLAG · decide in your own terminal: hyp env plain DOOR FLAG"),
        "{said}"
    );
    assert!(!said.contains("4821"), "{said}");
    assert!(!sandbox.decisions().exists(), "nobody answered");

    let out = without_terminal(sandbox.cmd(&["env", "plain", "DOOR"]), scratch);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("interactive controlling terminal"),
        "{}",
        stderr(&out)
    );
    assert!(!sandbox.decisions().exists());

    let out = without_terminal(sandbox.cmd(&["env", "ghost"]), scratch);
    assert_ok(&out);
    assert!(
        stderr(&out).contains("hyp env plain DOOR FLAG"),
        "{}",
        stderr(&out)
    );
    assert_eq!(
        sandbox.env_file(),
        "DOOR=HYP_GHOST_DOOR\nFLAG=HYP_GHOST_FLAG\nPORT=3000\n"
    );

    // The ghosted door code is not handed back on the classifier's word.
    for args in [
        &["env", "unghost", "--config"][..],
        &["env", "unghost", "DOOR"],
    ] {
        let out = without_terminal(sandbox.cmd(args), scratch);
        assert!(!sandbox.env_file().contains("4821"), "{}", stderr(&out));
    }
}

#[test]
fn a_confirmed_variable_stays_plain_until_it_changes_shape() {
    let sandbox = Sandbox::new();

    let (out, prompt) = run_with_terminal(&sandbox.launch(), "y");
    assert_ok(&out);
    let prompt = prompt.expect("asked");
    assert!(
        prompt.contains("these look like config, keep them plain? DOOR FLAG [y/N]"),
        "{prompt}"
    );
    assert!(!prompt.contains("4821"), "names only: {prompt}");
    assert_eq!(stdout(&out), PLAIN);

    // Asked once: the next launch says nothing, with or without a terminal.
    let (out, prompt) = run_with_terminal(&sandbox.launch(), "n");
    assert_ok(&out);
    assert_eq!(prompt, None);
    assert_eq!(stdout(&out), PLAIN);
    let out = without_terminal(sandbox.launch(), sandbox.tmp.path());
    assert_eq!(stdout(&out), PLAIN);

    // Another project with the same names is asked separately.
    sandbox.project("other", "DOOR=4821\nFLAG=false\n");
    let out = without_terminal(
        sandbox.cmd_in("other", &["run", "--", "sh", "-c", SHOW]),
        sandbox.tmp.path(),
    );
    assert_eq!(stdout(&out), GHOSTED);

    // A long random string is not the small number that was confirmed.
    sandbox.project("work", "DOOR=q8Zr2LmN5pXw7TbV9cYk3HsD\nFLAG=false\n");
    let (out, prompt) = run_with_terminal(&sandbox.launch(), "y");
    assert_ok(&out);
    assert_eq!(prompt, None, "a secret shape is ghosted without asking");
    assert_eq!(stdout(&out), "DOOR=HYP_GHOST_DOOR FLAG=false\n");

    // Any other new shape is asked about again, and No is remembered too.
    sandbox.project("work", "DOOR=sesame\nFLAG=false\n");
    let (out, prompt) = run_with_terminal(&sandbox.launch(), "");
    assert_ok(&out);
    let prompt = prompt.expect("re-asked");
    assert!(prompt.contains("keep them plain? DOOR [y/N]"), "{prompt}");
    assert_eq!(stdout(&out), "DOOR=HYP_GHOST_DOOR FLAG=false\n");
    let (_, prompt) = run_with_terminal(&sandbox.launch(), "y");
    assert_eq!(prompt, None);
}

#[test]
fn env_plain_decides_later_and_reset_asks_again() {
    let sandbox = Sandbox::new();
    let (out, _) = run_with_terminal(&sandbox.cmd(&["env", "ghost"]), "n");
    assert_ok(&out);
    assert_eq!(
        sandbox.env_file(),
        "DOOR=HYP_GHOST_DOOR\nFLAG=HYP_GHOST_FLAG\nPORT=3000\n"
    );

    // Declining changes nothing.
    let out = run_on_terminal(&sandbox.cmd(&["env", "plain", "FLAG"]), "n");
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("was not confirmed"),
        "{}",
        stderr(&out)
    );

    let out = run_on_terminal(&sandbox.cmd(&["env", "plain", "FLAG"]), "y");
    assert_ok(&out);
    assert!(
        stdout(&out).contains("hyp env unghost FLAG"),
        "{}",
        stdout(&out)
    );
    assert_ok(
        &sandbox
            .cmd(&["env", "unghost", "FLAG"])
            .process_group(0)
            .output()
            .expect("unghost"),
    );
    assert_eq!(
        sandbox.env_file(),
        "DOOR=HYP_GHOST_DOOR\nFLAG=false\nPORT=3000\n"
    );

    let out = run_on_terminal(&sandbox.cmd(&["env", "plain", "--reset"]), "y");
    assert_ok(&out);
    let (out, prompt) = run_with_terminal(&sandbox.launch(), "n");
    assert_ok(&out);
    assert!(prompt.expect("asked again").contains("FLAG [y/N]"));

    // A secret is never made plain this way, and a session cannot answer.
    sandbox.project("work", "API_KEY=sk_live_never_leak_me\nDOOR=1\n");
    let out = without_terminal(
        sandbox.cmd(&["env", "plain", "API_KEY"]),
        sandbox.tmp.path(),
    );
    assert!(
        stderr(&out).contains("looks like a secret"),
        "{}",
        stderr(&out)
    );
    assert!(!stderr(&out).contains("never_leak_me"));
    let out = sandbox
        .cmd(&["env", "plain", "DOOR"])
        .env("HYPERION_ACTIVE", "1")
        .process_group(0)
        .output()
        .expect("env plain in session");
    assert!(
        stderr(&out).contains("inside an active Hyperion session"),
        "{}",
        stderr(&out)
    );
}
