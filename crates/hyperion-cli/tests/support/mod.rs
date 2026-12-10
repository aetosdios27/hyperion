//! Runs a command with a real controlling terminal, for the confirmation prompts.

use std::fs;
use std::io::{Read, Write};
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, ExitStatus, Output};

use portable_pty::{CommandBuilder, PtySize, native_pty_system};

/// Runs `command` on a new pseudo-terminal and types `answer` at the confirmation prompt,
/// which must appear.
///
/// Stdin is `/dev/null` and stdout/stderr go to files, so the prompt and the answer can only
/// travel over the controlling terminal. This is also the documented limit of the gate: any
/// process that can allocate a pty can answer it.
pub fn run_on_terminal(command: &Command, answer: &str) -> Output {
    let (out, prompted) = run_with_terminal(command, answer);
    assert!(
        prompted.is_some(),
        "no confirmation prompt on the terminal: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

/// [`run_on_terminal`] for a command that may not ask: also returns what the terminal showed
/// if there was a prompt.
pub fn run_with_terminal(command: &Command, answer: &str) -> (Output, Option<String>) {
    let capture = tempfile::tempdir().expect("capture dir");
    let stdout = capture.path().join("stdout");
    let stderr = capture.path().join("stderr");

    let mut shell = CommandBuilder::new("/bin/sh");
    // fd 3 keeps the pty open, so reading it does not end before the command opens /dev/tty.
    shell.args([
        "-c",
        r#"exec "$@" 3>&1 </dev/null >"$CAPTURE_OUT" 2>"$CAPTURE_ERR""#,
        "sh",
    ]);
    shell.arg(command.get_program());
    shell.args(command.get_args());
    if let Some(dir) = command.get_current_dir() {
        shell.cwd(dir);
    }
    for (key, value) in command.get_envs() {
        match value {
            Some(value) => shell.env(key, value),
            None => shell.env_remove(key),
        }
    }
    shell.env_remove("HYPERION_ACTIVE");
    shell.env("CAPTURE_OUT", &stdout);
    shell.env("CAPTURE_ERR", &stderr);

    let pty = native_pty_system()
        .openpty(PtySize::default())
        .expect("open pty");
    let mut reader = pty.master.try_clone_reader().expect("pty reader");
    let mut writer = pty.master.take_writer().expect("pty writer");
    let mut child = pty.slave.spawn_command(shell).expect("spawn on pty");
    drop(pty.slave);

    let mut shown = Vec::new();
    let mut answered = false;
    let mut chunk = [0u8; 1024];
    // Reading ends with EOF or EIO once the child has exited.
    while let Ok(read @ 1..) = reader.read(&mut chunk) {
        shown.extend_from_slice(&chunk[..read]);
        let text = String::from_utf8_lossy(&shown);
        if !answered && (text.contains("to confirm: ") || text.contains("[y/N] ")) {
            writer
                .write_all(format!("{answer}\n").as_bytes())
                .expect("type answer");
            answered = true;
        }
    }
    let status = child.wait().expect("child status");

    let out = Output {
        status: ExitStatus::from_raw((status.exit_code() as i32) << 8),
        stdout: fs::read(&stdout).expect("read stdout"),
        stderr: fs::read(&stderr).expect("read stderr"),
    };
    let prompted = answered.then(|| String::from_utf8_lossy(&shown).into_owned());
    (out, prompted)
}
