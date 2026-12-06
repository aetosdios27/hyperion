//! `hyp run --ssh-agent` wiring: the child gets a private per-run socket, never the real one,
//! and the run fails closed when no real agent exists.
#![cfg(unix)]
#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::process::Command;

use hyperion_cli::popup::NO_POPUP_ENV;
use hyperion_cli::storage::{DISABLE_KEYRING_ENV, NO_ENV_FILE_ENV};
use tempfile::tempdir;

fn cli_cmd(home: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyperion"));
    cmd.env("HYPERION_HOME", home);
    cmd.env(DISABLE_KEYRING_ENV, "1");
    cmd.env(NO_POPUP_ENV, "1");
    cmd.env(NO_ENV_FILE_ENV, "1");
    cmd
}

/// Minimal real-agent stand-in: answers every request with an empty identities list.
fn spawn_fake_agent(path: &Path) {
    let listener = UnixListener::bind(path).expect("bind fake agent");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { return };
            std::thread::spawn(move || {
                loop {
                    let mut len = [0u8; 4];
                    if s.read_exact(&mut len).is_err() {
                        return;
                    }
                    let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
                    if s.read_exact(&mut body).is_err() {
                        return;
                    }
                    if s.write_all(&[0, 0, 0, 5, 12, 0, 0, 0, 0]).is_err() {
                        return;
                    }
                }
            });
        }
    });
}

#[test]
fn run_with_ssh_agent_hands_the_child_a_private_socket() {
    let temp = tempdir().expect("tempdir");
    let home = temp.path().join("home");
    let real = temp.path().join("real-agent.sock");
    spawn_fake_agent(&real);

    let out = cli_cmd(&home)
        .env("SSH_AUTH_SOCK", &real)
        .args([
            "run",
            "--no-pty",
            "--ssh-agent",
            "--",
            "sh",
            "-c",
            "echo SOCK=$SSH_AUTH_SOCK; test -S \"$SSH_AUTH_SOCK\" && echo IS_SOCKET",
        ])
        .output()
        .expect("run");
    assert!(
        out.status.success(),
        "run failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let sock = stdout
        .lines()
        .find_map(|l| l.strip_prefix("SOCK="))
        .expect("child printed its socket");
    assert!(!sock.is_empty());
    assert_ne!(Path::new(sock), real.as_path(), "real socket never exposed");
    assert!(stdout.contains("IS_SOCKET"));
    assert!(
        !Path::new(sock).exists(),
        "per-run socket removed after exit"
    );
}

#[test]
fn run_without_flag_or_config_strips_ssh_auth_sock_by_default() {
    let temp = tempdir().expect("tempdir");
    let home = temp.path().join("home");
    let out = cli_cmd(&home)
        .env("SSH_AUTH_SOCK", "/nonexistent/agent.sock")
        .args([
            "run",
            "--no-pty",
            "--",
            "sh",
            "-c",
            "echo SOCK=${SSH_AUTH_SOCK:-UNSET}",
        ])
        .output()
        .expect("run");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("SOCK=UNSET") && !stdout.contains("/nonexistent/agent.sock"),
        "expected SSH_AUTH_SOCK to be stripped by default, got: {stdout}"
    );
}

#[test]
fn ssh_agent_without_a_real_agent_fails_closed_before_spawning() {
    let temp = tempdir().expect("tempdir");
    let home = temp.path().join("home");
    let marker = temp.path().join("child-ran");
    let script = format!("touch {}", marker.display());
    for sock in [None, Some(temp.path().join("missing.sock"))] {
        let mut cmd = cli_cmd(&home);
        match &sock {
            Some(p) => cmd.env("SSH_AUTH_SOCK", p),
            None => cmd.env_remove("SSH_AUTH_SOCK"),
        };
        let out = cmd
            .args(["run", "--no-pty", "--ssh-agent", "--", "sh", "-c", &script])
            .output()
            .expect("run");
        assert!(!out.status.success(), "must refuse to run");
        assert!(String::from_utf8_lossy(&out.stderr).contains("ssh-agent"));
        assert!(!marker.exists(), "child must never start unprotected");
    }
}

#[test]
fn ssh_agent_enabled_from_policy_file() {
    let temp = tempdir().expect("tempdir");
    let home = temp.path().join("home");
    std::fs::create_dir_all(&home).expect("create home");
    let cfg = home.join("policy.toml");
    std::fs::write(&cfg, "version = 1\n[ssh_agent]\nenabled = true\n").expect("write policy");
    let out = cli_cmd(&home)
        .env_remove("SSH_AUTH_SOCK")
        .args(["run", "--no-pty", "--config"])
        .arg(&cfg)
        .args(["--", "true"])
        .output()
        .expect("run");
    assert!(
        !out.status.success(),
        "policy-enabled proxy fails closed without an agent"
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("SSH_AUTH_SOCK"));
}
