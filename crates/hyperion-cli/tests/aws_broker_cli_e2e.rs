#![forbid(unsafe_code)]

//! v0.4 AWS credential broker: `hyp run --aws` hands the child ghost credentials only, and
//! refuses to run the child when the real credentials are missing.

use std::path::Path;
use std::process::Command;

use hyperion_cli::popup::NO_POPUP_ENV;
use hyperion_cli::storage::{DISABLE_KEYRING_ENV, NO_ENV_FILE_ENV};
use hyperion_core::ghost_access_key_id_for;
use tempfile::tempdir;

const REAL_AKID: &str = "AKIAREALCLIE2E000001";
const REAL_SECRET: &str = "realCliE2eSecret/abcdefghijklmnopqrstuvwxy";
const REAL_TOKEN: &str = "realCliE2eToken0123456789";

fn cli_cmd(home: &Path, cwd: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyperion"));
    cmd.current_dir(cwd);
    cmd.env("HYPERION_HOME", home);
    cmd.env(DISABLE_KEYRING_ENV, "1");
    cmd.env(NO_POPUP_ENV, "1");
    cmd.env(NO_ENV_FILE_ENV, "1");
    // Real-looking credentials in the parent's environment must not reach the child.
    cmd.env("AWS_ACCESS_KEY_ID", REAL_AKID);
    cmd.env("AWS_SECRET_ACCESS_KEY", REAL_SECRET);
    cmd.env("AWS_SESSION_TOKEN", REAL_TOKEN);
    cmd.env("AWS_PROFILE", "prod");
    cmd.env(
        "AWS_CONTAINER_CREDENTIALS_FULL_URI",
        "http://169.254.170.2/creds",
    );
    cmd
}

#[test]
fn run_with_aws_broker_gives_the_child_only_ghost_credentials() {
    let home = tempdir().expect("home");
    let cwd = tempdir().expect("cwd");

    let set = cli_cmd(home.path(), cwd.path())
        .args([
            "secret",
            "set",
            "AWS",
            "--value",
            &format!("{REAL_AKID}:{REAL_SECRET}:{REAL_TOKEN}"),
        ])
        .output()
        .expect("secret set");
    assert!(
        set.status.success(),
        "{}",
        String::from_utf8_lossy(&set.stderr)
    );

    let out = cli_cmd(home.path(), cwd.path())
        .args([
            "run",
            "--no-pty",
            "--aws",
            "--",
            "sh",
            "-c",
            "env; printf 'CREDS_FILE_BYTES=%s\\n' \"$(wc -c < \"$AWS_SHARED_CREDENTIALS_FILE\" | tr -d ' ')\"",
        ])
        .output()
        .expect("run --aws");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    for real in [REAL_AKID, REAL_SECRET, REAL_TOKEN] {
        assert!(
            !stdout.contains(real),
            "real credential reached the child:\n{stdout}"
        );
        assert!(!stderr.contains(real), "real credential printed:\n{stderr}");
    }
    let ghost = ghost_access_key_id_for("HYP_GHOST_AWS");
    let lines: Vec<&str> = stdout.lines().collect();
    assert!(
        lines.contains(&format!("AWS_ACCESS_KEY_ID={ghost}").as_str()),
        "{stdout}"
    );
    assert!(
        lines.contains(&"AWS_EC2_METADATA_DISABLED=true"),
        "{stdout}"
    );
    assert!(lines.contains(&"CREDS_FILE_BYTES=0"), "{stdout}");
    assert!(
        lines.iter().any(|l| l.starts_with("AWS_SECRET_ACCESS_KEY=")
            && l.len() == "AWS_SECRET_ACCESS_KEY=".len() + 40),
        "{stdout}"
    );
    for removed in [
        "AWS_SESSION_TOKEN=",
        "AWS_PROFILE=",
        "AWS_CONTAINER_CREDENTIALS_FULL_URI=",
    ] {
        assert!(
            !lines.iter().any(|l| l.starts_with(removed)),
            "{removed} leaked:\n{stdout}"
        );
    }
}

#[test]
fn run_with_aws_broker_fails_closed_without_real_credentials() {
    let home = tempdir().expect("home");
    let cwd = tempdir().expect("cwd");
    let marker = cwd.path().join("child-ran");
    let out = cli_cmd(home.path(), cwd.path())
        .args([
            "run",
            "--no-pty",
            "--aws",
            "--",
            "touch",
            marker.to_str().expect("utf8"),
        ])
        .output()
        .expect("run --aws");
    assert!(!out.status.success());
    assert!(!marker.exists(), "child must not run without the broker");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("AWS credential broker"), "{stderr}");
}

#[test]
fn run_without_aws_flag_leaves_aws_env_untouched() {
    let home = tempdir().expect("home");
    let cwd = tempdir().expect("cwd");
    let out = cli_cmd(home.path(), cwd.path())
        .args([
            "run",
            "--no-pty",
            "--",
            "sh",
            "-c",
            "printf '%s' \"$AWS_PROFILE\"",
        ])
        .output()
        .expect("run");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout), "prod");
}
