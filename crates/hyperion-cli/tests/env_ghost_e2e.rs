#![forbid(unsafe_code)]

use std::fs;
use std::path::Path;
use std::process::Command;

use clap::Parser;
use hyperion_cli::cli::{Cli, Command as CliCommand, EnvCommand};
use hyperion_cli::popup::NO_POPUP_ENV;
use hyperion_cli::storage::{DISABLE_KEYRING_ENV, NO_ENV_FILE_ENV, load_env_file_vault};
use tempfile::tempdir;

fn hyperion_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hyperion")
}

fn cli_cmd(home: &Path, cwd: &Path) -> Command {
    let mut cmd = Command::new(hyperion_bin());
    cmd.current_dir(cwd);
    cmd.env("HYPERION_HOME", home);
    cmd.env(DISABLE_KEYRING_ENV, "1");
    cmd.env(NO_POPUP_ENV, "1");
    // Ensure auto-loading ./.env is enabled by default for these E2E tests.
    cmd.env_remove(NO_ENV_FILE_ENV);
    cmd
}

#[test]
fn cli_parsing_env_subcommands() {
    let ghost_default =
        Cli::try_parse_from(["hyperion", "env", "ghost"]).expect("parse env ghost default");
    assert!(matches!(
        ghost_default.command,
        CliCommand::Env(e)
            if matches!(
                e.command,
                EnvCommand::Ghost(ref a) if a.path == Path::new(".env") && !a.dry_run
            )
    ));

    let ghost_custom = Cli::try_parse_from(["hyperion", "env", "ghost", ".env.local", "--dry-run"])
        .expect("parse env ghost custom");
    assert!(matches!(
        ghost_custom.command,
        CliCommand::Env(e)
            if matches!(
                e.command,
                EnvCommand::Ghost(ref a) if a.path == Path::new(".env.local") && a.dry_run
            )
    ));

    let status_default =
        Cli::try_parse_from(["hyperion", "env", "status"]).expect("parse env status default");
    assert!(matches!(
        status_default.command,
        CliCommand::Env(e)
            if matches!(
                e.command,
                EnvCommand::Status(ref a) if a.path == Path::new(".env")
            )
    ));

    let status_custom = Cli::try_parse_from(["hyperion", "env", "status", ".env.prod"])
        .expect("parse env status custom");
    assert!(matches!(
        status_custom.command,
        CliCommand::Env(e)
            if matches!(
                e.command,
                EnvCommand::Status(ref a) if a.path == Path::new(".env.prod")
            )
    ));
}

#[test]
fn env_ghost_full_e2e_idempotent_and_run_integration() {
    let home_dir = tempdir().expect("create temp home");
    let project_dir = tempdir().expect("create temp project");

    let stripe_secret = "sk_live_ultra_secret_stripe_value_999";
    let github_secret = "ghp_ultra_secret_github_token_888";

    let original_dotenv = format!(
        "\
# Project API keys (safe to commit after `hyp env ghost`)
export STRIPE_KEY={stripe_secret}

# GitHub automation token
GITHUB_TOKEN=\"{github_secret}\" # ci token
"
    );
    let dotenv_path = project_dir.path().join(".env");
    fs::write(&dotenv_path, &original_dotenv).expect("write plaintext .env");

    // 1. `hyperion env ghost --dry-run` must NOT modify .env or create vault files, and must never leak secrets.
    let dry_run = cli_cmd(home_dir.path(), project_dir.path())
        .args(["env", "ghost", "--dry-run"])
        .output()
        .expect("run env ghost --dry-run");
    assert!(
        dry_run.status.success(),
        "dry-run failed: {}",
        String::from_utf8_lossy(&dry_run.stderr)
    );
    let dry_stdout = String::from_utf8_lossy(&dry_run.stdout);
    let dry_stderr = String::from_utf8_lossy(&dry_run.stderr);
    assert!(!dry_stdout.contains(stripe_secret));
    assert!(!dry_stderr.contains(stripe_secret));
    assert!(!dry_stdout.contains(github_secret));
    assert!(!dry_stderr.contains(github_secret));
    assert!(dry_stdout.contains("HYP_GHOST_STRIPE_KEY"));
    assert!(dry_stdout.contains("HYP_GHOST_GITHUB_TOKEN"));
    assert_eq!(
        fs::read_to_string(&dotenv_path).expect("read .env after dry-run"),
        original_dotenv,
        "--dry-run must not modify .env"
    );
    assert!(
        !home_dir.path().join("vault.enc").exists(),
        "--dry-run must not create vault.enc"
    );

    // 2. `hyperion env ghost` converts plaintext secrets, auto-initializes HYPERION_HOME, and preserves formatting.
    let ghost_first = cli_cmd(home_dir.path(), project_dir.path())
        .args(["env", "ghost"])
        .output()
        .expect("run env ghost");
    assert!(
        ghost_first.status.success(),
        "env ghost failed: {}",
        String::from_utf8_lossy(&ghost_first.stderr)
    );
    let first_stdout = String::from_utf8_lossy(&ghost_first.stdout);
    let first_stderr = String::from_utf8_lossy(&ghost_first.stderr);
    assert!(!first_stdout.contains(stripe_secret));
    assert!(!first_stderr.contains(stripe_secret));
    assert!(!first_stdout.contains(github_secret));
    assert!(!first_stderr.contains(github_secret));

    let expected_ghost_dotenv = "\
# Project API keys (safe to commit after `hyp env ghost`)
export STRIPE_KEY=HYP_GHOST_STRIPE_KEY

# GitHub automation token
GITHUB_TOKEN=\"HYP_GHOST_GITHUB_TOKEN\" # ci token
";
    let after_first = fs::read_to_string(&dotenv_path).expect("read ghosted .env");
    assert_eq!(after_first, expected_ghost_dotenv);
    assert!(!after_first.contains(stripe_secret));
    assert!(!after_first.contains(github_secret));

    // Verify auto-initialization happened and real values are stored in the persistent vault.
    assert!(home_dir.path().join("hyperion.toml").exists());
    assert!(home_dir.path().join("vault.enc").exists());
    {
        // Temporarily ensure DISABLE_KEYRING_ENV is set for direct vault verification in-process.
        // We open EncryptedFileVault indirectly via open_vault when HYPERION_NO_KEYRING is set.
        // Note: use hyperion_core::EncryptedFileVault directly to avoid mutating process env.
        let key_bytes = fs::read(home_dir.path().join("vault.key")).expect("read vault.key");
        let key: [u8; 32] = key_bytes.try_into().expect("32-byte vault key");
        let vault = hyperion_core::EncryptedFileVault::new(home_dir.path().join("vault.enc"), key);
        use hyperion_core::SecretVault;
        assert_eq!(
            vault
                .get("HYP_GHOST_STRIPE_KEY")
                .expect("stripe in vault")
                .expose(),
            stripe_secret
        );
        assert_eq!(
            vault
                .get("HYP_GHOST_GITHUB_TOKEN")
                .expect("github in vault")
                .expose(),
            github_secret
        );
    }

    // 3. `hyperion env ghost` a second time must be 100% idempotent and MUST NOT overwrite vault with placeholder!
    let ghost_second = cli_cmd(home_dir.path(), project_dir.path())
        .args(["env", "ghost"])
        .output()
        .expect("run env ghost second time");
    assert!(
        ghost_second.status.success(),
        "second env ghost failed: {}",
        String::from_utf8_lossy(&ghost_second.stderr)
    );
    let second_stdout = String::from_utf8_lossy(&ghost_second.stdout);
    assert!(second_stdout.contains("already ghosted"));
    assert_eq!(
        fs::read_to_string(&dotenv_path).expect("read .env after second ghost"),
        expected_ghost_dotenv
    );
    {
        let key_bytes = fs::read(home_dir.path().join("vault.key")).expect("read vault.key");
        let key: [u8; 32] = key_bytes.try_into().expect("32-byte vault key");
        let vault = hyperion_core::EncryptedFileVault::new(home_dir.path().join("vault.enc"), key);
        use hyperion_core::SecretVault;
        assert_eq!(
            vault
                .get("HYP_GHOST_STRIPE_KEY")
                .expect("stripe still real in vault")
                .expose(),
            stripe_secret
        );
        assert_eq!(
            vault
                .get("HYP_GHOST_GITHUB_TOKEN")
                .expect("github still real in vault")
                .expose(),
            github_secret
        );
    }

    // 4. `hyperion env status` reports `ghosted (ready)` and never prints real secrets.
    let status_out = cli_cmd(home_dir.path(), project_dir.path())
        .args(["env", "status"])
        .output()
        .expect("run env status");
    assert!(
        status_out.status.success(),
        "env status failed: {}",
        String::from_utf8_lossy(&status_out.stderr)
    );
    let status_stdout = String::from_utf8_lossy(&status_out.stdout);
    let status_stderr = String::from_utf8_lossy(&status_out.stderr);
    assert!(status_stdout.contains("STRIPE_KEY"));
    assert!(status_stdout.contains("GITHUB_TOKEN"));
    assert!(status_stdout.contains("ghosted (ready)"));
    assert!(!status_stdout.contains(stripe_secret));
    assert!(!status_stderr.contains(stripe_secret));
    assert!(!status_stdout.contains(github_secret));
    assert!(!status_stderr.contains(github_secret));

    // 5. Verify `load_env_file_vault` does NOT shadow the persistent vault with literal placeholder strings.
    {
        let key_bytes = fs::read(home_dir.path().join("vault.key")).expect("read vault.key");
        let key: [u8; 32] = key_bytes.try_into().expect("32-byte vault key");
        let base_vault: Box<dyn hyperion_core::SecretVault> = Box::new(
            hyperion_core::EncryptedFileVault::new(home_dir.path().join("vault.enc"), key),
        );
        let (composite, bindings) =
            load_env_file_vault(std::slice::from_ref(&dotenv_path), base_vault)
                .expect("load_env_file_vault on ghosted .env");

        assert_eq!(
            bindings,
            vec![
                ("STRIPE_KEY".to_owned(), "HYP_GHOST_STRIPE_KEY".to_owned()),
                (
                    "GITHUB_TOKEN".to_owned(),
                    "HYP_GHOST_GITHUB_TOKEN".to_owned()
                ),
            ]
        );
        // Critical: CompositeVault must resolve the REAL secrets from the persistent vault,
        // NOT the literal string "HYP_GHOST_STRIPE_KEY".
        assert_eq!(
            composite
                .get("HYP_GHOST_STRIPE_KEY")
                .expect("resolve stripe")
                .expose(),
            stripe_secret
        );
        assert_eq!(
            composite
                .get("HYP_GHOST_GITHUB_TOKEN")
                .expect("resolve github")
                .expose(),
            github_secret
        );
    }

    // 6. `hyperion run -- sh -c 'echo $STRIPE_KEY'` in that dir works with ZERO extra flags!
    #[cfg(unix)]
    {
        let run_out = cli_cmd(home_dir.path(), project_dir.path())
            .args([
                "run",
                "--no-pty",
                "--",
                "sh",
                "-c",
                "printf '%s' \"$STRIPE_KEY\"",
            ])
            .output()
            .expect("run hyperion run with ghosted .env");
        assert!(
            run_out.status.success(),
            "hyperion run failed: {}",
            String::from_utf8_lossy(&run_out.stderr)
        );
        let run_stdout = String::from_utf8_lossy(&run_out.stdout);
        let run_stderr = String::from_utf8_lossy(&run_out.stderr);
        assert_eq!(run_stdout, "HYP_GHOST_STRIPE_KEY");
        assert!(!run_stdout.contains(stripe_secret));
        assert!(!run_stderr.contains(stripe_secret));
    }
}

#[test]
fn env_status_reports_missing_and_plaintext_without_leaking_values() {
    let home_dir = tempdir().expect("create temp home");
    let project_dir = tempdir().expect("create temp project");

    let exposed_secret = "sk_exposed_never_print_this_value";
    let custom_env = project_dir.path().join(".env.local");
    fs::write(
        &custom_env,
        format!(
            "\
MISSING_SECRET=HYP_GHOST_MISSING_SECRET
EXPOSED_SECRET={exposed_secret}
"
        ),
    )
    .expect("write .env.local");

    let out = cli_cmd(home_dir.path(), project_dir.path())
        .args(["env", "status", ".env.local"])
        .output()
        .expect("run env status .env.local");
    assert!(
        out.status.success(),
        "env status should exit 0: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stdout.contains("MISSING_SECRET"));
    assert!(stdout.contains("ghosted (missing)"));
    assert!(stdout.contains("hyp secret set MISSING_SECRET"));
    assert!(stdout.contains("EXPOSED_SECRET"));
    assert!(stdout.contains("plaintext (exposed)"));
    assert!(stdout.contains("hyp env ghost"));
    assert!(!stdout.contains(exposed_secret));
    assert!(!stderr.contains(exposed_secret));
}
