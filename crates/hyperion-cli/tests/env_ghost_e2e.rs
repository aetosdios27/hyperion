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

    let ghost_filters = |argv: &[&str]| -> Result<(bool, Vec<String>, Vec<String>), clap::Error> {
        let cli = Cli::try_parse_from(argv)?;
        match cli.command {
            CliCommand::Env(e) => match e.command {
                EnvCommand::Ghost(a) => Ok((a.all, a.only, a.skip)),
                other => panic!("expected env ghost, got {other:?}"),
            },
            other => panic!("expected env command, got {other:?}"),
        }
    };
    assert_eq!(
        ghost_filters(&["hyperion", "env", "ghost"]).expect("smart default"),
        (false, vec![], vec![])
    );
    assert_eq!(
        ghost_filters(&["hyperion", "env", "ghost", "--all"]).expect("--all"),
        (true, vec![], vec![])
    );
    assert_eq!(
        ghost_filters(&[
            "hyperion",
            "env",
            "ghost",
            "--only",
            "OPENAI_API_KEY,DATABASE_URL",
            "--only",
            "PORT",
            ".env.local",
        ])
        .expect("--only comma-separated and repeatable"),
        (
            false,
            vec![
                "OPENAI_API_KEY".to_owned(),
                "DATABASE_URL".to_owned(),
                "PORT".to_owned()
            ],
            vec![]
        )
    );
    assert_eq!(
        ghost_filters(&["hyperion", "env", "ghost", "--skip", "A,B", "--skip", "C"])
            .expect("--skip comma-separated and repeatable"),
        (
            false,
            vec![],
            vec!["A".to_owned(), "B".to_owned(), "C".to_owned()]
        )
    );
    for conflicting in [
        &["hyperion", "env", "ghost", "--all", "--only", "PORT"][..],
        &["hyperion", "env", "ghost", "--all", "--skip", "PORT"][..],
        &["hyperion", "env", "ghost", "--only", "A", "--skip", "B"][..],
    ] {
        let err = ghost_filters(conflicting).expect_err("conflicting filter flags must fail");
        assert_eq!(
            err.kind(),
            clap::error::ErrorKind::ArgumentConflict,
            "{conflicting:?}"
        );
    }
    for invalid in [
        &["hyperion", "env", "ghost", "--only", "BAD KEY"][..],
        &["hyperion", "env", "ghost", "--only", "A,,B"][..],
        &["hyperion", "env", "ghost", "--skip", "1PORT"][..],
        &["hyperion", "env", "ghost", "--skip", "KEY=value"][..],
    ] {
        let err = ghost_filters(invalid).expect_err("invalid key name must fail");
        assert_eq!(
            err.kind(),
            clap::error::ErrorKind::ValueValidation,
            "{invalid:?}"
        );
    }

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
PORT=3000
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
    assert!(stdout.contains("missing in vault"));
    assert!(stdout.contains("hyp secret set MISSING_SECRET"));
    assert!(stdout.contains("EXPOSED_SECRET"));
    assert!(stdout.contains("plaintext (secret — exposed)"));
    assert!(stdout.contains("hyp env ghost"));
    let port_row = stdout
        .lines()
        .find(|l| l.contains("PORT"))
        .expect("PORT row in status table");
    assert!(port_row.contains("config (non-secret)"), "{port_row}");
    assert!(
        !port_row.contains("3000"),
        "status must not print values: {port_row}"
    );
    assert!(!stdout.contains(exposed_secret));
    assert!(!stderr.contains(exposed_secret));
}

fn open_test_vault(home: &Path) -> hyperion_core::EncryptedFileVault {
    let key_bytes = fs::read(home.join("vault.key")).expect("read vault.key");
    let key: [u8; 32] = key_bytes.try_into().expect("32-byte vault key");
    hyperion_core::EncryptedFileVault::new(home.join("vault.enc"), key)
}

#[test]
fn env_ghost_smart_default_keeps_config_plaintext_and_ghosts_secrets() {
    use hyperion_core::SecretVault;

    let home_dir = tempdir().expect("create temp home");
    let project_dir = tempdir().expect("create temp project");

    let openai_secret = "sk-proj-e2e-openai-secret-123";
    let leaked_public = "sk_live_123456";
    let db_url = "postgres://appuser:db-e2e-password@db.internal:5432/app";
    let original = format!(
        "\
# app config
PORT=3000
APP_ENV=dev
NODE_ENV=development
NEXT_PUBLIC_APP_NAME=Hyperion
OPENAI_API_KEY={openai_secret}
NEXT_PUBLIC_FOO={leaked_public}
DATABASE_URL={db_url}
REDIS_URL=redis://localhost:6379/0
"
    );
    let dotenv_path = project_dir.path().join(".env");
    fs::write(&dotenv_path, &original).expect("write .env");
    let never_printed = [openai_secret, leaked_public, "db-e2e-password"];

    // 1. --dry-run lists skipped config keys and counts, and touches nothing.
    let dry = cli_cmd(home_dir.path(), project_dir.path())
        .args(["env", "ghost", "--dry-run"])
        .output()
        .expect("run env ghost --dry-run");
    assert!(
        dry.status.success(),
        "dry-run failed: {}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_stdout = String::from_utf8_lossy(&dry.stdout);
    for key in [
        "PORT",
        "APP_ENV",
        "NODE_ENV",
        "NEXT_PUBLIC_APP_NAME",
        "REDIS_URL",
    ] {
        let row = dry_stdout
            .lines()
            .find(|l| l.contains(&format!(" {key} ")))
            .unwrap_or_else(|| panic!("missing {key} row:\n{dry_stdout}"));
        assert!(row.contains("(skipped: non-secret)"), "{row}");
    }
    assert!(dry_stdout.contains("HYP_GHOST_OPENAI_API_KEY"));
    assert!(dry_stdout.contains("HYP_GHOST_NEXT_PUBLIC_FOO"));
    assert!(dry_stdout.contains("HYP_GHOST_DATABASE_URL"));
    assert!(!dry_stdout.contains("HYP_GHOST_PORT"));
    assert!(
        dry_stdout.contains("3 would be ghosted · 0 already ghosted · 5 skipped"),
        "{dry_stdout}"
    );
    assert_eq!(fs::read_to_string(&dotenv_path).expect("read"), original);
    assert!(!home_dir.path().join("vault.enc").exists());

    // 2. Applying rewrites only the secrets; config stays byte-for-byte plaintext.
    let applied = cli_cmd(home_dir.path(), project_dir.path())
        .args(["env", "ghost"])
        .output()
        .expect("run env ghost");
    assert!(
        applied.status.success(),
        "env ghost failed: {}",
        String::from_utf8_lossy(&applied.stderr)
    );
    let applied_stdout = String::from_utf8_lossy(&applied.stdout);
    let applied_stderr = String::from_utf8_lossy(&applied.stderr);
    for secret in never_printed {
        assert!(!applied_stdout.contains(secret), "stdout leaked {secret}");
        assert!(!applied_stderr.contains(secret), "stderr leaked {secret}");
        assert!(!dry_stdout.contains(secret), "dry-run leaked {secret}");
    }
    assert!(
        applied_stdout.contains("ghosted 3 · already ghosted 0 · skipped 5"),
        "{applied_stdout}"
    );
    assert_eq!(
        fs::read_to_string(&dotenv_path).expect("read ghosted .env"),
        "\
# app config
PORT=3000
APP_ENV=dev
NODE_ENV=development
NEXT_PUBLIC_APP_NAME=Hyperion
OPENAI_API_KEY=HYP_GHOST_OPENAI_API_KEY
NEXT_PUBLIC_FOO=HYP_GHOST_NEXT_PUBLIC_FOO
DATABASE_URL=HYP_GHOST_DATABASE_URL
REDIS_URL=redis://localhost:6379/0
"
    );
    let vault = open_test_vault(home_dir.path());
    let mut stored = vault.list().expect("list vault");
    stored.sort();
    assert_eq!(
        stored,
        [
            "HYP_GHOST_DATABASE_URL",
            "HYP_GHOST_NEXT_PUBLIC_FOO",
            "HYP_GHOST_OPENAI_API_KEY"
        ]
    );
    assert_eq!(
        vault
            .get("HYP_GHOST_DATABASE_URL")
            .expect("db url in vault")
            .expose(),
        db_url
    );

    // 3. A second run is idempotent and reports the same skipped keys.
    let second = cli_cmd(home_dir.path(), project_dir.path())
        .args(["env", "ghost"])
        .output()
        .expect("run env ghost again");
    assert!(second.status.success());
    let second_stdout = String::from_utf8_lossy(&second.stdout);
    assert!(
        second_stdout.contains("ghosted 0 · already ghosted 3 · skipped 5"),
        "{second_stdout}"
    );
    assert!(second_stdout.contains(".env unchanged"), "{second_stdout}");

    // 4. Status separates config from ghosted secrets.
    let status = cli_cmd(home_dir.path(), project_dir.path())
        .args(["env", "status"])
        .output()
        .expect("run env status");
    assert!(status.status.success());
    let status_stdout = String::from_utf8_lossy(&status.stdout);
    let row = |key: &str| {
        status_stdout
            .lines()
            .find(|l| l.trim_start().starts_with(&format!("{key} ")))
            .unwrap_or_else(|| panic!("missing {key} row:\n{status_stdout}"))
            .to_owned()
    };
    assert!(row("PORT").contains("config (non-secret)"));
    assert!(row("REDIS_URL").contains("config (non-secret)"));
    assert!(row("OPENAI_API_KEY").contains("ghosted (ready)"));
    assert!(row("DATABASE_URL").contains("ghosted (ready)"));
    assert!(!status_stdout.contains("plaintext (secret — exposed)"));
}

#[test]
fn env_ghost_all_only_and_skip_override_smart_filtering() {
    let home_dir = tempdir().expect("create temp home");

    let input = "\
PORT=3000
DATABASE_URL=postgres://localhost/db
OPENAI_API_KEY=sk-proj-flag-secret-123
STRIPE_KEY=sk_live_flag_secret_999
";
    let run_ghost = |args: &[&str]| -> (std::process::Output, String) {
        let project_dir = tempdir().expect("create temp project");
        let dotenv_path = project_dir.path().join(".env");
        fs::write(&dotenv_path, input).expect("write .env");
        let out = cli_cmd(home_dir.path(), project_dir.path())
            .args(["env", "ghost"])
            .args(args)
            .output()
            .expect("run env ghost");
        let after = fs::read_to_string(&dotenv_path).expect("read .env");
        (out, after)
    };

    // Smart default: credential-less DATABASE_URL and PORT stay plaintext.
    let (out, after) = run_ghost(&[]);
    assert!(out.status.success());
    assert_eq!(
        after,
        "\
PORT=3000
DATABASE_URL=postgres://localhost/db
OPENAI_API_KEY=HYP_GHOST_OPENAI_API_KEY
STRIPE_KEY=HYP_GHOST_STRIPE_KEY
"
    );

    // --all ghosts every assignment (the pre-smart-filter behavior).
    let (out, after) = run_ghost(&["--all"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        after,
        "\
PORT=HYP_GHOST_PORT
DATABASE_URL=HYP_GHOST_DATABASE_URL
OPENAI_API_KEY=HYP_GHOST_OPENAI_API_KEY
STRIPE_KEY=HYP_GHOST_STRIPE_KEY
"
    );

    // --only ghosts exactly the named keys, even config, and leaves the rest alone.
    let (out, after) = run_ghost(&["--only", "DATABASE_URL", "--only", "STRIPE_KEY"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        after,
        "\
PORT=3000
DATABASE_URL=HYP_GHOST_DATABASE_URL
OPENAI_API_KEY=sk-proj-flag-secret-123
STRIPE_KEY=HYP_GHOST_STRIPE_KEY
"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("(skipped: not in --only)"), "{stdout}");
    assert!(!stdout.contains("sk-proj-flag-secret-123"));

    // --skip keeps a secret plaintext while smart filtering decides the rest.
    let (out, after) = run_ghost(&["--skip", "OPENAI_API_KEY"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        after,
        "\
PORT=3000
DATABASE_URL=postgres://localhost/db
OPENAI_API_KEY=sk-proj-flag-secret-123
STRIPE_KEY=HYP_GHOST_STRIPE_KEY
"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("(skipped: --skip)"), "{stdout}");
    assert!(!stdout.contains("sk-proj-flag-secret-123"));
}

#[test]
fn env_ghost_filter_errors_fail_closed_without_touching_file_or_vault() {
    let home_dir = tempdir().expect("create temp home");
    let project_dir = tempdir().expect("create temp project");
    let input = "PORT=3000\nOPENAI_API_KEY=sk-proj-error-path-secret\n";
    let dotenv_path = project_dir.path().join(".env");
    fs::write(&dotenv_path, input).expect("write .env");

    for (args, expected_stderr) in [
        (
            &["--only", "OPENAI_API_KEY,NOPE"][..],
            "--only names key(s) with no value in this file: NOPE",
        ),
        (
            &["--skip", "NOPE"][..],
            "--skip names key(s) with no value in this file: NOPE",
        ),
        (&["--only", "port"][..], "no value in this file: port"),
        (&["--all", "--only", "PORT"][..], "cannot be used with"),
        (&["--all", "--skip", "PORT"][..], "cannot be used with"),
        (
            &["--only", "PORT", "--skip", "OPENAI_API_KEY"][..],
            "cannot be used with",
        ),
        (&["--only", "BAD KEY"][..], "expected an env key name"),
    ] {
        let out = cli_cmd(home_dir.path(), project_dir.path())
            .args(["env", "ghost"])
            .args(args)
            .output()
            .expect("run env ghost");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{args:?} must fail");
        assert!(stderr.contains(expected_stderr), "{args:?}: {stderr}");
        assert!(
            !stderr.contains("sk-proj-error-path-secret"),
            "{args:?}: {stderr}"
        );
        assert_eq!(
            fs::read_to_string(&dotenv_path).expect("read .env"),
            input,
            "{args:?} must not modify .env"
        );
        assert!(
            !home_dir.path().join("vault.enc").exists(),
            "{args:?} must not create a vault"
        );
    }
}
