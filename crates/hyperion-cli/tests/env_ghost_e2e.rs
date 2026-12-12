#![forbid(unsafe_code)]

#[cfg(unix)]
mod support;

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

    let unghost = |argv: &[&str]| -> Result<(Vec<String>, bool, bool, bool, String), clap::Error> {
        let cli = Cli::try_parse_from(argv)?;
        match cli.command {
            CliCommand::Env(e) => match e.command {
                EnvCommand::Unghost(a) => Ok((
                    a.keys,
                    a.config,
                    a.allow_secret,
                    a.dry_run,
                    a.path.display().to_string(),
                )),
                other => panic!("expected env unghost, got {other:?}"),
            },
            other => panic!("expected env command, got {other:?}"),
        }
    };
    assert_eq!(
        unghost(&["hyperion", "env", "unghost", "--config"]).expect("--config"),
        (vec![], true, false, false, ".env".to_owned())
    );
    assert_eq!(
        unghost(&[
            "hyperion",
            "env",
            "unghost",
            "PORT,HOST",
            "NODE_ENV",
            "--allow-secret",
            "--dry-run",
            "--file",
            ".env.local",
        ])
        .expect("keys, comma-separated and repeated"),
        (
            vec!["PORT".to_owned(), "HOST".to_owned(), "NODE_ENV".to_owned()],
            false,
            true,
            true,
            ".env.local".to_owned()
        )
    );
    assert_eq!(
        unghost(&["hyperion", "env", "unghost", "-f", "a.env", "PORT"]).expect("-f"),
        (
            vec!["PORT".to_owned()],
            false,
            false,
            false,
            "a.env".to_owned()
        )
    );
    for (argv, kind) in [
        (
            &["hyperion", "env", "unghost", "--config", "PORT"][..],
            clap::error::ErrorKind::ArgumentConflict,
        ),
        (
            &["hyperion", "env", "unghost", "--config", "--allow-secret"][..],
            clap::error::ErrorKind::ArgumentConflict,
        ),
        (
            &["hyperion", "env", "unghost", "--allow-secret"][..],
            clap::error::ErrorKind::MissingRequiredArgument,
        ),
        (
            &["hyperion", "env", "unghost", "BAD-KEY"][..],
            clap::error::ErrorKind::ValueValidation,
        ),
    ] {
        let err = unghost(argv).expect_err("invalid unghost flags must fail");
        assert_eq!(err.kind(), kind, "{argv:?}");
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
        let (composite, bindings, config_env) =
            load_env_file_vault(std::slice::from_ref(&dotenv_path), base_vault)
                .expect("load_env_file_vault on ghosted .env");
        assert!(config_env.is_empty(), "a fully ghosted file has no config");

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
DATABASE_URL=postgres://hyp_ghost:HYP_GHOST_DATABASE_URL@127.0.0.1:15432/app?sslmode=disable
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
    assert!(row("REDIS_URL").contains("unrecognized"));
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
DATABASE_URL=postgres://hyp_ghost:HYP_GHOST_DATABASE_URL@127.0.0.1:15432/db?sslmode=disable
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
DATABASE_URL=postgres://hyp_ghost:HYP_GHOST_DATABASE_URL@127.0.0.1:15432/db?sslmode=disable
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

#[cfg(unix)]
#[test]
fn env_ghost_refuses_hard_linked_dotenv_without_touching_files_or_vault() {
    let home_dir = tempdir().expect("create temp home");
    let project_dir = tempdir().expect("create temp project");
    let path = project_dir.path().join(".env");
    let alias = project_dir.path().join(".env.alias");
    let secret = "example-credential";
    let input = format!("API_TOKEN={secret}\n");
    fs::write(&path, &input).expect("write .env");
    fs::hard_link(&path, &alias).expect("hard link .env");

    let out = cli_cmd(home_dir.path(), project_dir.path())
        .args(["env", "ghost", "--all"])
        .output()
        .expect("run env ghost");

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(stderr.contains("hard-linked env file"), "{stderr}");
    assert!(stderr.contains("leave a plaintext copy behind"), "{stderr}");
    assert_no_leak(&out, &[secret], "hard-linked .env");
    assert_eq!(fs::read_to_string(&path).expect("read .env"), input);
    assert_eq!(fs::read_to_string(&alias).expect("read alias"), input);
    assert!(!home_dir.path().join("vault.enc").exists());
    assert!(!home_dir.path().join("vault.key").exists());
}

/// Asserts none of `secrets` appears in the command's stdout or stderr.
fn assert_no_leak(out: &std::process::Output, secrets: &[&str], what: &str) {
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    for secret in secrets {
        assert!(!stdout.contains(secret), "{what}: stdout leaked {secret}");
        assert!(!stderr.contains(secret), "{what}: stderr leaked {secret}");
    }
}

#[test]
fn env_unghost_restores_config_from_old_ghost_all_files() {
    use hyperion_core::SecretVault;

    let home_dir = tempdir().expect("create temp home");
    let project_dir = tempdir().expect("create temp project");

    let openai_secret = "sk-proj-unghost-e2e-Ab3dEf6hIj9kLm2nOp5q";
    let stripe_secret = "sk_live_unghost_e2e_stripe_777";
    let original = format!(
        "\
# app
PORT=3000
NODE_ENV=\"development\" # env
DATABASE_URL=postgres://localhost/app
OPENAI_API_KEY={openai_secret}
STRIPE_KEY={stripe_secret}
"
    );
    let dotenv_path = project_dir.path().join(".env");
    fs::write(&dotenv_path, &original).expect("write .env");
    let secrets = [openai_secret, stripe_secret];

    // The pre-smart-filter `hyp env ghost` ghosted every key, config included.
    let ghost = cli_cmd(home_dir.path(), project_dir.path())
        .args(["env", "ghost", "--all"])
        .output()
        .expect("run env ghost --all");
    assert!(
        ghost.status.success(),
        "{}",
        String::from_utf8_lossy(&ghost.stderr)
    );
    let all_ghosted = "\
# app
PORT=HYP_GHOST_PORT
NODE_ENV=\"HYP_GHOST_NODE_ENV\" # env
DATABASE_URL=postgres://hyp_ghost:HYP_GHOST_DATABASE_URL@127.0.0.1:15432/app?sslmode=disable
OPENAI_API_KEY=HYP_GHOST_OPENAI_API_KEY
STRIPE_KEY=HYP_GHOST_STRIPE_KEY
";
    assert_eq!(fs::read_to_string(&dotenv_path).expect("read"), all_ghosted);

    // 1. `env status` points at the fix for ghosted config, and only for config.
    let status = cli_cmd(home_dir.path(), project_dir.path())
        .args(["env", "status"])
        .output()
        .expect("run env status");
    assert!(status.status.success());
    assert_no_leak(&status, &secrets, "status");
    let status_stdout = String::from_utf8_lossy(&status.stdout);
    let row = |key: &str| {
        status_stdout
            .lines()
            .find(|l| l.trim_start().starts_with(&format!("{key} ")))
            .unwrap_or_else(|| panic!("missing {key} row:\n{status_stdout}"))
            .to_owned()
    };
    for key in ["PORT", "NODE_ENV"] {
        let row = row(key);
        assert!(row.contains("ghosted (non-secret)"), "{row}");
        assert!(row.contains("hint: hyp env unghost --config"), "{row}");
    }
    for key in ["DATABASE_URL", "OPENAI_API_KEY", "STRIPE_KEY"] {
        let row = row(key);
        assert!(row.contains("ghosted (ready)"), "{row}");
        assert!(!row.contains("unghost"), "{row}");
    }

    // 2. --dry-run plans the restore and touches nothing.
    let dry = cli_cmd(home_dir.path(), project_dir.path())
        .args(["env", "unghost", "--config", "--dry-run"])
        .output()
        .expect("run env unghost --config --dry-run");
    assert!(
        dry.status.success(),
        "{}",
        String::from_utf8_lossy(&dry.stderr)
    );
    assert_no_leak(&dry, &secrets, "dry-run");
    let dry_stdout = String::from_utf8_lossy(&dry.stdout);
    assert!(dry_stdout.contains("(dry-run)"), "{dry_stdout}");
    assert!(
        dry_stdout.contains(
            "dry-run: 2 would be restored · 3 kept ghosted · 0 already plaintext · no files modified"
        ),
        "{dry_stdout}"
    );
    let dry_row = |key: &str| {
        dry_stdout
            .lines()
            .find(|l| l.contains(&format!(" {key} ")))
            .unwrap_or_else(|| panic!("missing {key} row:\n{dry_stdout}"))
            .to_owned()
    };
    assert!(dry_row("PORT").contains("HYP_GHOST_PORT"));
    assert!(dry_row("PORT").contains("known runtime setting"));
    assert!(
        dry_row("OPENAI_API_KEY").contains("(kept ghosted: secret, known credential format)"),
        "{dry_stdout}"
    );
    assert_eq!(fs::read_to_string(&dotenv_path).expect("read"), all_ghosted);

    // 3. --config restores exactly the config values; secrets stay ghosted.
    let applied = cli_cmd(home_dir.path(), project_dir.path())
        .args(["env", "unghost", "--config"])
        .output()
        .expect("run env unghost --config");
    assert!(
        applied.status.success(),
        "{}",
        String::from_utf8_lossy(&applied.stderr)
    );
    assert_no_leak(&applied, &secrets, "unghost --config");
    let applied_stdout = String::from_utf8_lossy(&applied.stdout);
    assert!(
        applied_stdout.contains("restored 2 · kept ghosted 3 · already plaintext 0 · updated"),
        "{applied_stdout}"
    );
    assert!(
        applied_stdout.contains("--allow-secret"),
        "kept secrets should point at --allow-secret:\n{applied_stdout}"
    );
    let config_restored = "\
# app
PORT=3000
NODE_ENV=\"development\" # env
DATABASE_URL=postgres://hyp_ghost:HYP_GHOST_DATABASE_URL@127.0.0.1:15432/app?sslmode=disable
OPENAI_API_KEY=HYP_GHOST_OPENAI_API_KEY
STRIPE_KEY=HYP_GHOST_STRIPE_KEY
";
    assert_eq!(
        fs::read_to_string(&dotenv_path).expect("read"),
        config_restored
    );
    // The vault keeps every value; unghost only rewrites the file.
    let vault = open_test_vault(home_dir.path());
    assert_eq!(
        vault.get("HYP_GHOST_PORT").expect("PORT kept").expose(),
        "3000"
    );

    // Status no longer suggests unghost.
    let status = cli_cmd(home_dir.path(), project_dir.path())
        .args(["env", "status"])
        .output()
        .expect("run env status again");
    assert!(!String::from_utf8_lossy(&status.stdout).contains("unghost"));

    // Running --config again changes nothing.
    let again = cli_cmd(home_dir.path(), project_dir.path())
        .args(["env", "unghost", "--config"])
        .output()
        .expect("run env unghost --config again");
    assert!(again.status.success());
    let again_stdout = String::from_utf8_lossy(&again.stdout);
    assert!(
        again_stdout.contains("restored 0 · kept ghosted 3"),
        "{again_stdout}"
    );
    assert!(again_stdout.contains(".env unchanged"), "{again_stdout}");
}

#[cfg(unix)]
#[test]
fn env_unghost_explicit_keys_allow_secret_and_fail_closed() {
    use hyperion_core::SecretVault;

    let home_dir = tempdir().expect("create temp home");
    let project_dir = tempdir().expect("create temp project");

    let openai_secret = "sk-proj-unghost-keys-Ab3dEf6hIj9kLm2nOp5q";
    let original = format!(
        "\
PORT=3000
LOG_LEVEL=debug
OPENAI_API_KEY={openai_secret}
"
    );
    let dotenv_path = project_dir.path().join(".env.local");
    fs::write(&dotenv_path, &original).expect("write .env.local");
    let ghost = cli_cmd(home_dir.path(), project_dir.path())
        .args(["env", "ghost", ".env.local", "--all"])
        .output()
        .expect("run env ghost --all");
    assert!(ghost.status.success());
    let mut ghosted = "\
PORT=HYP_GHOST_PORT
LOG_LEVEL=HYP_GHOST_LOG_LEVEL
OPENAI_API_KEY=HYP_GHOST_OPENAI_API_KEY
"
    .to_owned();
    assert_eq!(fs::read_to_string(&dotenv_path).expect("read"), ghosted);

    // A ghost reference whose value is not in this machine's vault.
    ghosted.push_str("MISSING_TOKEN=HYP_GHOST_MISSING_TOKEN\n");
    fs::write(&dotenv_path, &ghosted).expect("add missing ref");

    let run = |args: &[&str]| {
        cli_cmd(home_dir.path(), project_dir.path())
            .args(["env", "unghost", "--file", ".env.local"])
            .args(args)
            .output()
            .expect("run env unghost")
    };

    // Every failure path changes nothing and never prints the secret.
    for (args, expected) in [
        (&[][..], "no keys to restore"),
        (
            &["OPENAI_API_KEY"][..],
            "refusing to write secret values to disk in plaintext: OPENAI_API_KEY (known credential format)",
        ),
        (
            &["PORT", "MISSING_TOKEN"][..],
            "no vault value to restore for: MISSING_TOKEN (HYP_GHOST_MISSING_TOKEN)",
        ),
        (
            &["PORT,NOPE"][..],
            "named key(s) with no value in this file: NOPE",
        ),
    ] {
        let out = run(args);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{args:?} must fail");
        assert!(stderr.contains(expected), "{args:?}: {stderr}");
        assert_no_leak(&out, &[openai_secret], "failure path");
        assert_eq!(
            fs::read_to_string(&dotenv_path).expect("read"),
            ghosted,
            "{args:?} must not modify the file"
        );
    }
    let out = run(&["OPENAI_API_KEY"]);
    assert!(String::from_utf8_lossy(&out.stderr).contains("--allow-secret"));
    let out = run(&["MISSING_TOKEN"]);
    assert!(String::from_utf8_lossy(&out.stderr).contains("hyp secret set MISSING_TOKEN"));

    // Explicit config keys restore without --allow-secret.
    let out = run(&["PORT", "LOG_LEVEL"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("restored 2 · kept ghosted 2 · already plaintext 0 · updated .env.local"),
        "{stdout}"
    );
    assert!(stdout.contains("(kept ghosted: not named)"), "{stdout}");
    assert_eq!(
        fs::read_to_string(&dotenv_path).expect("read"),
        "\
PORT=3000
LOG_LEVEL=debug
OPENAI_API_KEY=HYP_GHOST_OPENAI_API_KEY
MISSING_TOKEN=HYP_GHOST_MISSING_TOKEN
"
    );

    // --allow-secret restores the secret, warns loudly, and still never prints the value.
    let dry = run(&["OPENAI_API_KEY", "PORT", "--allow-secret", "--dry-run"]);
    assert!(dry.status.success());
    assert_no_leak(&dry, &[openai_secret], "--allow-secret --dry-run");
    let dry_stderr = String::from_utf8_lossy(&dry.stderr);
    assert!(
        dry_stderr
            .contains("would write 1 secret value(s) to .env.local in plaintext: OPENAI_API_KEY"),
        "{dry_stderr}"
    );
    assert!(
        String::from_utf8_lossy(&dry.stdout).contains("1 already plaintext"),
        "PORT is already plaintext"
    );
    assert!(
        !fs::read_to_string(&dotenv_path)
            .expect("read")
            .contains(openai_secret)
    );

    // Restoring a secret is confirmed on the controlling terminal.
    let mut restore = cli_cmd(home_dir.path(), project_dir.path());
    restore.args(["env", "unghost", "--file", ".env.local"]);
    restore.args(["OPENAI_API_KEY", "--allow-secret"]);
    let out = support::run_on_terminal(&restore, "reveal");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_no_leak(&out, &[openai_secret], "--allow-secret");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("wrote 1 secret value(s) to .env.local in plaintext: OPENAI_API_KEY"),
        "{stderr}"
    );
    assert!(stderr.contains("do not commit it"), "{stderr}");
    assert!(
        stderr.contains("hyp env ghost .env.local --only OPENAI_API_KEY"),
        "{stderr}"
    );
    assert_eq!(
        fs::read_to_string(&dotenv_path).expect("read"),
        format!(
            "\
PORT=3000
LOG_LEVEL=debug
OPENAI_API_KEY={openai_secret}
MISSING_TOKEN=HYP_GHOST_MISSING_TOKEN
"
        )
    );
    // Status now flags the restored secret as exposed.
    let status = cli_cmd(home_dir.path(), project_dir.path())
        .args(["env", "status", ".env.local"])
        .output()
        .expect("run env status");
    assert_no_leak(&status, &[openai_secret], "status");
    let status_stdout = String::from_utf8_lossy(&status.stdout);
    let openai_row = status_stdout
        .lines()
        .find(|l| l.trim_start().starts_with("OPENAI_API_KEY "))
        .expect("OPENAI_API_KEY row");
    assert!(
        openai_row.contains("plaintext (secret — exposed)"),
        "{openai_row}"
    );
    // The vault still holds the value, so re-ghosting is lossless.
    let vault = open_test_vault(home_dir.path());
    assert_eq!(
        vault
            .get("HYP_GHOST_OPENAI_API_KEY")
            .expect("secret kept in vault")
            .expose(),
        openai_secret
    );
}

#[cfg(unix)]
#[test]
fn run_passes_config_as_plaintext_and_secrets_as_placeholders() {
    let home_dir = tempdir().expect("create temp home");
    let project_dir = tempdir().expect("create temp project");

    let openai_secret = "sk-proj-run-e2e-Ab3dEf6hIj9kLm2nOp5qRs8t";
    let random_token = "Kj8mP2xQ9vR4tY7wZ3nB6cF1hL5sD0gA";
    let dotenv = format!(
        "\
PORT=3000
NODE_ENV=development
LANG=sk-SK
NEXT_PUBLIC_APP_NAME=Hyperion
OPENAI_API_KEY={openai_secret}
HOST={random_token}
"
    );
    fs::write(project_dir.path().join(".env"), &dotenv).expect("write .env");

    // A vault secret for an explicit --secret binding.
    let set = cli_cmd(home_dir.path(), project_dir.path())
        .args([
            "secret",
            "set",
            "STRIPE_API_KEY",
            "--value",
            "sk_live_run_e2e_explicit_555",
        ])
        .output()
        .expect("secret set");
    assert!(
        set.status.success(),
        "{}",
        String::from_utf8_lossy(&set.stderr)
    );

    let child_env = |out: &std::process::Output| -> Vec<String> {
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::to_owned)
            .collect()
    };
    let never_seen = [openai_secret, random_token, "sk_live_run_e2e_explicit_555"];

    // 1. Auto-loaded ./.env: config arrives as its real value, secrets as placeholders.
    let out = cli_cmd(home_dir.path(), project_dir.path())
        .args([
            "run",
            "--verbose",
            "--no-pty",
            "-s",
            "STRIPE=STRIPE_API_KEY",
            "--",
            "sh",
            "-c",
            "env",
        ])
        .output()
        .expect("hyperion run with auto .env");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let env = child_env(&out);
    for expected in [
        "PORT=3000",
        "NODE_ENV=development",
        "LANG=sk-SK",
        "NEXT_PUBLIC_APP_NAME=Hyperion",
        "OPENAI_API_KEY=HYP_GHOST_OPENAI_API_KEY",
        "HOST=HYP_GHOST_HOST",
        "STRIPE=HYP_GHOST_STRIPE_API_KEY",
    ] {
        assert!(
            env.iter().any(|l| l == expected),
            "child env missing {expected}:\n{}",
            env.join("\n")
        );
    }
    assert_no_leak(&out, &never_seen, "hyperion run");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("auto .env"), "{stderr}");
    assert!(
        stderr.contains("4 plaintext"),
        "banner names config:\n{stderr}"
    );

    // 2. An explicit --secret wins over a plaintext config value for the same variable.
    let out = cli_cmd(home_dir.path(), project_dir.path())
        .args([
            "run",
            "--no-pty",
            "-s",
            "PORT=STRIPE_API_KEY",
            "--",
            "sh",
            "-c",
            "printf '%s' \"$PORT\"",
        ])
        .output()
        .expect("hyperion run with --secret over config");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "HYP_GHOST_STRIPE_API_KEY"
    );

    // 3. An explicit --env-file goes through the same classifier.
    let elsewhere = tempdir().expect("create temp cwd without .env");
    let env_file = project_dir.path().join(".env");
    let out = cli_cmd(home_dir.path(), elsewhere.path())
        .args([
            "run",
            "--no-pty",
            "--env-file",
            env_file.to_str().expect("utf8 path"),
            "--",
            "sh",
            "-c",
            "printf '%s|%s|%s' \"$PORT\" \"$OPENAI_API_KEY\" \"$HOST\"",
        ])
        .output()
        .expect("hyperion run --env-file");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "3000|HYP_GHOST_OPENAI_API_KEY|HYP_GHOST_HOST"
    );
    assert_no_leak(&out, &never_seen, "hyperion run --env-file");
}

#[test]
fn run_hands_the_child_a_per_run_postgres_dsn_never_the_placeholder_or_real_password() {
    let home_dir = tempdir().expect("create temp home");
    let project_dir = tempdir().expect("create temp project");
    fs::write(
        project_dir.path().join(".env"),
        "DATABASE_URL=postgres://appuser:db-e2e-password@db.internal:5432/app\n\
         ANALYTICS_DATABASE_URL=postgres://reader:db-e2e-password@analytics.internal:5432/app\n",
    )
    .expect("write .env");
    let ghosted = cli_cmd(home_dir.path(), project_dir.path())
        .args(["env", "ghost"])
        .output()
        .expect("run env ghost");
    assert!(
        ghosted.status.success(),
        "{}",
        String::from_utf8_lossy(&ghosted.stderr)
    );

    let out = cli_cmd(home_dir.path(), project_dir.path())
        .args([
            "run",
            "--no-pty",
            "--",
            "sh",
            "-c",
            "printf '%s\\n%s' \"$DATABASE_URL\" \"$ANALYTICS_DATABASE_URL\"",
        ])
        .output()
        .expect("run hyperion run");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let (child_dsn, analytics_dsn) = stdout.split_once('\n').expect("two DSNs");
    let child_dsn = child_dsn.to_owned();
    let stderr = String::from_utf8_lossy(&out.stderr);

    // Same database name, different upstreams: each DSN gets its own listener and ghost user.
    let user_port = |dsn: &str| -> (String, String) {
        let rest = dsn.strip_prefix("postgres://").expect("scheme");
        let (user, rest) = rest.split_once(':').expect("user");
        let port = rest.split_once("@127.0.0.1:").expect("host").1;
        (
            user.to_owned(),
            port.split_once('/').expect("port").0.to_owned(),
        )
    };
    let (user_a, port_a) = user_port(&child_dsn);
    let (user_b, port_b) = user_port(analytics_dsn);
    assert!(user_a.starts_with("hyp_ghost_") && user_b.starts_with("hyp_ghost_"));
    assert_ne!(user_a, user_b, "{stdout}");
    assert_ne!(port_a, port_b, "{stdout}");

    let rest = child_dsn
        .strip_prefix(format!("postgres://{user_a}:").as_str())
        .unwrap_or_else(|| panic!("child DSN is not a ghost loopback DSN: {child_dsn}"));
    let (password, rest) = rest.split_once("@127.0.0.1:").expect("loopback host");
    let (port, rest) = rest.split_once('/').expect("port");
    assert!(port.parse::<u16>().is_ok_and(|p| p != 0), "{child_dsn}");
    assert_eq!(rest, "app?sslmode=disable");
    // A per-run random password: not the public placeholder name, not the real password.
    assert_eq!(password.len(), 64, "{child_dsn}");
    assert!(
        password.chars().all(|c| c.is_ascii_hexdigit()),
        "{child_dsn}"
    );
    assert!(!child_dsn.contains("HYP_GHOST_"), "{child_dsn}");
    for leak in [
        "db-e2e-password",
        "db.internal",
        "appuser",
        "analytics.internal",
        "reader",
    ] {
        assert!(!stdout.contains(leak), "child DSN leaked {leak}");
        assert!(!stderr.contains(leak), "stderr leaked {leak}");
    }
    assert!(
        !stderr.contains(password),
        "per-run password must not be printed"
    );
}

#[cfg(unix)]
#[test]
fn run_reads_env_file_from_process_substitution_and_stdin() {
    let home = tempdir().expect("home");
    let project = tempdir().expect("project");
    // The writer is slow, as `op inject` and `sops` are: the read has to wait for it.
    for script in [
        r#"exec "$HYP" run --no-pty --env-file <(sleep 1; echo PORT=4321) -- sh -c 'printf %s "$PORT"'"#,
        r#"(sleep 1; echo PORT=4321) | "$HYP" run --no-pty --env-file /dev/stdin -- sh -c 'printf %s "$PORT"'"#,
    ] {
        let out = Command::new("bash")
            .args(["-c", script])
            .current_dir(project.path())
            .env("HYP", hyperion_bin())
            .env("HYPERION_HOME", home.path())
            .env(DISABLE_KEYRING_ENV, "1")
            .env(NO_POPUP_ENV, "1")
            .output()
            .expect("run bash");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stderr}");
        assert_eq!(String::from_utf8_lossy(&out.stdout), "4321", "{stderr}");
    }
}
