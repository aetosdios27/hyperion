#![forbid(unsafe_code)]
//! End-to-end: what a launch does with `.env` files, and what it says when it cannot.

#[cfg(unix)]
mod unix {
    use std::fs;
    use std::io::Write;
    use std::os::unix::process::CommandExt;
    use std::path::Path;
    use std::process::{Command, Output, Stdio};

    use hyperion_cli::popup::NO_POPUP_ENV;
    use hyperion_cli::storage::{DISABLE_KEYRING_ENV, NO_ENV_FILE_ENV};
    use serde_json::Value;
    use tempfile::{TempDir, tempdir};

    struct Project {
        tmp: TempDir,
    }

    impl Project {
        fn new(files: &[(&str, &str)]) -> Self {
            let tmp = tempdir().expect("tempdir");
            fs::create_dir_all(tmp.path().join("work")).expect("work dir");
            for (name, content) in files {
                fs::write(tmp.path().join("work").join(name), content).expect("write env file");
            }
            Self { tmp }
        }

        fn home(&self) -> std::path::PathBuf {
            self.tmp.path().join("home")
        }

        fn cmd(&self) -> Command {
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyperion"));
            // A background process group, so nothing here can prompt on the terminal that
            // `cargo test` was started from.
            cmd.process_group(0)
                .current_dir(self.tmp.path().join("work"))
                .env("HYPERION_HOME", self.home())
                .env(DISABLE_KEYRING_ENV, "1")
                .env(NO_POPUP_ENV, "1")
                .env_remove(NO_ENV_FILE_ENV)
                .env_remove("HYPERION_ACTIVE");
            cmd
        }

        fn run(&self, args: &[&str]) -> Output {
            self.cmd().args(args).output().expect("run hyperion")
        }

        fn set_secret(&self, name: &str, value: &str) {
            let mut child = self
                .cmd()
                .args(["secret", "set", name, "--from-stdin"])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .spawn()
                .expect("spawn secret set");
            child
                .stdin
                .take()
                .expect("stdin")
                .write_all(value.as_bytes())
                .expect("write secret");
            assert!(child.wait().expect("secret set").success());
        }
    }

    fn stdout(out: &Output) -> String {
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    fn stderr(out: &Output) -> String {
        String::from_utf8_lossy(&out.stderr).into_owned()
    }

    /// Prints `NAME=value` for each variable the child received.
    const SHOW: &str = r#"for k in PORT NODE_ENV DEBUG FEATURE_FLAG PASSWORD API_KEY HANDLE ONLY_BASE; do eval "v=\${$k-<unset>}"; echo "$k=$v"; done"#;

    #[test]
    fn launch_passes_plain_config_and_ghosts_the_rest() {
        let project = Project::new(&[(
            ".env",
            "PORT=3000\nNODE_ENV=development\nDEBUG=1\nFEATURE_FLAG=false\n\
             PASSWORD=false\nAPI_KEY=sk_live_never_leak_me\nHANDLE=never_leak_me_either\n",
        )]);

        let out = project.run(&["run", "--", "sh", "-c", SHOW]);
        assert!(out.status.success(), "{}", stderr(&out));
        assert_eq!(
            stdout(&out),
            "PORT=3000\nNODE_ENV=development\nDEBUG=1\nFEATURE_FLAG=HYP_GHOST_FEATURE_FLAG\n\
             PASSWORD=HYP_GHOST_PASSWORD\nAPI_KEY=HYP_GHOST_API_KEY\n\
             HANDLE=HYP_GHOST_HANDLE\nONLY_BASE=<unset>\n"
        );
        assert!(!stderr(&out).contains("never_leak_me"));
    }

    #[test]
    fn a_variant_env_file_replaces_dot_env_and_is_never_picked_silently() {
        let base = "NODE_ENV=base\nONLY_BASE=1\n";
        let staging = "NODE_ENV=staging\nAPI_KEY=sk_live_never_leak_me\n";
        let project = Project::new(&[(".env", base), (".env.staging", staging)]);

        // Both the `run` form and the bare shorthand load the variant and nothing from `.env`.
        for args in [
            &["run", "--env-file", ".env.staging", "--", "sh", "-c", SHOW][..],
            &["--env-file", ".env.staging", "sh", "-c", SHOW][..],
        ] {
            let out = project.run(args);
            assert!(out.status.success(), "{}", stderr(&out));
            let seen = stdout(&out);
            assert!(seen.contains("NODE_ENV=staging\n"), "{seen}");
            assert!(seen.contains("API_KEY=HYP_GHOST_API_KEY\n"), "{seen}");
            assert!(seen.contains("ONLY_BASE=<unset>\n"), "{seen}");
        }

        // With only variants present, nothing is guessed and the launch says so.
        let project = Project::new(&[(".env.development", staging), (".env.staging", staging)]);
        let out = project.run(&["run", "--", "sh", "-c", SHOW]);
        assert!(out.status.success(), "{}", stderr(&out));
        assert!(
            stdout(&out).contains("NODE_ENV=<unset>\n"),
            "{}",
            stdout(&out)
        );
        let said = stderr(&out);
        assert!(
            said.contains(".env.development, .env.staging are not loaded")
                && said.contains("--env-file .env.development"),
            "{said}"
        );

        // Ghosting a variant tells the user the flag the next run needs.
        let out = project.run(&["env", "ghost", ".env.staging"]);
        assert!(out.status.success(), "{}", stderr(&out));
        assert!(
            stdout(&out).contains("hyp --env-file .env.staging npm run dev"),
            "{}",
            stdout(&out)
        );
    }

    #[test]
    fn parse_errors_name_file_line_and_variable_in_launch_and_doctor() {
        let broken = "PORT=3000\nAPI_KEY=\"sk_live_never_leak_me\n";
        let project = Project::new(&[(".env", broken)]);
        let located = ".env:2: unterminated \" quote at line 2 (variable API_KEY)";

        let auto = project.run(&["run", "--", "sh", "-c", "true"]);
        assert!(auto.status.success(), "{}", stderr(&auto));
        assert!(stderr(&auto).contains(located), "{}", stderr(&auto));
        assert!(stderr(&auto).contains("none of its variables were loaded"));

        let explicit = project.run(&["run", "--env-file", ".env", "--", "sh", "-c", "true"]);
        assert!(!explicit.status.success());
        assert!(stderr(&explicit).contains(located), "{}", stderr(&explicit));

        let doctor = project.run(&["doctor", "--json"]);
        let messages = check_messages(&doctor, "dotenv");
        assert!(messages.iter().any(|m| m.contains(located)), "{messages:?}");

        for out in [auto, explicit, doctor] {
            assert!(!stdout(&out).contains("never_leak_me"));
            assert!(!stderr(&out).contains("never_leak_me"));
        }
    }

    #[test]
    fn missing_and_expired_secrets_are_named_in_launch_status_and_doctor() {
        let project = Project::new(&[(
            ".env.staging",
            "PORT=3000\nGONE_KEY=HYP_GHOST_GONE\nOLD_KEY=HYP_GHOST_LEASED\n",
        )]);
        project.set_secret("LEASED", "sk_live_never_leak_me");
        fs::write(
            project.home().join("secret-expiries.json"),
            r#"{"HYP_GHOST_LEASED":1000}"#,
        )
        .expect("expire the lease");

        let launch = project.run(&[
            "run",
            "--env-file",
            ".env.staging",
            "--",
            "sh",
            "-c",
            "true",
        ]);
        assert!(launch.status.success(), "{}", stderr(&launch));
        let said = stderr(&launch);
        for line in [
            "GONE_KEY (.env.staging:2): secret GONE is not in the vault",
            "OLD_KEY (.env.staging:3): secret LEASED has expired",
        ] {
            assert!(said.contains(line), "missing `{line}` in:\n{said}");
        }

        let flag = project.run(&["run", "--secret", "X=LEASED", "--", "sh", "-c", "true"]);
        assert!(!flag.status.success());
        assert!(
            stderr(&flag).contains("secret LEASED has expired"),
            "{}",
            stderr(&flag)
        );

        let status = project.run(&["env", "status", ".env.staging"]);
        assert!(
            stdout(&status).contains("expired in vault"),
            "{}",
            stdout(&status)
        );

        let doctor = project.run(&["doctor", "--json"]);
        let messages = check_messages(&doctor, "dotenv");
        for part in [
            "missing from the vault: GONE_KEY (.env.staging:2)",
            "expired secret: OLD_KEY (.env.staging:3)",
        ] {
            assert!(messages.iter().any(|m| m.contains(part)), "{messages:?}");
        }
        let expiry = check_messages(&doctor, "secret_expiry");
        assert!(expiry.iter().any(|m| m.contains("LEASED")), "{expiry:?}");

        for out in [launch, flag, status, doctor] {
            assert!(!stdout(&out).contains("never_leak_me"));
            assert!(!stderr(&out).contains("never_leak_me"));
        }
    }

    #[test]
    fn an_unreadable_vault_is_reported_not_treated_as_fine() {
        let project = Project::new(&[(".env", "API_KEY=HYP_GHOST_OPENAI\n")]);
        project.set_secret("OPENAI", "sk_live_never_leak_me");
        corrupt(&project.home().join("vault.enc"));

        let launch = project.run(&["run", "--", "sh", "-c", "true"]);
        let said = stderr(&launch);
        assert!(
            said.contains("API_KEY (.env:1): could not read secret OPENAI"),
            "{said}"
        );

        let doctor = project.run(&["doctor", "--json"]);
        let messages = check_messages(&doctor, "dotenv");
        assert!(
            messages
                .iter()
                .any(|m| m.contains("vault lookup failed: API_KEY (.env:1)")),
            "{messages:?}"
        );
    }

    fn corrupt(vault: &Path) {
        fs::write(vault, [0u8; 64]).expect("corrupt vault");
    }

    fn check_messages(out: &Output, id: &str) -> Vec<String> {
        let report: Value = serde_json::from_slice(&out.stdout).expect("doctor json");
        report["checks"]
            .as_array()
            .expect("checks")
            .iter()
            .filter(|check| check["id"] == id)
            .filter_map(|check| check["message"].as_str().map(str::to_owned))
            .collect()
    }
}
