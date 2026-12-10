use super::*;

fn parse(args: &[&str]) -> Cli {
    let argv = std::iter::once("hyp").chain(args.iter().copied());
    Cli::try_parse_invocation(argv.map(OsString::from).collect())
        .unwrap_or_else(|err| panic!("{args:?}: {err}"))
}

fn run(args: &[&str]) -> RunArgs {
    let Command::Run(args) = parse(args).command else {
        panic!("expected run command");
    };
    args
}

#[test]
fn desktop_notifications_are_opt_in_for_run_and_gateway() {
    assert!(run(&["run", "--notify-desktop", "--", "claude"]).notify_desktop);
    assert!(run(&["--notify-desktop", "claude"]).notify_desktop);
    assert!(!run(&["run", "--", "claude", "--notify-desktop"]).notify_desktop);
    assert!(
        matches!(parse(&["gateway", "--notify-desktop"]).command, Command::Gateway(args) if args.notify_desktop)
    );
    assert!(matches!(parse(&["gateway"]).command, Command::Gateway(args) if !args.notify_desktop));
    let Command::Up(args) = parse(&["up", "--gateway", "--notify-desktop"]).command else {
        panic!("expected up command");
    };
    assert!(GatewayArgs::from(args).notify_desktop);
}

#[test]
fn shorthand_accepts_run_flags_before_the_child() {
    let args = run(&["--strict", "claude"]);
    assert!(args.strict);
    assert_eq!(args.cmd, ["claude"]);

    let args = run(&[
        "-S",
        "--scope",
        "github:read",
        "--ttl",
        "1h",
        "claude",
        "--help",
        "--scope",
        "child",
    ]);
    assert!(args.strict);
    assert_eq!(args.lease_scopes, [CapabilityScope::GithubRead]);
    assert_eq!(args.lease_ttl, Some(Duration::from_secs(3600)));
    assert_eq!(args.cmd, ["claude", "--help", "--scope", "child"]);

    let args = run(&["--scope=github:read", "--ttl", "1h", "claude"]);
    assert!(!args.strict);
    assert_eq!(args.lease_scopes, [CapabilityScope::GithubRead]);
    assert_eq!(args.lease_ttl, Some(Duration::from_secs(3600)));

    let args = run(&["--no-sandbox", "claude"]);
    assert!(args.no_sandbox);
    assert!(!args.strict && !args.sandbox_agent);

    let args = run(&["--aws", "--ssh-agent", "claude"]);
    assert!(args.aws && args.ssh_agent);
    assert_eq!(args.cmd, ["claude"]);
}

#[test]
fn push_parses_in_shorthand_and_explicit_run() {
    let args = run(&[
        "--push",
        "vercel",
        "env",
        "add",
        "GEMINI_API_KEY",
        "production",
    ]);
    assert!(args.push);
    assert_eq!(
        args.cmd,
        ["vercel", "env", "add", "GEMINI_API_KEY", "production"]
    );

    let args = run(&[
        "run",
        "--push",
        "--",
        "fly",
        "secrets",
        "set",
        "KEY=HYP_GHOST_KEY",
    ]);
    assert!(args.push);
    assert_eq!(args.cmd, ["fly", "secrets", "set", "KEY=HYP_GHOST_KEY"]);

    let args = run(&["run", "--", "fly", "--push"]);
    assert!(!args.push);
    assert_eq!(args.cmd, ["fly", "--push"]);
}

#[test]
fn secret_export_parses_a_required_name() {
    assert!(matches!(
        parse(&["secret", "export", "HYP_GHOST_STRIPE_KEY"]).command,
        Command::Secret(SecretArgs { command: SecretCommand::Export(args) })
            if args.name == "HYP_GHOST_STRIPE_KEY"
    ));
    assert!(Cli::try_parse_from(["hyp", "secret", "export"]).is_err());
}

#[test]
fn shorthand_preserves_globals_legacy_flags_and_child_passthrough() {
    for dir in [&["--dir", "/tmp/hyp"][..], &["--dir=/tmp/hyp"][..]] {
        let mut argv = dir.to_vec();
        argv.extend([
            "-sAPI_KEY=VAULT_KEY",
            "--lease-scope",
            "github:read",
            "--lease-ttl=30m",
            "--proxy-addr=127.0.0.1:9345",
            "--",
            "status",
            "--dir",
            "child",
        ]);
        let cli = parse(&argv);
        assert_eq!(cli.dir.as_deref(), Some(Path::new("/tmp/hyp")));
        let Command::Run(args) = cli.command else {
            panic!("expected run");
        };
        assert_eq!(args.secrets, ["API_KEY=VAULT_KEY"]);
        assert_eq!(args.lease_scopes, [CapabilityScope::GithubRead]);
        assert_eq!(args.lease_ttl, Some(Duration::from_secs(1800)));
        assert_eq!(args.proxy_addr.port(), 9345);
        assert_eq!(args.cmd, ["status", "--dir", "child"]);
    }

    assert!(matches!(
        parse(&["claude", "--strict", "--dir", "child"]).command,
        Command::External(cmd) if cmd == ["claude", "--strict", "--dir", "child"]
    ));
    assert!(matches!(
        parse(&["--dir", "/tmp/hyp", "doctor", "--json"]).command,
        Command::Doctor(args) if args.json
    ));
    let args = run(&["run", "--sandbox-agent", "--", "claude", "--flag"]);
    assert!(args.sandbox_agent);
    assert_eq!(args.cmd, ["claude", "--flag"]);
}

#[test]
fn shorthand_accepts_leading_verbose_with_or_without_dir() {
    for globals in [
        &["-v"][..],
        &["--verbose", "--dir", "/tmp"][..],
        &["--dir", "/tmp", "-v"][..],
        &["--dir=/tmp", "--verbose"][..],
    ] {
        let mut argv = globals.to_vec();
        argv.extend(["-S", "echo", "hi"]);
        let cli = parse(&argv);
        assert!(cli.verbose);
        if globals.len() > 1 {
            assert_eq!(cli.dir.as_deref(), Some(Path::new("/tmp")));
        }
        let Command::Run(args) = cli.command else {
            panic!("expected run");
        };
        assert!(args.strict);
        assert_eq!(args.cmd, ["echo", "hi"]);
    }
}

#[test]
fn shorthand_displays_run_help_after_leading_verbose() {
    let argv = ["hyp", "-v", "-S", "--help"].map(OsString::from);
    let err = Cli::try_parse_invocation(argv.into()).expect_err("expected run help");
    assert_eq!(err.kind(), ErrorKind::DisplayHelp);
    assert!(err.to_string().contains("Usage: hyp run"));
}

#[test]
fn shorthand_rejects_invalid_run_options() {
    for (args, kind) in [
        (&["--strict"][..], ErrorKind::MissingRequiredArgument),
        (
            &["--strict", "--misspelled", "claude"][..],
            ErrorKind::UnknownArgument,
        ),
        (
            &["--ttl", "1h", "claude"][..],
            ErrorKind::MissingRequiredArgument,
        ),
        (
            &["--no-sandbox", "-S", "claude"][..],
            ErrorKind::ArgumentConflict,
        ),
        (
            &["--scope", "invalid", "claude"][..],
            ErrorKind::ValueValidation,
        ),
    ] {
        let argv = std::iter::once("hyp").chain(args.iter().copied());
        let err = Cli::try_parse_invocation(argv.map(OsString::from).collect())
            .expect_err("invalid shorthand must fail");
        assert_eq!(err.kind(), kind, "{args:?}: {err}");
    }
}

#[test]
fn env_share_and_import_keep_legacy_routes() {
    for route in [["env", "share"], ["lease", "share"]] {
        let mut argv = route.to_vec();
        argv.extend([
            "--keys",
            "PORT,API_KEY",
            "--to",
            "recipient.pub",
            "--ttl",
            "1h",
        ]);
        let args = match parse(&argv).command {
            Command::Env(EnvArgs {
                command: EnvCommand::Share(args),
            })
            | Command::Lease(LeaseArgs {
                command: LeaseCommand::Share(args),
            }) => args,
            other => panic!("expected share, got {other:?}"),
        };
        assert_eq!(args.keys, ["PORT", "API_KEY"]);
        assert_eq!(args.to.as_deref(), Some("recipient.pub"));
        assert_eq!(args.ttl, Duration::from_secs(3600));
    }

    // Ergonomic shorthand: `hyp env share @alice` defaults TTL to 24h and keys to cwd .env.
    match parse(&["env", "share", "@alice"]).command {
        Command::Env(EnvArgs {
            command: EnvCommand::Share(args),
        }) => {
            assert_eq!(args.recipient.as_deref(), Some("@alice"));
            assert!(args.to.is_none());
            assert!(args.keys.is_empty());
            assert_eq!(args.ttl, Duration::from_secs(24 * 3600));
        }
        other => panic!("expected env share shorthand, got {other:?}"),
    }

    // Ergonomic shorthand: `hyp env import team.hyp-lease` without `--from-bundle`.
    match parse(&["env", "import", "team.hyp-lease"]).command {
        Command::Env(EnvArgs {
            command: EnvCommand::Hydrate(args),
        }) => {
            assert_eq!(args.bundle.as_deref(), Some(Path::new("team.hyp-lease")));
            assert!(args.from_bundle.is_none());
            assert!(args.file.is_none());
        }
        other => panic!("expected env import shorthand, got {other:?}"),
    }

    for verb in ["import", "hydrate"] {
        assert!(matches!(
            parse(&["env", verb, "--file", ".env.sample", "--from-doppler"]).command,
            Command::Env(EnvArgs { command: EnvCommand::Hydrate(args) })
                if args.from_doppler && args.file.as_deref() == Some(Path::new(".env.sample"))
        ));
    }
}

#[test]
fn list_aliases_and_webhook_secrets() {
    for verb in ["ls", "list"] {
        assert!(matches!(
            parse(&["secret", verb]).command,
            Command::Secret(SecretArgs {
                command: SecretCommand::List
            })
        ));
        assert!(matches!(
            parse(&["lease", verb, "--all", "--json"]).command,
            Command::Lease(LeaseArgs { command: LeaseCommand::List(args) })
                if args.all && args.json
        ));
    }
    for argv in [
        &["secret", "set", "--webhook"][..],
        &["secret", "set", "--webhook", "--from-stdin"][..],
    ] {
        assert!(matches!(
            parse(argv).command,
            Command::Secret(SecretArgs { command: SecretCommand::Set(args) })
                if args.webhook && args.from_stdin == argv.contains(&"--from-stdin")
        ));
    }
    assert!(matches!(
        parse(&["secret", "rm", "--webhook"]).command,
        Command::Secret(SecretArgs { command: SecretCommand::Rm(args) }) if args.webhook
    ));
    assert!(matches!(
        parse(&["notify", "set-secret", "--from-stdin"]).command,
        Command::Notify(NotifyArgs { command: NotifyCommand::SetSecret(args) }) if args.from_stdin
    ));
    assert!(matches!(
        parse(&["notify", "rm-secret"]).command,
        Command::Notify(NotifyArgs {
            command: NotifyCommand::RmSecret
        })
    ));
    for argv in [
        &["hyp", "secret", "set"][..],
        &["hyp", "secret", "rm"][..],
        &["hyp", "secret", "set", "NAME", "--webhook"][..],
        &["hyp", "secret", "rm", "NAME", "--webhook"][..],
    ] {
        assert!(Cli::try_parse_from(argv).is_err(), "{argv:?}");
    }
}

#[test]
fn mcp_serve_and_adapter_commands() {
    let control = "http://127.0.0.1:9118";
    let bare = parse(&["mcp", "--control-url", control]);
    assert!(matches!(
        bare.command,
        Command::Mcp(args) if args.command.is_none() && args.control_url == control
    ));
    assert!(matches!(parse(&["mcp"]).command, Command::Mcp(args) if args.command.is_none()));
    assert!(matches!(
        parse(&["mcp", "serve", "--control-url", control]).command,
        Command::Mcp(args) if matches!(args.command, Some(McpCommand::Serve)) && args.control_url == control
    ));
    assert!(matches!(
        parse(&["mcp", "install", "claude", "--apply", "--control-url", control]).command,
        Command::Mcp(args)
            if matches!(args.command, Some(McpCommand::Install { harness: HarnessKind::Claude, apply: true }))
                && args.control_url == control
    ));
    assert!(matches!(
        parse(&["mcp", "print", "codex"]).command,
        Command::Mcp(args)
            if matches!(args.command, Some(McpCommand::Print { harness: HarnessKind::Codex }))
    ));
    assert!(matches!(
        parse(&["mcp", "detect"]).command,
        Command::Mcp(args) if matches!(args.command, Some(McpCommand::Detect))
    ));
    for argv in [
        &["adapter", "install", "claude", "--control-url", control][..],
        &["adapter", "show", "codex"][..],
        &["adapter", "detect"][..],
    ] {
        assert!(matches!(parse(argv).command, Command::Adapter(_)));
    }
}

#[test]
fn shell_commands_keep_legacy_routes() {
    use crate::hook_cmd::HookShell;

    assert!(matches!(
        parse(&["shell", "hook", "zsh"]).command,
        Command::Shell { command: ShellCommand::Hook(args) } if args.shell == HookShell::Zsh
    ));
    assert!(matches!(
        parse(&["shell", "completion", "bash", "--bin", "hyperion"]).command,
        Command::Shell { command: ShellCommand::Completion(args) }
            if args.shell == clap_complete::Shell::Bash && args.bin_name == "hyperion"
    ));
    assert!(matches!(
        parse(&["shell", "init", "fish"]).command,
        Command::Shell { command: ShellCommand::Init(args) } if args.shell == HookShell::Fish
    ));
    assert!(matches!(
        parse(&["hook", "zsh"]).command,
        Command::Hook(args) if args.shell == HookShell::Zsh
    ));
    assert!(matches!(
        parse(&["completion", "elvish"]).command,
        Command::Completion(args) if args.shell == clap_complete::Shell::Elvish && args.bin_name == "hyp"
    ));
}

#[test]
fn unified_flags_parse_with_new_and_legacy_names() {
    let address = "127.0.0.1:9123";
    for listen in ["--listen", "--proxy-addr"] {
        assert!(matches!(
            parse(&["up", listen, address]).command,
            Command::Up(args) if !args.gateway && args.proxy_addr.port() == 9123
        ));
        let Command::Up(args) = parse(&["up", "--gateway", listen, address]).command else {
            panic!("expected up --gateway");
        };
        assert!(args.gateway);
        assert_eq!(
            GatewayArgs::from(args).listen,
            Some(address.parse().expect("address"))
        );
        assert!(matches!(
            parse(&["gateway", listen, address]).command,
            Command::Gateway(args) if args.listen.is_some_and(|addr| addr.port() == 9123)
        ));
        assert_eq!(
            run(&["run", listen, address, "--", "claude"])
                .proxy_addr
                .port(),
            9123
        );
    }
    for (scope, ttl, listen) in [
        ("--scope", "--ttl", "--listen"),
        ("--lease-scope", "--lease-ttl", "--proxy-addr"),
    ] {
        assert!(matches!(
            parse(&["docker", "run", scope, "github:read", ttl, "1h", listen, address, "--", "--rm", "alpine"]).command,
            Command::Docker(DockerArgs { command: DockerCommand::Run(args) })
                if args.lease_scopes == [CapabilityScope::GithubRead]
                    && args.lease_ttl == Duration::from_secs(3600)
                    && args.listen.port() == 9123
                    && args.docker_args == ["--rm", "alpine"]
        ));
        assert!(matches!(
            parse(&["lease", "mint", "--subject", "agent", scope, "github:read", ttl, "1h"]).command,
            Command::Lease(LeaseArgs { command: LeaseCommand::Mint(args) })
                if args.scopes == [CapabilityScope::GithubRead]
                    && args.ttl == Duration::from_secs(3600)
        ));
    }
}

#[test]
fn unghost_distinguishes_paths_from_legacy_keys() {
    for (argv, path, keys, config) in [
        (&["--config", ".env.local"][..], ".env.local", &[][..], true),
        (
            &[".env.local", "KEY1,KEY2"][..],
            ".env.local",
            &["KEY1", "KEY2"][..],
            false,
        ),
        (
            &["KEY1", "KEY2", "config/envfile"][..],
            "config/envfile",
            &["KEY1", "KEY2"][..],
            false,
        ),
        (
            &["KEY1", "KEY2", "-f", "custom.env"][..],
            "custom.env",
            &["KEY1", "KEY2"][..],
            false,
        ),
        (
            &["--config", "--file", "envfile"][..],
            "envfile",
            &[][..],
            true,
        ),
    ] {
        let mut full = vec!["env", "unghost"];
        full.extend(argv);
        assert!(matches!(
            parse(&full).command,
            Command::Env(EnvArgs { command: EnvCommand::Unghost(args) })
                if args.keys == keys && args.path == Path::new(path) && args.config == config
        ));
    }
    for (argv, expected) in [
        (
            &["--config", ".env", "-f", "custom.env"][..],
            ErrorKind::ArgumentConflict,
        ),
        (
            &["--config", ".env", "other.env"][..],
            ErrorKind::ArgumentConflict,
        ),
        (&["--config", "KEY1"][..], ErrorKind::ArgumentConflict),
        (
            &["--allow-secret", ".env"][..],
            ErrorKind::MissingRequiredArgument,
        ),
        (&["BAD-KEY"][..], ErrorKind::ValueValidation),
    ] {
        let mut full = vec!["hyp", "env", "unghost"];
        full.extend(argv);
        let err = Cli::try_parse_from(&full).expect_err("invalid unghost arguments");
        assert_eq!(err.kind(), expected, "{argv:?}: {err}");
    }
}

#[test]
fn hidden_commands_and_flags_stay_callable() {
    let mut root = Cli::command();
    let help = root.render_long_help().to_string();
    for name in [
        "prompt",
        "notify",
        "adapter",
        "hook",
        "completion",
        "version",
        "init",
        "status",
        "policy",
        "update",
        "uninstall",
    ] {
        assert!(
            root.find_subcommand(name)
                .expect("registered command")
                .is_hide_set(),
            "{name}"
        );
        assert!(
            !help
                .lines()
                .any(|line| line.split_whitespace().next() == Some(name)),
            "{help}"
        );
    }
    assert!(matches!(
        parse(&["prompt", "esc_123", "--url", "http://127.0.0.1:8788"]).command,
        Command::Prompt(_)
    ));
    assert!(matches!(parse(&["version", "--json"]).command, Command::Version(args) if args.json));
    for version in ["--version", "-V"] {
        assert_eq!(
            Cli::try_parse_from(["hyp", version])
                .expect_err("version display")
                .kind(),
            ErrorKind::DisplayVersion
        );
    }
    for argv in [
        &["init", "--force"][..],
        &["status", "--json"][..],
        &["policy", "status"][..],
        &["update", "--check"][..],
        &["uninstall", "--dry-run"][..],
    ] {
        parse(argv);
        let with_system: Vec<_> = std::iter::once("system")
            .chain(argv.iter().copied())
            .collect();
        assert!(matches!(
            parse(&with_system).command,
            Command::System { .. }
        ));
    }
    assert!(
        !root
            .find_subcommand_mut("run")
            .expect("run command")
            .render_long_help()
            .to_string()
            .contains("--sandbox-agent")
    );
}
