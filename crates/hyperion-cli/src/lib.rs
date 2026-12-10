#![forbid(unsafe_code)]

pub mod adapter;
pub mod aws_env;
pub mod cli;
pub mod commands;
pub mod docker_cmd;
pub mod doctor_deep;
pub mod dotenv;
pub mod env_cmd;
pub mod gateway_cmd;
pub mod hook_cmd;
pub mod hydrate_cmd;
pub mod hypi;
pub mod lease_cmd;
pub mod mcp;
pub mod plain;
pub mod policy_cmd;
pub mod popup;
pub mod prompt;
pub mod pty;
pub mod redis_ghost;
mod reveal;
pub mod sandbox;
pub mod sandbox_macos;
pub mod sandbox_net;
#[cfg(unix)]
pub mod sandbox_relay;
pub mod ssh_agent_cmd;
pub mod storage;
pub mod term;
pub mod tunnel;
pub mod ui;
mod uninstall_cmd;
pub mod update_cmd;
pub mod ux_cmd;

/// Shared CLI entrypoint invoked by both the `hyperion` and `hyp` binaries.
pub fn run_main() -> std::process::ExitCode {
    use std::process::ExitCode;

    use tracing_subscriber::EnvFilter;

    // Read the local UTC offset while the process is still single-threaded; the `time`
    // crate refuses to do so once the async runtime has spawned worker threads.
    term::init_local_offset();

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .init();

    let raw_args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    // `--strict` re-exec: apply the sandbox and exec the agent before anything else runs.
    if let Some(code) = raw_args
        .get(1)
        .and_then(|sub| sandbox::internal_main(sub, raw_args.get(2..).unwrap_or_default()))
    {
        return code;
    }
    let bin_name = ux_cmd::display_bin_name(raw_args.first().and_then(|s| s.to_str()));
    if raw_args.len() <= 1 {
        use std::io::IsTerminal;
        if std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
            return match hypi::run_interactive_butler(raw_args.first().and_then(|s| s.to_str())) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    term::print_error(&err);
                    ExitCode::FAILURE
                }
            };
        }
        ux_cmd::print_root_help(raw_args.first().and_then(|s| s.to_str()));
        return ExitCode::SUCCESS;
    }
    if raw_args.len() == 2 && raw_args[1].to_str() == Some("-h") {
        ux_cmd::print_root_help(raw_args.first().and_then(|s| s.to_str()));
        return ExitCode::SUCCESS;
    }
    if raw_args.len() == 2 && matches!(raw_args[1].to_str(), Some("--help" | "help")) {
        ux_cmd::print_root_help_long(raw_args.first().and_then(|s| s.to_str()));
        return ExitCode::SUCCESS;
    }

    let cli = match cli::Cli::try_parse_invocation(raw_args) {
        Ok(cli) => cli,
        Err(err) => {
            if let Some(code) = try_print_friendly_parse_error(&err, bin_name) {
                return code;
            }
            err.exit();
        }
    };
    #[cfg(target_os = "macos")]
    if matches!(&cli.command, cli::Command::Run(args) if args.strict)
        && let Err(err) = sandbox_macos::protect_inherited_descriptors()
    {
        term::print_error(&err);
        return ExitCode::from(sandbox::SANDBOX_SETUP_FAILED_EXIT);
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => {
            term::print_error(&anyhow::Error::new(err).context("failed to start async runtime"));
            return ExitCode::FAILURE;
        }
    };

    match runtime.block_on(commands::run_cli(cli)) {
        Ok(code) => code,
        Err(err) => {
            term::print_error(&err);
            if sandbox::is_strict_setup_error(&err) {
                return ExitCode::from(sandbox::SANDBOX_SETUP_FAILED_EXIT);
            }
            ExitCode::FAILURE
        }
    }
}

fn try_print_friendly_parse_error(err: &clap::Error, bin: &str) -> Option<std::process::ExitCode> {
    use clap::error::ErrorKind;
    use std::process::ExitCode;

    let rendered = err.to_string();
    match err.kind() {
        ErrorKind::MissingSubcommand
            if rendered.contains("requires a subcommand but one was not provided") =>
        {
            anstream::eprintln!(
                "  {} {}",
                term::paint(term::ERR, "✗"),
                term::paint(term::BOLD, "missing subcommand or command to run")
            );
            anstream::eprintln!(
                "    {}  {bin} env ghost  ·  {bin} npm run dev  ·  {bin} doctor",
                term::paint(term::DIM, "examples")
            );
            anstream::eprintln!(
                "    {}  run `{bin} --help` for all commands",
                term::paint(term::DIM, "hint")
            );
            Some(ExitCode::from(2))
        }
        ErrorKind::MissingRequiredArgument if rendered.contains("<CMD>...") => {
            anstream::eprintln!(
                "  {} {}",
                term::paint(term::ERR, "✗"),
                term::paint(term::BOLD, "missing command to run")
            );
            anstream::eprintln!(
                "    {}  {bin} [run flags] <command> [args...]",
                term::paint(term::DIM, "usage")
            );
            anstream::eprintln!(
                "    {}  {bin} npm run dev  ·  {bin} bun dev  ·  {bin} -S bash",
                term::paint(term::DIM, "examples")
            );
            anstream::eprintln!(
                "    {}  run `{bin} run --help` for all options",
                term::paint(term::DIM, "hint")
            );
            Some(ExitCode::from(2))
        }
        ErrorKind::MissingRequiredArgument if rendered.contains("<SHELL>") => {
            anstream::eprintln!(
                "  {} {}",
                term::paint(term::ERR, "✗"),
                term::paint(term::BOLD, "missing target shell")
            );
            anstream::eprintln!("    {}  bash, zsh, fish", term::paint(term::DIM, "shells"));
            anstream::eprintln!(
                "    {}  eval \"$({bin} shell init zsh)\"",
                term::paint(term::DIM, "example")
            );
            Some(ExitCode::from(2))
        }
        ErrorKind::MissingRequiredArgument if rendered.contains("<HARNESS>") => {
            anstream::eprintln!(
                "  {} {}",
                term::paint(term::ERR, "✗"),
                term::paint(term::BOLD, "missing client name")
            );
            anstream::eprintln!(
                "    {}  claude, codex, opencode, cursor, vscode, t3code, antigravity",
                term::paint(term::DIM, "clients")
            );
            anstream::eprintln!(
                "    {}  {bin} mcp detect  ·  {bin} mcp install cursor --apply",
                term::paint(term::DIM, "examples")
            );
            Some(ExitCode::from(2))
        }
        ErrorKind::MissingRequiredArgument
            if rendered.contains("--subject <NAME>") && rendered.contains("--scope <SCOPE>") =>
        {
            anstream::eprintln!(
                "  {} {}",
                term::paint(term::ERR, "✗"),
                term::paint(term::BOLD, "missing required flags: --subject and --scope")
            );
            anstream::eprintln!(
                "    {}  {bin} lease mint --subject ci-bot --scope github:read --ttl 1h",
                term::paint(term::DIM, "example")
            );
            anstream::eprintln!(
                "    {}  run `{bin} lease mint --help` for all scope and budget options",
                term::paint(term::DIM, "hint")
            );
            Some(ExitCode::from(2))
        }
        ErrorKind::MissingRequiredArgument if rendered.contains("<DOCKER_ARGS>") => {
            anstream::eprintln!(
                "  {} {}",
                term::paint(term::ERR, "✗"),
                term::paint(term::BOLD, "missing --scope and container arguments")
            );
            anstream::eprintln!(
                "    {}  {bin} docker run --scope github:read -- --rm alpine curl https://api.github.com/user",
                term::paint(term::DIM, "example")
            );
            anstream::eprintln!(
                "    {}  run `{bin} docker run --help` for all options",
                term::paint(term::DIM, "hint")
            );
            Some(ExitCode::from(2))
        }
        _ => None,
    }
}
