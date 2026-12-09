#![forbid(unsafe_code)]

pub mod adapter;
pub mod aws_env;
pub mod cli;
pub mod commands;
pub mod docker_cmd;
pub mod doctor_deep;
pub mod env_cmd;
pub mod gateway_cmd;
pub mod hook_cmd;
pub mod hydrate_cmd;
pub mod lease_cmd;
pub mod mcp;
pub mod policy_cmd;
pub mod popup;
pub mod prompt;
pub mod pty;
pub mod redis_ghost;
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
    if raw_args.len() <= 1
        || (raw_args.len() == 2 && matches!(raw_args[1].to_str(), Some("-h" | "--help")))
    {
        ux_cmd::print_root_help(raw_args.first().and_then(|s| s.to_str()));
        return ExitCode::SUCCESS;
    }

    let bin_name = ux_cmd::display_bin_name(raw_args.first().and_then(|s| s.to_str()));
    let cli = match cli::Cli::try_parse_invocation(raw_args) {
        Ok(cli) => cli,
        Err(err)
            if err.kind() == clap::error::ErrorKind::MissingRequiredArgument
                && err.to_string().contains("<CMD>...") =>
        {
            anstream::eprintln!(
                "  {} {}",
                term::paint(term::ERR, "✗"),
                term::paint(term::BOLD, "missing command to run")
            );
            anstream::eprintln!(
                "    {}  {bin_name} [run flags] <command> [args...]",
                term::paint(term::DIM, "usage")
            );
            anstream::eprintln!(
                "    {}  {bin_name} npm run dev  ·  {bin_name} bun dev  ·  {bin_name} -S bash",
                term::paint(term::DIM, "examples")
            );
            anstream::eprintln!(
                "    {}  run `{bin_name} run --help` for all options",
                term::paint(term::DIM, "hint")
            );
            return ExitCode::from(2);
        }
        Err(err) => err.exit(),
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
