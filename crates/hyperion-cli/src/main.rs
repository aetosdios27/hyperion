#![forbid(unsafe_code)]

use std::process::ExitCode;

use clap::Parser;
use hyperion_cli::cli::Cli;
use hyperion_cli::commands::run_cli;
use hyperion_cli::term;
use tracing_subscriber::EnvFilter;

fn main() -> ExitCode {
    // Read the local UTC offset while the process is still single-threaded; the `time`
    // crate refuses to do so once the async runtime has spawned worker threads.
    term::init_local_offset();

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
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

    match runtime.block_on(run_cli(cli)) {
        Ok(code) => code,
        Err(err) => {
            term::print_error(&err);
            ExitCode::FAILURE
        }
    }
}
