//! Domain: `obsr-osc`.
//!
//! Owns the user-facing `osc` command-line interface.
//!
//! RFC-0001 §§4, 15; OBSR-31 and OBSR-32.

mod cli;
mod commands;
mod context;
mod output;

use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;
use cli::Cli;

fn main() -> ExitCode {
    let cli = Cli::parse();
    output::init_logs(&cli);
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("osc: {error}");
            return ExitCode::FAILURE;
        }
    };
    let traceback = cli.traceback;
    let result = runtime.block_on(async move {
        tokio::select! {
            result = commands::run(cli) => result.map(|()| ExitCode::SUCCESS),
            signal = tokio::signal::ctrl_c() => signal.map(|()| {
                eprintln!("interrupted!");
                ExitCode::from(130)
            }).map_err(Into::into),
        }
    });
    // Native keyrings may still be waiting for an unlock prompt after cancellation.
    runtime.shutdown_timeout(Duration::ZERO);
    match result {
        Ok(code) => code,
        Err(error) => output::report(&error, traceback),
    }
}
