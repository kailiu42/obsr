//! Domain: `obsr-osc`.
//!
//! Owns the user-facing `osc` command-line interface.
//!
//! RFC-0001 §§4, 15; OBSR-31 and OBSR-32.

mod args;
mod cli;
mod commands;
mod context;
mod editor;
mod errors;
mod message;
mod output;
mod pager;

use std::cell::Cell;
use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;
use cli::Cli;
use context::Context;

fn main() -> ExitCode {
    #[cfg(target_os = "linux")]
    {
        use obsr_builder::kvm::extract::{CHILD_ARG, child_main};

        let mut args = std::env::args_os().skip(1);
        if args.next().is_some_and(|arg| arg == CHILD_ARG) {
            std::process::exit(child_main(args));
        }
    }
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
    let osc_output = cli.command.uses_osc_output();
    let result = runtime.block_on(async move {
        let context = Context::load(&cli)?;
        let interrupted = Cell::new(false);
        let interrupt = async {
            tokio::signal::ctrl_c().await?;
            #[cfg(target_os = "linux")]
            if context.forward_local_interrupt() {
                // The local command joins its blocking task to confirm cleanup.
                return std::future::pending().await;
            }
            interrupted.set(true);
            // The command future must keep running while a confirmed commit needs its refetch.
            context.commit_critical().wait_for_safe_stop().await;
            Ok::<_, std::io::Error>(())
        };
        let result = tokio::select! {
            biased;
            signal = interrupt => signal.map_err(Into::into),
            result = commands::run(cli, &context) => result,
        };
        if interrupted.get() {
            eprintln!("interrupted!");
            Ok(ExitCode::from(130))
        } else {
            result.map(|()| ExitCode::SUCCESS)
        }
    });
    // Native keyrings may still be waiting for an unlock prompt after cancellation.
    runtime.shutdown_timeout(Duration::ZERO);
    match result {
        Ok(code) => code,
        Err(error) => output::report(&error, traceback, osc_output),
    }
}
