//! Domain: `obsr-worker`.
//!
//! Runs the daemon that accepts build jobs from the dispatcher.
//!
//! RFC-0001 §§3–4, 8–9; OBSR-23.

use std::path::PathBuf;

use clap::Parser;
use obsr_builder::kvm::extract::{CHILD_ARG, child_main};

#[derive(Parser)]
#[command(about = "Run the OBSR build worker", version)]
enum Cli {
    /// Start the outbound worker session.
    Run {
        #[arg(long, default_value = "/etc/obsr/worker.yaml")]
        config: PathBuf,
    },
    /// Inspect or validate worker configuration.
    #[command(subcommand)]
    Config(Config),
    /// Run one Kubernetes worker container phase.
    #[command(subcommand)]
    Pod(obsr_worker::pod::Phase),
    /// Inspect or control the shared executor rollout.
    Rollout {
        #[arg(long, default_value = "/etc/obsr/worker.yaml")]
        config: PathBuf,
        #[command(subcommand)]
        command: obsr_worker::RolloutCommand,
    },
}

#[derive(clap::Subcommand)]
enum Config {
    Schema,
    Validate {
        #[arg(long, default_value = "/etc/obsr/worker.yaml")]
        config: PathBuf,
    },
}

fn main() -> anyhow::Result<()> {
    let mut args = std::env::args_os().skip(1);
    if args.next().is_some_and(|arg| arg == CHILD_ARG) {
        std::process::exit(child_main(args));
    }
    run()
}

#[tokio::main]
async fn run() -> anyhow::Result<()> {
    match Cli::parse() {
        Cli::Run { config } => obsr_worker::run(&config).await,
        Cli::Pod(phase) => obsr_worker::pod::run(phase).await,
        Cli::Rollout { config, command } => obsr_worker::control_rollout(&config, command),
        Cli::Config(Config::Validate { config }) => obsr_worker::validate(&config).await,
        Cli::Config(Config::Schema) => {
            println!("{}", serde_json::to_string_pretty(&obsr_worker::schema())?);
            Ok(())
        }
    }
}
