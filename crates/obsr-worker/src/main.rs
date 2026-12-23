//! Domain: `obsr-worker`.
//!
//! Runs the daemon that accepts build jobs from the dispatcher.
//!
//! RFC-0001 §§3–4, 8–9; OBSR-23.

use std::path::PathBuf;

use clap::Parser;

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
}

#[derive(clap::Subcommand)]
enum Config {
    Schema,
    Validate {
        #[arg(long, default_value = "/etc/obsr/worker.yaml")]
        config: PathBuf,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    match Cli::parse() {
        Cli::Run { config } => obsr_worker::run(&config).await,
        Cli::Pod(phase) => obsr_worker::pod::run(phase).await,
        Cli::Config(Config::Validate { config }) => obsr_worker::validate(&config).await,
        Cli::Config(Config::Schema) => {
            println!("{}", serde_json::to_string_pretty(&obsr_worker::schema())?);
            Ok(())
        }
    }
}
