//! Domain: `obsr-data-db`.
//!
//! Runs operator commands for configuration, migrations, and consistency checks.
//!
//! RFC-0001 §§4–5, 16; OBSR-2, OBSR-4, and OBSR-5.

mod cmd;

use clap::{Parser, Subcommand};
use obsr_telemetry::{LogFormat, LogOptions, init_logging};

mod build {
    include!(concat!(env!("OUT_DIR"), "/component.rs"));
}

#[derive(Parser)]
#[command(about = "Administer an OBSR installation", version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Print build metadata without contacting the installation.
    BuildInfo,
    /// Validate configuration or print its schema.
    Config(cmd::config::Args),
    /// Apply database migrations.
    Migrate(cmd::migrate::Args),
    /// Provision local accounts.
    User(cmd::user::Args),
    /// Manage worker registrations.
    Worker(cmd::worker::Args),
    /// Check storage consistency.
    Fsck(cmd::fsck::Args),
    /// Inspect and backfill the search indexes and projections.
    Search(cmd::search::Args),
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let _logging = (!matches!(cli.command, Command::BuildInfo))
        .then(|| {
            init_logging(&LogOptions {
                service: "obsr-admin",
                format: LogFormat::Auto,
                filter: None,
            })
        })
        .transpose()?;

    match cli.command {
        Command::BuildInfo => {
            let crates: Vec<_> = build::CRATES
                .iter()
                .map(|(name, version)| serde_json::json!({ "name": name, "version": version }))
                .collect();
            println!(
                "{}",
                serde_json::json!({
                    "version": build::VERSION,
                    "git_commit": build::GIT_COMMIT,
                    "crates": crates,
                })
            );
            Ok(())
        }
        Command::Config(args) => cmd::config::run(args).await,
        Command::Migrate(args) => cmd::migrate::run(args).await,
        Command::User(args) => cmd::user::run(args).await,
        Command::Worker(args) => cmd::worker::run(args).await,
        Command::Fsck(args) => cmd::fsck::run(args).await,
        Command::Search(args) => cmd::search::run(args).await,
    }
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::Cli;

    #[test]
    fn command_definition_is_valid() {
        Cli::command().debug_assert();
    }
}
