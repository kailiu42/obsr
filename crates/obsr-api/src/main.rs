//! Domain: `obsr-api`.
//!
//! Runs the HTTP API or its background task process.
//!
//! RFC-0001 §§3–4, 12; OBSR-2 and OBSR-11.

mod roles;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(about = "Run the OBSR API or its background tasks", version)]
struct Cli {
    #[command(subcommand)]
    role: Role,
}

#[derive(Subcommand)]
enum Role {
    /// Serve the HTTP API.
    Serve(roles::serve::Args),
    /// Run background tasks.
    Tasks(roles::tasks::Args),
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    match Cli::parse().role {
        Role::Serve(args) => roles::serve::run(args).await,
        Role::Tasks(args) => roles::tasks::run(args).await,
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
