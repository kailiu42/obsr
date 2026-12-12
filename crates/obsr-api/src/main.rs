//! Domain: `obsr-api`.
//!
//! Runs the HTTP API, its background tasks, or the browser API contract exporter.
//!
//! RFC-0001 §§3–4, 12; OBSR-2 and OBSR-11.

mod roles;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    about = "Run the OBSR API, its background tasks or export OpenAPI",
    version
)]
struct Cli {
    #[command(subcommand)]
    role: Role,
}

#[derive(Subcommand)]
enum Role {
    /// Export the UI API v1 OpenAPI document as JSON.
    #[command(name = "openapi")]
    OpenApi(roles::openapi::Args),
    /// Serve the HTTP API.
    Serve(roles::serve::Args),
    /// Run background tasks.
    Tasks(roles::tasks::Args),
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    match Cli::parse().role {
        Role::OpenApi(args) => roles::openapi::run(args),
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
