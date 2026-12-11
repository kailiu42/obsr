//! Domain: `obsr-backend-core`.
//!
//! Starts a selected backend role without exposing its internals to the API.
//!
//! RFC-0001 §§3–4; OBSR-2 and OBSR-6.

mod roles;

use clap::{Parser, Subcommand};
use obsr_storage_client::ShardKind;

#[derive(Parser)]
#[command(name = "obsr-backend", about = "Run an OBSR backend role", version)]
struct Cli {
    #[command(subcommand)]
    role: Role,
}

#[derive(Subcommand)]
enum Role {
    /// Schedule builds.
    Scheduler(roles::scheduler::Args),
    /// Dispatch builds to workers.
    Dispatcher(roles::dispatcher::Args),
    /// Manage signing tasks.
    Signer(roles::signer::Args),
    /// Serve source revisions.
    Srcstore(roles::storage::Args),
    /// Run a build artifact and log storage shard.
    Repostore(roles::storage::Args),
    /// Publish repository snapshots.
    Publisher(roles::publisher::Args),
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    match Cli::parse().role {
        Role::Scheduler(args) => roles::scheduler::run(args).await,
        Role::Dispatcher(args) => roles::dispatcher::run(args).await,
        Role::Signer(args) => roles::signer::run(args).await,
        Role::Srcstore(args) => roles::storage::run(args, ShardKind::Source).await,
        Role::Repostore(args) => roles::storage::run(args, ShardKind::Repository).await,
        Role::Publisher(args) => roles::publisher::run(args).await,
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
