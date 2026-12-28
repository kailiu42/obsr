//! Operator actions on worker registrations.

use std::path::PathBuf;

use anyhow::Context;
use obsr_config::components::AdminConfig;
use obsr_config::{FileSource, LoadOptions, load};
use obsr_db::build::workers::PgWorkers;
use obsr_db::pool::{Db, DbOptions};

#[derive(clap::Args)]
pub struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(clap::Subcommand)]
enum Command {
    /// Allow a worker to retry builds previously excluded by a badhost result.
    ClearBadhost {
        /// Exact worker ID as registered with the dispatcher.
        worker_id: String,
        /// Load this YAML file instead of /etc/obsr/admin.yaml.
        #[arg(long, value_name = "PATH")]
        config: Option<PathBuf>,
    },
}

pub async fn run(args: Args) -> anyhow::Result<()> {
    let Command::ClearBadhost { worker_id, config } = args.command;
    let config = load::<AdminConfig>(&LoadOptions {
        file: config.map_or(FileSource::Default, FileSource::Path),
        ..LoadOptions::default()
    })?;
    let options =
        DbOptions::from(&config.database).application_name("obsr-admin worker clear-badhost");
    let db = Db::connect(&options).await?;
    let mut tx = db.pool().begin().await?;
    let generation = PgWorkers
        .clear_badhost(&mut tx, &worker_id)
        .await?
        .with_context(|| format!("unknown worker {worker_id}"))?;
    tx.commit().await?;
    println!("Cleared badhost for worker {worker_id} (generation {generation})");
    Ok(())
}
