//! Operator actions on worker registrations.

use std::path::PathBuf;

use anyhow::{Context, ensure};
use obsr_config::components::AdminConfig;
use obsr_config::{FileSource, LoadOptions, load};
use obsr_db::build::workers::{PgWorkers, WorkerAvailability, WorkerRepository};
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
    /// Disable assignments for a registered worker.
    ///
    /// Exit 0 prints "Disabled worker <ID>" after commit, not after drain.
    /// An omitted reason clears any previous reason. An unknown ID exits 1
    /// without registering a worker.
    Disable {
        /// Exact worker ID as registered with the dispatcher.
        worker_id: String,
        /// Optional reason for the administrative disable.
        #[arg(long)]
        reason: Option<String>,
        /// Load this YAML file instead of /etc/obsr/admin.yaml.
        #[arg(long, value_name = "PATH")]
        config: Option<PathBuf>,
    },
    /// Clear the administrative disable for a registered worker.
    ///
    /// Exit 0 prints "Enabled worker <ID>" after commit, not when the worker
    /// is Ready. An unknown ID exits 1 without registering a worker.
    Enable {
        /// Exact worker ID as registered with the dispatcher.
        worker_id: String,
        /// Load this YAML file instead of /etc/obsr/admin.yaml.
        #[arg(long, value_name = "PATH")]
        config: Option<PathBuf>,
    },
}

pub async fn run(args: Args) -> anyhow::Result<()> {
    let mut command = args.command;
    let (worker_id, config, application_name, availability) = match &mut command {
        Command::ClearBadhost { worker_id, config } => {
            (worker_id, config, "obsr-admin worker clear-badhost", None)
        }
        Command::Disable {
            worker_id,
            reason,
            config,
        } => (
            worker_id,
            config,
            "obsr-admin worker disable",
            Some(WorkerAvailability::Disabled {
                reason: reason.as_deref(),
            }),
        ),
        Command::Enable { worker_id, config } => (
            worker_id,
            config,
            "obsr-admin worker enable",
            Some(WorkerAvailability::Enabled),
        ),
    };
    let config = load::<AdminConfig>(&LoadOptions {
        file: config.take().map_or(FileSource::Default, FileSource::Path),
        ..LoadOptions::default()
    })?;
    let options = DbOptions::from(&config.database).application_name(application_name);
    let db = Db::connect(&options).await?;
    let mut tx = db.pool().begin().await?;
    if let Some(target) = availability {
        let (disabled, reason, verb) = match target {
            WorkerAvailability::Disabled { reason } => (true, reason, "Disabled"),
            WorkerAvailability::Enabled => (false, None, "Enabled"),
        };
        PgWorkers.set_disabled(&mut tx, worker_id, target).await?;
        let worker = PgWorkers
            .get(&mut tx, worker_id)
            .await?
            .with_context(|| format!("unknown worker {worker_id}"))?;
        ensure!(
            worker.disabled_at.is_some() == disabled && worker.disabled_reason.as_deref() == reason,
            "worker {worker_id} availability conflicts with requested state"
        );
        tx.commit().await?;
        println!("{verb} worker {worker_id}");
    } else {
        let generation = PgWorkers
            .clear_badhost(&mut tx, worker_id)
            .await?
            .with_context(|| format!("unknown worker {worker_id}"))?;
        tx.commit().await?;
        println!("Cleared badhost for worker {worker_id} (generation {generation})");
    }
    Ok(())
}
