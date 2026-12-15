//! Search upgrade and backfill commands.

use std::path::PathBuf;

use anyhow::{Context, bail};
use obsr_config::components::AdminConfig;
use obsr_config::{FileSource, LoadOptions, load};
use obsr_db::pool::{Db, DbOptions};
use obsr_db::search::backfill::{self, IndexState, MAX_BATCH_SIZE};

#[derive(clap::Args)]
pub struct Args {
    /// Load this YAML file instead of /etc/obsr/admin.yaml.
    #[arg(long, global = true, value_name = "PATH")]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: SearchCommand,
}

#[derive(clap::Subcommand)]
enum SearchCommand {
    /// Check pg_trgm and search index readiness without changing the database.
    Preflight,
    /// Resume discovery and enqueue missing source and publication projections.
    Backfill {
        /// Maximum number of object or task IDs scanned per transaction.
        #[arg(long, default_value_t = 250, value_parser = parse_batch_size)]
        batch_size: u32,
    },
}

pub async fn run(args: Args) -> anyhow::Result<()> {
    let config = load::<AdminConfig>(&LoadOptions {
        file: args.config.map_or(FileSource::Default, FileSource::Path),
        ..LoadOptions::default()
    })?;
    let options = DbOptions::from(&config.database).application_name("obsr-admin search");
    let db = Db::connect(&options).await?;
    match args.command {
        SearchCommand::Preflight => preflight(&db).await,
        SearchCommand::Backfill { batch_size } => {
            db.check_schema()
                .await
                .context("apply migrations before backfill")?;
            loop {
                if let Some(report) = backfill::scan_batch(&db, batch_size).await? {
                    println!("Sweep progress only (not a readiness check):");
                    println!("Pending: {}", report.pending);
                    println!("Completed: {}", report.completed);
                    println!("Stale: {}", report.stale);
                    println!("Newly enqueued: {}", report.enqueued);
                    return Ok(());
                }
            }
        }
    }
}

async fn preflight(db: &Db) -> anyhow::Result<()> {
    let report = backfill::preflight(db).await?;
    let trigram = report.trigram;
    println!(
        "pg_trgm: available={} installed={} install_allowed={} gin_visible={}",
        trigram.available, trigram.installed, trigram.install_allowed, trigram.gin_visible,
    );
    for index in &report.indexes {
        let status = match index.state {
            IndexState::Missing => "missing",
            IndexState::Valid => "valid",
            IndexState::Invalid => "invalid",
        };
        println!("{}.{}: {status}", index.table, index.name);
    }
    if trigram.installed && !trigram.gin_visible {
        bail!("pg_trgm is installed but gin_trgm_ops is not visible on the migration search path");
    }
    if !trigram.installed && !trigram.available {
        bail!("pg_trgm is unavailable; install the PostgreSQL extension files before migrating");
    }
    if !trigram.installed && !trigram.install_allowed {
        bail!("the migration role cannot install pg_trgm; have an authorized role install it");
    }
    if report
        .indexes
        .iter()
        .any(|index| index.state == IndexState::Invalid)
    {
        bail!("a search index is invalid; inspect interrupted index builds before migrating");
    }
    Ok(())
}

fn parse_batch_size(value: &str) -> Result<u32, String> {
    value
        .parse()
        .ok()
        .filter(|value| (1..=MAX_BATCH_SIZE).contains(value))
        .ok_or_else(|| format!("expected a batch size between 1 and {MAX_BATCH_SIZE}"))
}
