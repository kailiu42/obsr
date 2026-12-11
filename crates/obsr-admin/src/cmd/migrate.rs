//! Database migration entry point (RFC-0001 §5; OBSR-5).

use std::path::PathBuf;
use std::time::Duration;

use anyhow::Context;
use obsr_db::migrate;
use obsr_db::pool::{Db, DbOptions};

#[derive(clap::Args)]
pub struct Args {
    /// PostgreSQL URL. Prefer an environment variable or a mounted secret file.
    #[arg(
        long,
        env = "OBSR__DATABASE__URL",
        hide_env_values = true,
        required_unless_present = "database_url_file",
        conflicts_with = "database_url_file"
    )]
    database_url: Option<String>,
    /// Read the PostgreSQL URL from this file.
    #[arg(
        long,
        env = "OBSR__DATABASE__URL_FILE",
        required_unless_present = "database_url"
    )]
    database_url_file: Option<PathBuf>,
    /// Report applied and pending migrations without changing the database.
    #[arg(long)]
    status: bool,
    /// How long to wait for PostgreSQL: seconds or a value with s, m, or h.
    #[arg(long, default_value = "120s", value_parser = parse_wait)]
    wait: Duration,
}

pub async fn run(args: Args) -> anyhow::Result<()> {
    let url = match (args.database_url, args.database_url_file) {
        (Some(url), None) => url,
        (None, Some(path)) => {
            std::fs::read_to_string(path).context("read the database URL file")?
        }
        _ => anyhow::bail!("provide exactly one database URL source"),
    };
    let options = DbOptions::new(url.trim())
        .application_name("obsr-admin migrate")
        .startup_timeout(args.wait);
    let db = Db::connect(&options).await?;
    if args.status {
        let state = migrate::status(&db).await?;
        println!("Applied: {:?}", state.applied);
        println!("Pending: {:?}", state.pending);
    } else {
        let report = migrate::run(&db).await?;
        println!("Previously applied: {:?}", report.previously_applied);
        println!("Newly applied: {:?}", report.newly_applied);
    }
    Ok(())
}

fn parse_wait(value: &str) -> Result<Duration, &'static str> {
    let (number, scale) = match value.as_bytes().last() {
        Some(b's') => (&value[..value.len() - 1], 1),
        Some(b'm') => (&value[..value.len() - 1], 60),
        Some(b'h') => (&value[..value.len() - 1], 3600),
        _ => (value, 1),
    };
    number
        .parse::<u64>()
        .ok()
        .and_then(|value| value.checked_mul(scale))
        .filter(|value| *value > 0)
        .map(Duration::from_secs)
        .ok_or("expected a positive duration in seconds, minutes, or hours")
}
