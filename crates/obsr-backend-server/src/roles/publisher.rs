//! Repository publication entry point (RFC-0001 §11).

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result};
use obsr_config::components::PublisherConfig;
use obsr_config::sections::LogFormat as ConfigLogFormat;
use obsr_config::{FileSource, LoadOptions, load};
use obsr_db::pool::{Db, DbOptions};
use obsr_publisher::Publisher;
use obsr_telemetry::{
    Health, LogFormat, LogOptions, admin_router, init_logging, install_metrics, serve_admin,
};
use sqlx::Connection;
use tokio_util::sync::CancellationToken;

#[derive(clap::Args)]
pub struct Args {
    /// Load this YAML file instead of /etc/obsr/publisher.yaml.
    #[arg(long, value_name = "PATH")]
    config: Option<PathBuf>,
}

pub async fn run(args: Args) -> Result<()> {
    let config = load::<PublisherConfig>(&LoadOptions {
        file: args.config.map_or(FileSource::Default, FileSource::Path),
        ..LoadOptions::default()
    })
    .context("load publisher configuration")?;
    let _logging = init_logging(&LogOptions {
        service: "obsr-publisher",
        format: match config.log.format {
            ConfigLogFormat::Json => LogFormat::Json,
            ConfigLogFormat::Pretty => LogFormat::Pretty,
            _ => LogFormat::Auto,
        },
        filter: config.log.filter,
    })?;
    let health = Health::new();
    let ready = health.component("publisher");
    let router = admin_router(health, Some(install_metrics()?));
    let shutdown = CancellationToken::new();
    #[cfg(unix)]
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let signal = async {
        #[cfg(unix)]
        tokio::select! {
            result = tokio::signal::ctrl_c() => result,
            _ = terminate.recv() => Ok(()),
        }
        #[cfg(not(unix))]
        tokio::signal::ctrl_c().await
    };
    let serve = async {
        let db = Db::connect(&DbOptions::from(&config.database).application_name("obsr-publisher"))
            .await?;
        let concurrency = config.publisher.max_concurrency;
        let publisher = Publisher::open(db.clone(), config.publisher).await?;
        let monitor = async {
            let mut interval = tokio::time::interval(Duration::from_secs(5));
            loop {
                interval.tick().await;
                let ping = async { db.pool().acquire().await?.ping().await };
                ready.set(
                    tokio::time::timeout(Duration::from_secs(3), ping)
                        .await
                        .is_ok_and(|r| r.is_ok()),
                );
            }
        };
        tokio::select! {
            result = publisher.run(concurrency, shutdown.clone()) => result,
            () = monitor => Ok(()),
        }
    };
    let admin = serve_admin(
        config.probes.listen,
        router,
        shutdown.clone().cancelled_owned(),
    );
    tokio::pin!(admin);
    let result = tokio::select! {
        result = serve => result,
        result = &mut admin => return result.context("serve publisher admin listener"),
        result = signal => result.context("wait for publisher shutdown"),
    };
    ready.set(false);
    shutdown.cancel();
    admin.await.context("stop publisher admin listener")?;
    result
}
