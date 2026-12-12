//! Repository publication entry point (RFC-0001 §11).

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result};
use obsr_config::components::{PublisherConfig, PublisherSettings};
use obsr_config::sections::LogFormat as ConfigLogFormat;
use obsr_config::{FileSource, LoadOptions, load};
use obsr_db::pool::{Db, DbOptions};
use obsr_publisher::Publisher;
use obsr_telemetry::{
    Health, LogFormat, LogOptions, Readiness, admin_router, init_logging, install_metrics,
    serve_admin,
};
use sqlx::Connection;
use tokio::time;
use tokio_util::sync::CancellationToken;

// Leave five seconds for claim settlement and another five before Kubernetes SIGKILL.
const DRAIN: Duration = Duration::from_secs(20);
const STOP_TIMEOUT: Duration = Duration::from_secs(25);
const INITIAL_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(60);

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
    let stop_admin = CancellationToken::new();
    let database = DbOptions::from(&config.database).application_name("obsr-publisher");
    let services = async {
        let (publisher, admin) = tokio::join!(
            async {
                let result = serve(&database, &config.publisher, &ready, &shutdown).await;
                ready.set(false);
                stop_admin.cancel();
                result
            },
            async {
                let result = serve_admin(
                    config.probes.listen,
                    router,
                    stop_admin.clone().cancelled_owned(),
                )
                .await;
                shutdown.cancel();
                result.context("serve publisher admin listener")
            },
        );
        publisher.and(admin)
    };
    tokio::pin!(services);
    let signal = tokio::select! {
        result = &mut services => return result,
        result = signal => result.context("wait for publisher shutdown"),
    };
    ready.set(false);
    shutdown.cancel();
    time::timeout(STOP_TIMEOUT, services)
        .await
        .map_err(|error| {
            tracing::warn!("publisher shutdown timed out; outstanding claims will expire");
            anyhow::Error::new(error).context("stop publisher")
        })??;
    signal
}

async fn serve(
    database: &DbOptions,
    settings: &PublisherSettings,
    ready: &Readiness,
    shutdown: &CancellationToken,
) -> Result<()> {
    let mut delay = INITIAL_BACKOFF;
    loop {
        let initialize = async {
            let db = Db::connect(database).await?;
            let publisher = Publisher::open(db.clone(), settings).await?;
            Ok::<_, anyhow::Error>((db, publisher))
        };
        let opened = tokio::select! {
            biased;
            () = shutdown.cancelled() => return Ok(()),
            result = initialize => result,
        };
        let error = match opened {
            Ok((db, publisher)) => {
                delay = INITIAL_BACKOFF;
                let run = publisher.run(settings.max_concurrency, DRAIN, shutdown.clone());
                tokio::pin!(run);
                let result = tokio::select! {
                    biased;
                    result = &mut run => result,
                    () = monitor_database(&db, ready, shutdown) => run.await,
                };
                ready.set(false);
                match result {
                    Err(error) if !shutdown.is_cancelled() => error,
                    _ => return result,
                }
            }
            Err(error) => error,
        };
        tracing::error!(%error, ?delay, "publisher initialization failed; retrying");
        metrics::counter!("obsr_publisher_init_failures_total").increment(1);
        tokio::select! {
            () = shutdown.cancelled() => return Ok(()),
            () = time::sleep(delay) => {},
        }
        delay = (delay * 2).min(MAX_BACKOFF);
    }
}

async fn monitor_database(db: &Db, ready: &Readiness, shutdown: &CancellationToken) {
    let mut interval = time::interval(Duration::from_secs(5));
    loop {
        let check = async {
            interval.tick().await;
            let ping = async { db.pool().acquire().await?.ping().await };
            time::timeout(Duration::from_secs(3), ping)
                .await
                .is_ok_and(|r| r.is_ok())
        };
        tokio::select! {
            biased;
            () = shutdown.cancelled() => return,
            connected = check => ready.set(connected),
        }
    }
}
