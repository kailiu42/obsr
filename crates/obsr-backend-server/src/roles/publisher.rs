//! Repository publication entry point (RFC-0001 §11).

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result};
use obsr_config::components::{PublisherConfig, PublisherSettings};
use obsr_config::sections::LogFormat as ConfigLogFormat;
use obsr_config::{FileSource, LoadOptions, load};
use obsr_db::pool::{Db, DbOptions};
use obsr_db::redis::DaemonKind;
use obsr_publisher::Publisher;
use obsr_telemetry::{Health, LogFormat, LogOptions, Readiness, init_logging, install_metrics};
use sqlx::Connection;
use tokio::net::TcpListener;
use tokio::time;
use tokio_util::sync::CancellationToken;

use super::{Component, heartbeat, search, serve_management};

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
    /// Check legacy snapshot provenance without starting or changing publication.
    #[arg(long)]
    check_search_provenance: bool,
}

pub async fn run(args: Args) -> Result<()> {
    let started_at = super::started_at();
    let config = load::<PublisherConfig>(&LoadOptions {
        file: args.config.map_or(FileSource::Default, FileSource::Path),
        ..LoadOptions::default()
    })
    .context("load publisher configuration")?;
    let database = DbOptions::from(&config.database).application_name("obsr-publisher");
    if args.check_search_provenance {
        let db = Db::connect(&database).await?;
        let publisher = Publisher::open(db, &config.publisher).await?;
        publisher.check_search_provenance().await?;
        return Ok(());
    }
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
    let component = Component::Publisher.status(health);
    let metrics = install_metrics()?;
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
    let redis = heartbeat::configure(config.redis.as_ref(), DaemonKind::Publisher);
    let services = async {
        let (publisher, admin, ()) = tokio::join!(
            async {
                let result = serve(&database, &config.publisher, &ready, &shutdown).await;
                ready.set(false);
                stop_admin.cancel();
                result
            },
            async {
                let result = async {
                    let listener = TcpListener::bind(config.probes.listen)
                        .await
                        .context("bind publisher admin listener")?;
                    serve_management(listener, component, metrics, &stop_admin).await
                }
                .await;
                shutdown.cancel();
                result
            },
            heartbeat::run_role(
                redis.as_ref(),
                DaemonKind::Publisher,
                started_at,
                heartbeat::DEFAULT_INTERVAL,
                &shutdown,
            ),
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
    let Some((db, publisher, prepared)) = initialize(shutdown, async || {
        let db = Db::connect(database).await?;
        let publisher = Publisher::open(db.clone(), settings).await?;
        let prepared = publisher.clone().prepare(settings.max_concurrency).await?;
        Ok((db, publisher, prepared))
    })
    .await
    else {
        return Ok(());
    };

    let search_shutdown = shutdown.child_token();
    tokio::join!(
        async {
            let run = prepared.run(DRAIN, shutdown.clone());
            tokio::pin!(run);
            tokio::select! {
                biased;
                () = &mut run => {},
                () = monitor_database(&db, ready, shutdown) => run.await,
            }
            search_shutdown.cancel();
        },
        search::run(&db, search::Volume::Published(publisher), &search_shutdown),
    );
    ready.set(false);
    Ok(())
}

async fn initialize<T>(
    shutdown: &CancellationToken,
    mut attempt: impl AsyncFnMut() -> Result<T>,
) -> Option<T> {
    let retry = async {
        let mut delay = INITIAL_BACKOFF;
        loop {
            let error = match attempt().await {
                Ok(prepared) => return prepared,
                Err(error) => error,
            };
            tracing::error!(%error, ?delay, "publisher initialization failed; retrying");
            metrics::counter!("obsr_publisher_init_failures_total").increment(1);
            time::sleep(delay).await;
            delay = (delay * 2).min(MAX_BACKOFF);
        }
    };
    tokio::select! {
        biased;
        () = shutdown.cancelled() => None,
        prepared = retry => Some(prepared),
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

#[cfg(test)]
mod tests {
    use super::*;
    use time::Instant;

    #[tokio::test(start_paused = true)]
    async fn initialization_backoff_doubles_until_cap() {
        let mut attempts = Vec::new();
        let result = initialize(&CancellationToken::new(), async || {
            attempts.push(Instant::now());
            anyhow::ensure!(attempts.len() >= 10, "consumer unavailable");
            Ok(())
        })
        .await;
        assert_eq!(result, Some(()));
        let delays = attempts.windows(2).map(|pair| pair[1] - pair[0]);
        assert!(delays.eq([1, 2, 4, 8, 16, 32, 60, 60, 60].map(Duration::from_secs)));

        // A new startup must not inherit the previous sequence's capped delay.
        let start = Instant::now();
        let mut retries = 0;
        let result = initialize(&CancellationToken::new(), async || {
            retries += 1;
            anyhow::ensure!(retries > 1, "consumer unavailable");
            Ok(())
        })
        .await;
        assert_eq!(result, Some(()));
        assert_eq!(start.elapsed(), Duration::from_secs(1));
    }

    #[tokio::test(start_paused = true)]
    async fn successful_first_attempt_does_not_sleep() {
        let start = Instant::now();
        let result = initialize(&CancellationToken::new(), async || Ok(())).await;
        assert_eq!(result, Some(()));
        assert_eq!(start.elapsed(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_interrupts_backoff_sleep() {
        let shutdown = CancellationToken::new();
        let mut attempts = 0;
        let start = Instant::now();
        let retry = initialize::<()>(&shutdown, async || {
            attempts += 1;
            anyhow::bail!("consumer unavailable")
        });
        let (result, ()) = tokio::join!(retry, async {
            time::sleep(Duration::from_secs(4)).await;
            shutdown.cancel();
        });
        assert_eq!(result, None);
        assert_eq!(attempts, 3);
        assert_eq!(start.elapsed(), Duration::from_secs(4));
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_interrupts_pending_attempt() {
        let shutdown = CancellationToken::new();
        let mut started = false;
        let retry = initialize::<()>(&shutdown, async || {
            started = true;
            std::future::pending().await
        });
        let bounded = time::timeout(Duration::from_secs(1), retry);
        let (result, ()) = tokio::join!(biased; bounded, async { shutdown.cancel() });
        assert!(started);
        assert_eq!(result.expect("shutdown should cancel initialization"), None);
    }
}
