//! Worker gateway and job dispatch entry point (RFC-0001 §8; OBSR-20).

use std::{path::PathBuf, sync::Arc, time::Duration};

use anyhow::{Context, Result};
use obsr_config::{FileSource, LoadOptions, components::DispatcherConfig, load};
use obsr_db::pool::{Db, DbOptions};
use obsr_db::redis::{DaemonKind, Redis, RedisConnection, RedisOptions};
use obsr_dispatcher::{Gateway, server::WorkerServer};
use obsr_source::placement::PgShardCatalog;
use obsr_storage_client::{ServiceToken, ShardRouter, StorageClient};
use obsr_telemetry::{Health, LogFormat, LogOptions, Readiness, init_logging};
use sqlx::Connection as _;
use tokio::net::TcpListener;
use tokio::time::{self, Instant, MissedTickBehavior};
use tokio_util::sync::CancellationToken;

use super::{Component, heartbeat, serve_management};

const CHECK_INTERVAL: Duration = Duration::from_secs(5);
const POSTGRES_CHECK_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(clap::Args)]
pub struct Args {
    /// Load this YAML file instead of /etc/obsr/dispatcher.yaml.
    #[arg(long, value_name = "PATH")]
    config: Option<PathBuf>,
}

pub async fn run(args: Args) -> Result<()> {
    let started_at = super::started_at();
    let mut config = load::<DispatcherConfig>(&LoadOptions {
        file: args.config.map_or(FileSource::Default, FileSource::Path),
        ..LoadOptions::default()
    })
    .context("load dispatcher configuration")?;
    let _logging = init_logging(&LogOptions {
        service: Component::Dispatcher.name(),
        format: match config.log.format {
            obsr_config::sections::LogFormat::Json => LogFormat::Json,
            obsr_config::sections::LogFormat::Pretty => LogFormat::Pretty,
            _ => LogFormat::Auto,
        },
        filter: config.log.filter.take(),
    })?;
    let metrics = obsr_telemetry::install_metrics()?;
    let health = Health::new();
    let database_ready = health.component("database");
    let listener_ready = health.component("listener");
    let admin = TcpListener::bind(config.probes.listen)
        .await
        .context("bind dispatcher admin listener")?;

    #[cfg(unix)]
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .context("install SIGTERM handler")?;
    let signal = async {
        #[cfg(unix)]
        tokio::select! {
            result = tokio::signal::ctrl_c() => result,
            _ = terminate.recv() => Ok(()),
        }
        #[cfg(not(unix))]
        tokio::signal::ctrl_c().await
    };
    let shutdown = CancellationToken::new();
    let admin_shutdown = CancellationToken::new();
    let admin = serve_management(
        admin,
        Component::Dispatcher.status(health),
        metrics,
        &admin_shutdown,
    );

    // The connection is lazy; Valkey availability does not gate readiness.
    let interval = config.dispatcher.heartbeat_interval();
    let redis = match Redis::with_connection(
        &RedisConnection::from(&config.redis),
        RedisOptions {
            heartbeat_interval: interval,
            ..RedisOptions::default()
        },
    ) {
        Ok(redis) => Some(redis),
        Err(error) => {
            tracing::warn!(
                kind = ?error.kind(),
                %error,
                "Valkey could not be configured; dispatcher will use PostgreSQL leases"
            );
            None
        }
    };
    let (data, admin, signal, ()) = tokio::join!(
        async {
            let result = serve(
                config,
                redis.clone(),
                &database_ready,
                &listener_ready,
                &shutdown,
            )
            .await;
            shutdown.cancel();
            admin_shutdown.cancel();
            result
        },
        async {
            let result = admin.await.context("serve dispatcher admin listener");
            shutdown.cancel();
            result
        },
        async {
            tokio::select! {
                biased;
                () = shutdown.cancelled() => Ok(()),
                result = signal => {
                    tracing::info!("draining dispatcher listeners");
                    shutdown.cancel();
                    result.context("wait for shutdown signal")
                }
            }
        },
        heartbeat::run_role(
            redis.as_ref(),
            DaemonKind::Dispatcher,
            started_at,
            interval,
            &shutdown,
        ),
    );
    data.and(admin).and(signal)
}

async fn serve(
    config: DispatcherConfig,
    redis: Option<Redis>,
    database_ready: &Readiness,
    listener_ready: &Readiness,
    shutdown: &CancellationToken,
) -> Result<()> {
    let (server, db, gateway, listener) = tokio::select! {
        biased;
        () = shutdown.cancelled() => return Ok(()),
        result = initialize(config, redis, shutdown) => result?,
    };
    database_ready.set(true);
    listener_ready.set(true);
    let (server, ()) = tokio::join!(
        async {
            let result = server.serve(gateway, listener).await;
            shutdown.cancel();
            result
        },
        async {
            monitor_database(&db, database_ready, shutdown).await;
            listener_ready.set(false);
        },
    );
    server
}

async fn initialize(
    config: DispatcherConfig,
    redis: Option<Redis>,
    shutdown: &CancellationToken,
) -> Result<(WorkerServer, Db, Gateway, TcpListener)> {
    let server = WorkerServer::new(&config.dispatcher).await?;
    let db = Db::connect(&DbOptions::from(&config.database).application_name("dispatcher"))
        .await
        .context("connect dispatcher to PostgreSQL")?;
    let router = ShardRouter::new(Arc::new(PgShardCatalog::new(db.clone())));
    let storage = StorageClient::new(router, ServiceToken::default())
        .map_err(|error| error.without_url())
        .context("configure dispatcher storage client")?;
    let listener = TcpListener::bind(config.dispatcher.listen)
        .await
        .context("bind dispatcher worker listener")?;
    let gateway = Gateway::production(config, db.clone(), redis, storage, shutdown.clone())
        .await
        .context("initialize worker gateway")?;
    tracing::info!(listen = %listener.local_addr()?, "serving worker gateway");
    Ok((server, db, gateway, listener))
}

async fn monitor_database(db: &Db, ready: &Readiness, shutdown: &CancellationToken) {
    let mut ticks = time::interval_at(Instant::now() + CHECK_INTERVAL, CHECK_INTERVAL);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            () = shutdown.cancelled() => break,
            healthy = async {
                ticks.tick().await;
                time::timeout(POSTGRES_CHECK_TIMEOUT, async {
                    let mut connection = db.pool().acquire().await?;
                    connection.ping().await
                })
                .await
                .is_ok_and(|result| result.is_ok())
            } => ready.set(healthy),
        }
    }
    ready.set(false);
}
