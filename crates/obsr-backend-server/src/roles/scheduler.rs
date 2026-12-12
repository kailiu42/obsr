//! Build scheduling entry point (RFC-0001 §7; OBSR-19).

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use obsr_config::components::{SchedulerConfig, SchedulerSettings};
use obsr_config::sections::{DatabaseConfig, LogFormat as ConfigLogFormat};
use obsr_config::{FileSource, LoadOptions, load};
use obsr_db::pool::{Db, DbOptions};
use obsr_model::types::Arch;
use obsr_scheduler::Scheduler;
use obsr_source::placement::PgShardCatalog;
use obsr_storage_client::{ServiceToken, ShardRouter, StorageClient};
use obsr_telemetry::{
    Health, LogFormat, LogOptions, Readiness, admin_router, init_logging, install_metrics,
    serve_admin,
};
use sqlx::Connection;
use tokio::net::TcpListener;
use tokio::time::{self, Instant, MissedTickBehavior};
use tokio_util::sync::CancellationToken;

const CHECK_INTERVAL: Duration = Duration::from_secs(5);
const POSTGRES_CHECK_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(clap::Args)]
pub struct Args {
    /// Load this YAML file instead of /etc/obsr/scheduler.yaml.
    #[arg(long, value_name = "PATH")]
    config: Option<PathBuf>,
    /// Scheduler instance name. Defaults to HOSTNAME.
    #[arg(long, value_name = "NAME")]
    pod: Option<String>,
    /// Read the storage service token from this file instead of the projected token path.
    #[arg(long, value_name = "PATH")]
    storage_token_file: Option<PathBuf>,
}

pub async fn run(args: Args) -> Result<()> {
    let config = load::<SchedulerConfig>(&LoadOptions {
        file: args.config.map_or(FileSource::Default, FileSource::Path),
        ..LoadOptions::default()
    })
    .context("load scheduler configuration")?;
    let arch: Arch = config
        .scheduler
        .arch
        .parse()
        .context("invalid scheduler.arch")?;
    let pod = args
        .pod
        .or_else(|| std::env::var("HOSTNAME").ok())
        .filter(|name| !name.trim().is_empty())
        .context("set --pod or HOSTNAME to identify this scheduler instance")?;
    let token = args
        .storage_token_file
        .map(ServiceToken::new)
        .unwrap_or_default();
    let listen = config.probes.listen;

    let _logging = init_logging(&LogOptions {
        service: "obsr-scheduler",
        format: match config.log.format {
            ConfigLogFormat::Json => LogFormat::Json,
            ConfigLogFormat::Pretty => LogFormat::Pretty,
            _ => LogFormat::Auto,
        },
        filter: config.log.filter,
    })?;
    let health = Health::new();
    let ready = health.component("scheduler");
    let router = admin_router(health, Some(install_metrics()?));
    let shutdown = CancellationToken::new();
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

    let (scheduler, admin, signal) = tokio::join!(
        async {
            let result = serve(
                config.database,
                arch,
                config.scheduler,
                pod,
                token,
                &ready,
                &shutdown,
            )
            .await;
            ready.set(false);
            shutdown.cancel();
            result
        },
        async {
            let result = serve_admin(listen, router, shutdown.clone().cancelled_owned()).await;
            shutdown.cancel();
            result.context("serve scheduler admin listener")
        },
        async {
            tokio::select! {
                () = shutdown.cancelled() => Ok(()),
                result = signal => {
                    ready.set(false);
                    shutdown.cancel();
                    result.context("wait for shutdown signal")
                }
            }
        },
    );
    scheduler.and(admin).and(signal)
}

async fn serve(
    database: DatabaseConfig,
    arch: Arch,
    settings: SchedulerSettings,
    pod: String,
    token: ServiceToken,
    ready: &Readiness,
    shutdown: &CancellationToken,
) -> Result<()> {
    let cache = settings.solv_cache_dir;
    let initialize = async {
        token
            .authorization()
            .await
            .context("read scheduler storage token")?;
        ensure!(
            !cache.as_os_str().is_empty(),
            "scheduler.solv_cache_dir is empty"
        );
        tokio::fs::create_dir_all(&cache)
            .await
            .with_context(|| format!("create solver cache directory {}", cache.display()))?;
        Db::connect(&DbOptions::from(&database).application_name("obsr-scheduler"))
            .await
            .context("connect scheduler to PostgreSQL")
    };
    let db = tokio::select! {
        biased;
        () = shutdown.cancelled() => return Ok(()),
        result = initialize => result?,
    };
    let router = ShardRouter::new(Arc::new(PgShardCatalog::new(db.clone())));
    let storage = StorageClient::new(router, token)
        .map_err(|error| error.without_url())
        .context("initialize scheduler storage client")?;
    let scheduler = Scheduler::new(db.clone(), storage, arch, cache, pod);
    let buildinfo = if let Some(config) = settings.buildinfo {
        let prepare = async {
            let listener = TcpListener::bind(config.listen).await.with_context(|| {
                format!("bind scheduler buildinfo listener on {}", config.listen)
            })?;
            scheduler
                .buildinfo_server(config.max_concurrency)
                .prepare(
                    listener,
                    config.service_auth,
                    shutdown.clone().cancelled_owned(),
                )
                .await
                .context("initialize scheduler buildinfo authentication")
        };
        Some(tokio::select! {
            biased;
            () = shutdown.cancelled() => return Ok(()),
            result = prepare => result?,
        })
    } else {
        None
    };

    // Standby replicas are ready when they can take over, not only while elected.
    ready.set(true);
    let (result, rpc, ()) = tokio::join!(
        async {
            let result = scheduler.run(shutdown.clone()).await;
            shutdown.cancel();
            result
        },
        async {
            let Some(buildinfo) = buildinfo else {
                return Ok(());
            };
            let result = buildinfo.await;
            ready.set(false);
            shutdown.cancel();
            result.context("serve scheduler buildinfo requests")
        },
        monitor_database(&db, ready, shutdown),
    );
    rpc.and(result)
}

async fn monitor_database(db: &Db, ready: &Readiness, shutdown: &CancellationToken) {
    let mut ticks = time::interval_at(Instant::now() + CHECK_INTERVAL, CHECK_INTERVAL);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        let check = async {
            ticks.tick().await;
            time::timeout(POSTGRES_CHECK_TIMEOUT, async {
                let mut connection = db.pool().acquire().await?;
                connection.ping().await
            })
            .await
            .is_ok_and(|result| result.is_ok())
        };
        tokio::select! {
            biased;
            () = shutdown.cancelled() => break,
            connected = check => ready.set(connected),
        }
    }
}
