//! Build scheduling entry point (RFC-0001 §7; OBSR-19).

use std::num::NonZeroU64;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use obsr_config::components::{
    BuildInfoServerConfig, SchedulerConfig, SchedulerYoctoConfig, YoctoExecutorConfig,
};
use obsr_config::sections::{DatabaseConfig, LogFormat as ConfigLogFormat};
use obsr_config::{FileSource, LoadOptions, load};
use obsr_db::pool::{Db, DbOptions};
use obsr_db::redis::DaemonKind;
use obsr_model::types::Arch;
use obsr_scheduler::{ExecutorImage, ExecutorImages, PreciseLimits, Scheduler, YoctoOptions};
use obsr_source::placement::PgShardCatalog;
use obsr_storage_client::worker::CacheClient;
use obsr_storage_client::{ServiceToken, ShardRouter, StorageClient};
use obsr_telemetry::{Health, LogFormat, LogOptions, Readiness, init_logging, install_metrics};
use sqlx::Connection;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::time::{self, Instant, MissedTickBehavior};
use tokio_util::sync::CancellationToken;

use super::heartbeat::{self, DaemonIdentity, StateSource};
use super::status_headers::StatusHeaders;
use super::{Component, serve_management_with_status};

const CHECK_INTERVAL: Duration = Duration::from_secs(5);
const POSTGRES_CHECK_TIMEOUT: Duration = Duration::from_secs(3);
const SITE_JOB_TIMEOUT_ENV: &str = "OBSR_SCHEDULER_SITE_JOB_TIMEOUT_SECS";

#[derive(clap::Args)]
pub struct Args {
    /// Load this YAML file instead of /etc/obsr/scheduler.yaml.
    #[arg(long, value_name = "PATH")]
    config: Option<PathBuf>,
    /// Scheduler instance name. Defaults to HOSTNAME or the system hostname.
    #[arg(long, value_name = "NAME")]
    pod: Option<String>,
    /// Read the storage service token from this file instead of the projected token path.
    #[arg(long, value_name = "PATH")]
    storage_token_file: Option<PathBuf>,
    /// Bounded SCC stall warning threshold. Match the site's worker build.timeout.
    /// Defaults to OBSR_SCHEDULER_SITE_JOB_TIMEOUT_SECS, then 86400 (the worker default).
    #[arg(long, value_name = "SECONDS")]
    site_job_timeout_secs: Option<NonZeroU64>,
}

pub async fn run(args: Args) -> Result<()> {
    let started_at = super::started_at();
    let site_job_timeout = match args.site_job_timeout_secs {
        Some(timeout) => Some(timeout),
        None => std::env::var_os(SITE_JOB_TIMEOUT_ENV)
            .map(|value| {
                value
                    .to_str()
                    .context("site job timeout must contain a positive integer")?
                    .parse()
                    .with_context(|| format!("{SITE_JOB_TIMEOUT_ENV} must be a positive integer"))
            })
            .transpose()?,
    };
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
    let pod = match args.pod {
        Some(pod) => {
            ensure!(!pod.trim().is_empty(), "--pod must not be empty");
            pod
        }
        None => super::instance_name()
            .await
            .context("set --pod or HOSTNAME to identify this scheduler instance")?,
    };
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
    let component = Component::Scheduler.status(health);
    let metrics = install_metrics()?;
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

    let identity = DaemonIdentity {
        kind: DaemonKind::Scheduler,
        arch: Some(arch.clone()),
        instance: pod.clone(),
        started_at,
    };
    let redis = heartbeat::configure(Some(&config.redis), identity.kind);
    let (publish_status, status) = oneshot::channel();
    let queue_status = Arc::new(OnceLock::new());
    let status_headers = StatusHeaders::Scheduler {
        arch: arch.clone(),
        status: queue_status.clone(),
    };
    let scheduler = async {
        let prepare = initialize(
            config.database,
            arch,
            config.scheduler.solv_cache_dir,
            pod,
            token,
            config.scheduler.yocto,
        );
        let (scheduler, db) = tokio::select! {
            biased;
            () = shutdown.cancelled() => return Ok(()),
            result = prepare => result?,
        };
        let scheduler = match site_job_timeout {
            Some(timeout) => scheduler.with_scc_job_timeout(timeout),
            None => scheduler,
        };
        let status = scheduler.status();
        let _ = queue_status.set(status.clone());
        let _ = publish_status.send(status);
        serve(
            scheduler,
            &db,
            config.scheduler.buildinfo,
            &ready,
            &shutdown,
        )
        .await
    };
    let (scheduler, admin, signal, ()) = tokio::join!(
        async {
            let result = scheduler.await;
            ready.set(false);
            shutdown.cancel();
            result
        },
        async {
            let result = async {
                let listener = TcpListener::bind(listen)
                    .await
                    .context("bind scheduler admin listener")?;
                serve_management_with_status(
                    listener,
                    component,
                    metrics,
                    &shutdown,
                    Some(status_headers),
                )
                .await
            }
            .await;
            shutdown.cancel();
            result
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
        heartbeat::run(
            redis.as_ref(),
            identity,
            StateSource::StartingScheduler(status),
            heartbeat::DEFAULT_INTERVAL,
            &shutdown,
        ),
    );
    scheduler.and(admin).and(signal)
}

async fn initialize(
    database: DatabaseConfig,
    arch: Arch,
    cache: PathBuf,
    pod: String,
    token: ServiceToken,
    yocto: Option<SchedulerYoctoConfig>,
) -> Result<(Scheduler, Db)> {
    token
        .authorization()
        .await
        .context("read scheduler storage token")?;
    let yocto = match yocto {
        Some(config) => Some(open_yocto(config, &token).await?),
        None => None,
    };
    ensure!(
        !cache.as_os_str().is_empty(),
        "scheduler.solv_cache_dir is empty"
    );
    tokio::fs::create_dir_all(&cache)
        .await
        .with_context(|| format!("create solver cache directory {}", cache.display()))?;
    let db = Db::connect(&DbOptions::from(&database).application_name("obsr-scheduler"))
        .await
        .context("connect scheduler to PostgreSQL")?;
    let router = ShardRouter::new(Arc::new(PgShardCatalog::new(db.clone())));
    let storage = StorageClient::new(router, token)
        .map_err(|error| error.without_url())
        .context("initialize scheduler storage client")?;
    let scheduler = Scheduler::new(db.clone(), storage, arch, cache, pod);
    let scheduler = match yocto {
        Some(options) => scheduler.with_yocto(options),
        None => scheduler,
    };
    Ok((scheduler, db))
}

async fn open_yocto(
    config: SchedulerYoctoConfig,
    storage_token: &ServiceToken,
) -> Result<YoctoOptions> {
    let builder = CacheClient::builder(config.endpoint.as_str())
        .context("configure scheduler Yocto cachestore endpoint")?;
    let ca =
        match config.ca_file {
            Some(path) => Some(tokio::fs::read(&path).await.with_context(|| {
                format!("read scheduler Yocto cachestore CA {}", path.display())
            })?),
            None => None,
        };
    let builder = match &ca {
        Some(ca) => builder.ca_pem(ca),
        None => builder,
    };
    let cache = builder
        .build()
        .context("configure scheduler Yocto cachestore TLS")?;
    let credential = match config.token_file {
        Some(path) => {
            let credential = ServiceToken::new(path);
            credential
                .authorization()
                .await
                .context("read scheduler Yocto cachestore token")?;
            credential
        }
        None => storage_token.clone(),
    };
    let image = |profile: YoctoExecutorConfig| ExecutorImage {
        digest: profile.digest,
        core_project: profile.core_project,
        core_snapshot_id: profile.core_snapshot_id,
        core_commit: profile.core_commit,
    };
    Ok(YoctoOptions {
        cache,
        credential,
        images: ExecutorImages {
            kirkstone: image(config.kirkstone),
            scarthgap: image(config.scarthgap),
        },
        autorev_interval: Duration::from_secs(config.autorev_interval_secs),
        autorev_overrides: config
            .autorev_overrides
            .into_iter()
            .map(|(prp, secs)| (prp, Duration::from_secs(secs)))
            .collect(),
        precise_overrides: config
            .precise_overrides
            .into_iter()
            .map(|(prp, limits)| {
                (
                    prp,
                    PreciseLimits {
                        max_roots: limits.max_roots,
                        max_remaining: limits.max_remaining.unwrap_or(limits.max_roots),
                        max_waves: limits.max_waves,
                    },
                )
            })
            .collect(),
        max_batch_rounds: config.max_batch_rounds,
        download_probe_concurrency: config.download_probe_concurrency,
        fetch_attempts: config.fetch_attempts,
    })
}

async fn serve(
    scheduler: Scheduler,
    db: &Db,
    buildinfo: Option<BuildInfoServerConfig>,
    ready: &Readiness,
    shutdown: &CancellationToken,
) -> Result<()> {
    let buildinfo = if let Some(config) = buildinfo {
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
        monitor_database(db, ready, shutdown),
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
