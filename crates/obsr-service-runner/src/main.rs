//! Domain: `obsr-worker`.
//!
//! Runs `obs-service-*` tasks in a sandbox, replacing `bs_service` and
//! `bs_servicedispatch`.

mod archive;
mod controller;
mod job;
mod outputs;
mod proxy;
mod storage;
mod tls;
mod transfer;

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    process::ExitCode,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow, ensure};
use clap::{Parser, Subcommand};
use obsr_config::{
    Secret,
    sections::{
        DatabaseConfig, RedisConfig, SourceServiceEgress, SourceServiceLimits, SourceServicePolicy,
    },
};
use obsr_db::{
    pool::{Db, DbOptions},
    redis::{DaemonHeartbeat, DaemonKind, DaemonState, Redis, RedisConnection, RedisOptions},
};
use obsr_storage_client::ServiceToken;
use obsr_telemetry::{Health, LogFormat, LogOptions, admin_router, init_logging, install_metrics};
use serde::{Deserialize, de::DeserializeOwned};
use tokio::{net::TcpListener, task::JoinSet, time};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::{controller::Controller, job::KubeConfig, storage::Storage, transfer::Transfers};

#[derive(Parser)]
#[command(about = "Run OBSR source services", version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Claim source service attempts and control isolated Kubernetes Jobs.
    Run {
        #[arg(long)]
        config: PathBuf,
    },
    /// Receive the frozen input inside a trusted Job init container.
    Receive,
    /// Send a completed step's outputs from a trusted Job container.
    Send,
    /// Serve only approved HTTPS tunnels for download Jobs.
    Proxy {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        tls_cert: PathBuf,
        #[arg(long)]
        tls_key: PathBuf,
        #[arg(long)]
        bind: SocketAddr,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    database: DatabaseConfig,
    redis: Option<RedisConfig>,
    #[serde(default)]
    source_service: SourceServicePolicy,
    owner: String,
    storage_token: PathBuf,
    scratch_dir: PathBuf,
    kubernetes: KubeConfig,
    tls_cert: PathBuf,
    tls_key: PathBuf,
    transfer_bind: SocketAddr,
    admin_bind: SocketAddr,
}

#[tokio::main]
async fn main() -> ExitCode {
    let command = Cli::parse().command;
    let result = match command {
        Command::Run { config } => run(&config).await,
        Command::Receive => transfer::receive().await.context("receive job input"),
        Command::Send => transfer::send().await.context("send job output"),
        Command::Proxy {
            config,
            tls_cert,
            tls_key,
            bind,
        } => run_proxy(&config, &tls_cert, &tls_key, bind).await,
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // Do not expose causes: an HTTP library or operating system may include
            // infrastructure names, upload filenames or a user-controlled argument.
            eprintln!("obsr-service-runner: {error}");
            match error
                .downcast_ref::<archive::ArchiveError>()
                .map(transfer::archive_failure)
            {
                Some(obsr_storage_client::v1::services::ServiceFailure::Limit) => {
                    ExitCode::from(42)
                }
                Some(obsr_storage_client::v1::services::ServiceFailure::Verification) => {
                    ExitCode::from(43)
                }
                _ => ExitCode::FAILURE,
            }
        }
    }
}

fn config<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let data = std::fs::read(path).context("read service runner configuration file")?;
    serde_json::from_slice(&data).map_err(|error| {
        anyhow!(
            "invalid service runner configuration at line {}, column {}",
            error.line(),
            error.column()
        )
    })
}

async fn run_proxy(path: &Path, cert: &Path, key: &Path, addr: SocketAddr) -> Result<()> {
    let policy: SourceServiceEgress = config(path)?;
    proxy::serve(addr, tls::acceptor(cert, key)?, &policy)
        .await
        .context("serve source-service egress proxy")
}

async fn run(path: &Path) -> Result<()> {
    let cfg: Config = config(path)?;
    let _logs = init_logging(&LogOptions {
        service: "obsr-service-runner",
        format: LogFormat::Auto,
        filter: Some("warn,obsr_service_runner=info".to_owned()),
    })
    .context("configure source service logging")?;
    let metrics = install_metrics().context("configure source service metrics")?;
    let health = Health::new();
    let readiness = health.component("source-service-runner");
    let defaults = SourceServiceLimits::default();
    let limits = cfg.source_service.limits();
    // CPU, PID and scratch are reserved by the admission/runtime configuration.
    // A manually supplied policy must not claim smaller limits than the sandbox
    // enforces. Timing, step count, and output ceilings are checked in the runner.
    ensure!(
        limits.step_cpu_millis == defaults.step_cpu_millis
            && limits.step_memory_bytes == defaults.step_memory_bytes
            && limits.step_pids == defaults.step_pids
            && limits.scratch_bytes == defaults.scratch_bytes
            && (1..=defaults.max_steps).contains(&limits.max_steps)
            && (1..=defaults.output_bytes).contains(&limits.output_bytes)
            && (1..=defaults.output_files).contains(&limits.output_files)
            && !limits.run_timeout.as_std().is_zero()
            && limits.run_timeout.as_std() <= defaults.run_timeout.as_std()
            && Duration::from_secs(u64::from(cfg.kubernetes.deadline_seconds))
                <= limits.step_timeout.as_std()
            && limits.step_timeout.as_std() <= defaults.step_timeout.as_std(),
        "source service limits cannot be enforced by the configured sandbox"
    );
    ensure!(
        cfg.scratch_dir.is_dir(),
        "controller scratch directory is not available"
    );
    let db = database(&cfg.database).await?;
    let redis = cfg.redis.as_ref().map(redis_connection).transpose()?;
    ServiceToken::new(&cfg.storage_token)
        .authorization()
        .await
        .context("read projected source service credential")?;
    let storage = Storage::new(db, cfg.owner, cfg.storage_token)
        .context("configure source service storage")?;
    let transfers = Transfers::default();
    let input_bytes = cfg.kubernetes.file_bytes;
    let input_files = usize::try_from(cfg.kubernetes.file_count)
        .context("configure source service file count")?;
    let proxy_url = cfg
        .kubernetes
        .proxy
        .as_ref()
        .map(|proxy| url::Url::parse(&proxy.url))
        .transpose()
        .context("configure source service proxy address")?;
    let sandbox = job::Kube::in_cluster(cfg.kubernetes)
        .await
        .context("configure Kubernetes sandbox client")?;
    let controller = Controller {
        storage,
        sandbox,
        policy: cfg.source_service,
        transfers: transfers.clone(),
        scratch: cfg.scratch_dir,
        input_bytes,
        input_files,
        proxy_url,
    };
    let acceptor = tls::acceptor(&cfg.tls_cert, &cfg.tls_key)?;
    let transfer_tcp = TcpListener::bind(cfg.transfer_bind)
        .await
        .context("bind source service transfer listener")?;
    let admin_tcp = TcpListener::bind(cfg.admin_bind)
        .await
        .context("bind source service admin listener")?;
    let shutdown = CancellationToken::new();
    let mut servers = JoinSet::new();
    servers.spawn(transfers.serve(transfer_tcp, acceptor, shutdown.clone()));
    let admin = admin_router(health, Some(metrics));
    let admin_stop = shutdown.clone();
    servers.spawn(async move {
        axum::serve(admin_tcp, admin)
            .with_graceful_shutdown(admin_stop.cancelled_owned())
            .await
            .context("serve source service admin")
    });
    let controller_stop = shutdown.clone();
    let mut task = tokio::spawn(async move { controller.run(&readiness, controller_stop).await });
    let heartbeat = tokio::spawn(heartbeat(redis, shutdown.clone()));
    let signal = shutdown_signal();
    tokio::pin!(signal);
    let status = tokio::select! {
        result = &mut signal => result,
        _ = &mut task => Err(anyhow!("source service controller stopped unexpectedly")),
        _ = servers.join_next() => Err(anyhow!("source service listener stopped unexpectedly")),
    };
    shutdown.cancel();
    if !task.is_finished() {
        task.await.context("join source service controller")?;
    }
    heartbeat.await.context("join source service heartbeat")?;
    servers.shutdown().await;
    status
}

fn password(value: &Secret) -> Result<String> {
    let path = Path::new(value.expose());
    ensure!(
        path.is_absolute(),
        "expected an absolute password file path"
    );
    let mut data = std::fs::read_to_string(path).map_err(|_| anyhow!("read password file"))?;
    if data.ends_with('\n') {
        data.pop();
        if data.ends_with('\r') {
            data.pop();
        }
    }
    ensure!(!data.is_empty(), "password file is empty");
    Ok(data)
}

async fn database(settings: &DatabaseConfig) -> Result<Db> {
    let mut options = DbOptions::from(settings).application_name("obsr-service-runner");
    if let Some(value) = &settings.password {
        options = options.password(password(value)?);
    }
    Db::connect(&options)
        .await
        .context("connect source service database")
}

fn redis_connection(settings: &RedisConfig) -> Result<Redis> {
    let mut connection = RedisConnection::from(settings);
    if let Some(value) = &settings.password {
        connection = connection.password(password(value)?);
    }
    Redis::with_connection(&connection, RedisOptions::default())
        .context("configure service heartbeat")
}

async fn heartbeat(redis: Option<Redis>, stop: CancellationToken) {
    const EVERY: Duration = Duration::from_secs(15);
    let Some(redis) = redis else { return };
    let instance = std::env::var("HOSTNAME")
        .ok()
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| Uuid::new_v4().to_string());
    let started_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let reports = [DaemonKind::Service, DaemonKind::Servicedispatch].map(|kind| DaemonHeartbeat {
        kind,
        arch: None,
        instance: instance.clone(),
        started_at,
        state: DaemonState::Running,
        scheduler: None,
    });
    let mut interval = time::interval(EVERY);
    interval.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            () = stop.cancelled() => break,
            _ = interval.tick() => for report in &reports {
                if redis.set_daemon_heartbeat(report).await.is_err() {
                    tracing::warn!(daemon = report.kind.as_str(), "source service heartbeat unavailable");
                }
            },
        }
    }
    for report in &reports {
        if redis.remove_daemon_heartbeat(report).await.is_err() {
            tracing::warn!(
                daemon = report.kind.as_str(),
                "source service heartbeat removal unavailable"
            );
        }
    }
}

async fn shutdown_signal() -> Result<()> {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        result = tokio::signal::ctrl_c() => result?,
        _ = term.recv() => {}
    }
    Ok(())
}
