//! Domain: `obsr-worker`.
//!
//! Runs `obs-service-*` tasks in a sandbox, replacing `bs_service` and
//! `bs_servicedispatch`.

mod archive;
mod controller;
mod job;
mod layer_sync;
mod outputs;
mod proxy_control;
mod scmsync;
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
    sections::{DatabaseConfig, RedisConfig, SourceServiceLimits, SourceServicePolicy},
};
use obsr_db::{
    pool::{Db, DbOptions},
    redis::{DaemonHeartbeat, DaemonKind, DaemonState, Redis, RedisConnection, RedisOptions},
};
use obsr_egress::{Proxy, Sessions};
use obsr_storage_client::ServiceToken;
use obsr_telemetry::{
    ComponentStatus, Health, LogFormat, LogOptions, MetricsHandle, bind_status_listener,
    init_logging, install_metrics,
};
use serde::{Deserialize, de::DeserializeOwned};
use tokio::{net::TcpListener, task::JoinSet, time};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::{
    controller::Controller,
    job::KubeConfig,
    layer_sync::{LayerConfig, LayerSync},
    storage::Storage,
    transfer::Transfers,
};

mod build {
    include!(concat!(env!("OUT_DIR"), "/component.rs"));
}

#[derive(Clone, Copy)]
enum Component {
    Controller,
    Proxy,
}

impl Component {
    fn status(self, health: Health) -> ComponentStatus {
        let name = match self {
            Self::Controller => "service-runner",
            Self::Proxy => "service-runner-proxy",
        };
        ComponentStatus::new(
            health,
            name,
            build::VERSION,
            build::GIT_COMMIT,
            build::CRATES,
        )
    }
}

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
        /// Optional status-only HTTP listener for trusted management clients.
        #[arg(long)]
        admin_bind: Option<SocketAddr>,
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
    layer_sync: Option<LayerConfig>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProxyConfig {
    proxy_url: url::Url,
    allowed_origins: Vec<url::Url>,
    control: Option<proxy_control::ControlConfig>,
    session_bind: Option<SocketAddr>,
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
            admin_bind,
        } => run_proxy(&config, &tls_cert, &tls_key, bind, admin_bind).await,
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

async fn run_proxy(
    path: &Path,
    cert: &Path,
    key: &Path,
    addr: SocketAddr,
    admin_addr: Option<SocketAddr>,
) -> Result<()> {
    let policy: ProxyConfig = config(path)?;
    ensure!(
        proxy_control::origin(&policy.proxy_url)
            && policy.allowed_origins.iter().all(proxy_control::origin),
        "invalid proxy endpoint or allowed origins"
    );
    let tls = tls::acceptor(cert, key)?;
    let (proxy, scm) = match (policy.control, policy.session_bind) {
        (Some(control), Some(session_bind)) => {
            let sessions = Sessions::default();
            let scm =
                Proxy::bind_with_sessions(session_bind, tls.clone(), &[], sessions.clone()).await?;
            let control = proxy_control::bind(control, sessions, tls.clone()).await?;
            let proxy = if policy.allowed_origins.is_empty() {
                Proxy::bind_with_sessions(addr, tls, &[], Sessions::default()).await?
            } else {
                Proxy::bind(addr, tls, &policy.allowed_origins).await?
            };
            (proxy, Some((scm, control)))
        }
        (None, None) => (Proxy::bind(addr, tls, &policy.allowed_origins).await?, None),
        _ => {
            return Err(anyhow!(
                "SCM proxy requires both session and control listeners"
            ));
        }
    };
    let serve = async {
        match admin_addr {
            Some(admin_addr) => {
                let admin = TcpListener::bind(admin_addr)
                    .await
                    .context("bind source-service egress proxy status listener")?;
                serve_proxy_with_status(proxy, admin).await
            }
            None => proxy
                .serve()
                .await
                .context("serve source-service egress proxy"),
        }
    };
    match scm {
        Some((scm, (listener, router))) => tokio::select! {
            result = serve => result,
            result = scm.serve() => result.context("serve SCM egress proxy"),
            result = axum::serve(listener, router) => result.context("serve proxy control listener"),
        },
        None => serve.await,
    }
}

async fn serve_proxy_with_status(proxy: Proxy, status_listener: TcpListener) -> Result<()> {
    let status = Component::Proxy.status(Health::new());
    tokio::select! {
        result = proxy.serve() => result.context("serve source-service egress proxy"),
        result = axum::serve(status_listener, status.router()) => {
            result.context("serve source-service egress proxy status listener")
        }
    }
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
    let layer = match cfg.layer_sync {
        Some(config) => {
            let sandbox = job::Kube::in_cluster_layer(cfg.kubernetes.clone())
                .await
                .context("configure Layer Kubernetes sandbox client")?;
            let mut scm_proxy_url = proxy_url
                .clone()
                .context("SCM synchronization requires the proxy")?;
            scm_proxy_url
                .set_port(Some(job::SCM_PROXY_PORT))
                .map_err(|()| anyhow!("configure SCM session proxy address"))?;
            let layer = LayerSync::new(
                config,
                storage.clone(),
                sandbox,
                transfers.clone(),
                cfg.scratch_dir.clone(),
                scm_proxy_url,
            )
            .await?;
            Some((layer, health.component("layer-sync")))
        }
        None => None,
    };
    let proxy_url = proxy_url.filter(|_| !cfg.kubernetes.download_image.is_empty());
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
    let status_tcp = bind_status_listener()
        .await
        .context("bind source service status listener")?;
    let shutdown = CancellationToken::new();
    let mut servers = JoinSet::new();
    servers.spawn(transfers.serve(transfer_tcp, acceptor, shutdown.clone()));
    servers.spawn(serve_controller_admin(
        admin_tcp,
        status_tcp,
        health,
        Some(metrics),
        shutdown.clone(),
    ));
    let mut workers = JoinSet::new();
    let controller_stop = shutdown.clone();
    workers.spawn(async move { controller.run(&readiness, controller_stop).await });
    if let Some((layer, readiness)) = layer {
        let stop = shutdown.clone();
        workers.spawn(async move { layer.run(&readiness, stop).await });
    }
    let heartbeat = tokio::spawn(heartbeat(redis, shutdown.clone()));
    let signal = shutdown_signal();
    tokio::pin!(signal);
    let status = tokio::select! {
        result = &mut signal => result,
        _ = workers.join_next() => Err(anyhow!("source service controller stopped unexpectedly")),
        _ = servers.join_next() => Err(anyhow!("source service listener stopped unexpectedly")),
    };
    shutdown.cancel();
    while let Some(result) = workers.join_next().await {
        result.context("join source service controller")?;
    }
    heartbeat.await.context("join source service heartbeat")?;
    servers.shutdown().await;
    status
}

async fn serve_controller_admin(
    admin: TcpListener,
    status: Option<TcpListener>,
    health: Health,
    metrics: Option<MetricsHandle>,
    shutdown: CancellationToken,
) -> Result<()> {
    let component = Component::Controller.status(health);
    tokio::try_join!(
        async {
            axum::serve(admin, component.admin_router(metrics))
                .with_graceful_shutdown(shutdown.clone().cancelled_owned())
                .await
                .context("serve source service admin")
        },
        async {
            if let Some(status) = status {
                axum::serve(status, component.router())
                    .with_graceful_shutdown(shutdown.clone().cancelled_owned())
                    .await
                    .context("serve source service status")?;
            }
            Ok::<(), anyhow::Error>(())
        },
    )?;
    Ok(())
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

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::http::StatusCode;
    use serde_json::Value;

    use super::*;

    #[tokio::test]
    async fn status_is_exposed_only_on_the_proxy_management_listener() -> Result<()> {
        #[expect(deprecated, reason = "Explicitly select the workspace's ring provider")]
        let provider = rustls::crypto::ring::default_provider();
        // The traffic assertion sends plain HTTP, so a certificate is never selected.
        let tls = rustls::ServerConfig::builder_with_provider(provider.into())
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(rustls::server::ResolvesServerCertUsingSni::new()));
        let policy: ProxyConfig = serde_json::from_str(
            r#"{"proxy_url":"https://proxy.example:8444","allowed_origins":["https://allowed.example"]}"#,
        )?;
        let proxy = Proxy::bind(
            "127.0.0.1:0".parse()?,
            Arc::new(tls).into(),
            &policy.allowed_origins,
        )
        .await?;
        let traffic = proxy.local_addr()?;
        let status_listener = TcpListener::bind("127.0.0.1:0").await?;
        let admin = status_listener.local_addr()?;
        let mut servers = JoinSet::new();
        servers.spawn(serve_proxy_with_status(proxy, status_listener));
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(2))
            .build()?;
        let status = client
            .get(format!("http://{admin}/internal/status"))
            .send()
            .await?;
        assert_eq!(status.status(), reqwest::StatusCode::OK);
        let report: Value = serde_json::from_slice(&status.bytes().await?)?;
        assert_eq!(report["name"], "service-runner-proxy");
        assert_eq!(report["status"], "healthy");
        for path in ["/livez", "/readyz", "/metrics"] {
            let response = client.get(format!("http://{admin}{path}")).send().await?;
            assert_eq!(response.status(), reqwest::StatusCode::NOT_FOUND, "{path}");
        }
        let error = client
            .get(format!("http://{traffic}/internal/status"))
            .send()
            .await
            .expect_err("plain HTTP must not be served on the TLS proxy port");
        assert!(!error.is_timeout(), "proxy must promptly reject plain HTTP");
        Ok(())
    }

    #[tokio::test]
    async fn controller_status_tracks_readiness_on_both_management_listeners() -> Result<()> {
        let health = Health::new();
        let check = health.component("controller");
        let admin = TcpListener::bind("127.0.0.1:0").await?;
        let status = TcpListener::bind("127.0.0.1:0").await?;
        let admin_url = format!("http://{}", admin.local_addr()?);
        let status_url = format!("http://{}", status.local_addr()?);
        let mut servers = JoinSet::new();
        servers.spawn(serve_controller_admin(
            admin,
            Some(status),
            health,
            None,
            CancellationToken::new(),
        ));
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(2))
            .build()?;

        for (ready, expected, probe) in [
            (true, "healthy", StatusCode::OK),
            (false, "degraded", StatusCode::SERVICE_UNAVAILABLE),
        ] {
            check.set(ready);
            assert_eq!(
                client
                    .get(format!("{admin_url}/readyz"))
                    .send()
                    .await?
                    .status(),
                probe
            );
            for base in [&admin_url, &status_url] {
                let response = client.get(format!("{base}/internal/status")).send().await?;
                assert_eq!(response.status(), StatusCode::OK);
                let report: Value = serde_json::from_slice(&response.bytes().await?)?;
                assert_eq!(report["name"], "service-runner");
                assert_eq!(report["status"], expected);
                assert_eq!(report["version"], env!("CARGO_PKG_VERSION"));
                let crates = report["crates"].as_array().expect("component crates array");
                assert!(crates.iter().any(|entry| entry["name"] == "obsr-telemetry"));
                assert!(!crates.iter().any(|entry| {
                    matches!(
                        entry["name"].as_str(),
                        Some("obsr-api" | "obsr-service-runner" | "reqwest")
                    )
                }));
            }
        }
        for path in ["/livez", "/readyz", "/metrics"] {
            let response = client.get(format!("{status_url}{path}")).send().await?;
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
        }
        Ok(())
    }
}
