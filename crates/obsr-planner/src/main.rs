//! Offline planning controller and its trusted sandbox helpers.

use std::{path::Path, process::ExitCode, sync::Arc};

use anyhow::{Context as _, Result, bail};
use obsr_db::pool::{Db, DbOptions};
use obsr_storage_client::{ServiceToken, ShardRouter, StorageClient, worker::PlannerCacheClient};
use obsr_telemetry::{LogFormat, LogOptions, init_logging};
use tokio::{
    net::TcpListener,
    signal::unix::{SignalKind, signal},
};
use tokio_util::sync::CancellationToken;

mod catalog;
mod config;
mod context;
mod controller;
mod job;
mod output;
mod preflight;
mod pvc;
mod sandbox;
#[cfg(test)]
mod testing;
mod transfer;

#[tokio::main]
async fn main() -> ExitCode {
    match entry().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("obsr-planner: {error:#}");
            ExitCode::from(sandbox::send::exit_code(&error).unwrap_or(1) as u8)
        }
    }
}

async fn entry() -> Result<()> {
    let _log = init_logging(&LogOptions {
        service: "obsr-planner",
        format: LogFormat::Auto,
        filter: None,
    })?;
    let mut args = std::env::args().skip(1);
    let command = args.next();
    if args.next().is_some() {
        bail!("usage: obsr-planner <run|prepare|proxy|send>");
    }
    match command.as_deref() {
        Some("run") => run().await,
        Some("prepare") => sandbox::prepare::run().await,
        Some("proxy") => sandbox::proxy::run().await,
        Some("send") => sandbox::send::run().await,
        Some("--help" | "-h") => {
            println!("Usage: obsr-planner <run|prepare|proxy|send>");
            Ok(())
        }
        Some("--version" | "-V") => {
            println!("obsr-planner {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        _ => bail!("usage: obsr-planner <run|prepare|proxy|send>"),
    }
}

async fn run() -> Result<()> {
    use config::required;
    let settings = config::Settings::load()?;
    let job_config = job::JobConfig::from_env()?;
    let probe_config = preflight::ProbeConfig::from_env()?;
    let kube =
        obsr_kube::Client::in_cluster(|namespace| namespace == job_config.controller_namespace)
            .await?;
    let jobs = job::JobClient::new(kube, job_config);
    let db =
        Db::connect(&DbOptions::new(required("DATABASE_URL")?).application_name("obsr-planner"))
            .await?;
    let planner_credential = ServiceToken::new(required("SERVICE_TOKEN")?);
    let cache_read_credential = ServiceToken::new(required("CACHE_READ_TOKEN")?);
    planner_credential
        .authorization()
        .await
        .context("read planner storage credential")?;
    cache_read_credential
        .authorization()
        .await
        .context("read internal cachestore read credential")?;
    let source = StorageClient::new(
        ShardRouter::new(Arc::new(catalog::SourceCatalog(db.clone()))),
        planner_credential.clone(),
    )
    .map_err(reqwest::Error::without_url)?;
    let cache_builder = PlannerCacheClient::builder(&required("CACHESTORE_URL")?)?;
    let cache_ca = match std::env::var_os("OBSR_PLANNER_CACHESTORE_CA") {
        Some(path) => Some(tokio::fs::read(path).await.context("read cachestore CA")?),
        None => None,
    };
    let cache = match &cache_ca {
        Some(ca) => cache_builder.ca_pem(ca),
        None => cache_builder,
    }
    .build_planner()?;
    let transfer = Arc::new(transfer::Transfer::new(
        source.clone(),
        cache.clone(),
        planner_credential.clone(),
        settings.plan_bytes,
        jobs.config().diff_limits,
    ));
    let tls = transfer::acceptor(
        Path::new(&required("TLS_CERT")?),
        Path::new(&required("TLS_KEY")?),
    )?;
    let listener = TcpListener::bind(required("TRANSFER_BIND")?)
        .await
        .context("bind planner transfer listener")?;
    let services = Arc::new(controller::Services {
        pool: db.pool().clone(),
        source,
        cache,
        internal_credential: cache_read_credential,
        cache_credential: planner_credential,
        jobs,
        settings,
        transfer: transfer.clone(),
    });
    let shutdown = CancellationToken::new();
    let mut term = signal(SignalKind::terminate())?;
    let server = transfer.serve(listener, tls, shutdown.clone());
    let work = async {
        preflight::run(&services.jobs, &probe_config)
            .await
            .context("planner isolation preflight refused startup")?;
        controller::run(services, shutdown.clone()).await
    };
    tokio::pin!(server, work);
    tokio::select! {
        result = &mut server => result,
        result = &mut work => result,
        _ = term.recv() => {
            shutdown.cancel();
            // Stop renewing, but preserve Jobs so a healthy replacement can adopt them.
            Ok(())
        }
        result = tokio::signal::ctrl_c() => {
            result?;
            shutdown.cancel();
            Ok(())
        }
    }
}
