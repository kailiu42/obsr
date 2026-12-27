//! Yocto planning controller and its trusted sandbox helpers.

use std::{path::Path, process::ExitCode, sync::Arc, time::Duration};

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
mod egress;
mod fetch;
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
        Some("send") => match config::number("TASK_KIND", "plan".to_owned())?.as_str() {
            "plan" => sandbox::send::run().await,
            "resolve" => sandbox::send::run_resolve().await,
            "fetch" => sandbox::send::run_fetch().await,
            _ => bail!("unknown planner send mode"),
        },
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
    let cache_url = required("CACHESTORE_URL")?;
    let cache_ca = match std::env::var_os("OBSR_PLANNER_CACHESTORE_CA") {
        Some(path) => Some(tokio::fs::read(path).await.context("read cachestore CA")?),
        None => None,
    };
    let cache_builder = || -> Result<_> {
        let builder = PlannerCacheClient::builder(&cache_url)?;
        Ok(match &cache_ca {
            Some(ca) => builder.ca_pem(ca),
            None => builder,
        })
    };
    let cache = cache_builder()?.build_planner()?;
    let download_timeout = Duration::from_secs(u64::from(jobs.config().deadline_seconds));
    // The read timer also runs while a PUT is still sending its body.
    let download_cache = cache_builder()?
        .create_timeout(download_timeout)
        .read_timeout(download_timeout)
        .build()?;
    let egress = egress::Egress::load(jobs.config()).await?;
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
        download_cache,
        egress,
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
        tokio::select! {
            result = preflight::run(&services.jobs, &probe_config) =>
                result.context("planner isolation preflight refused startup")?,
            _ = shutdown.cancelled() => return Ok(()),
        }
        controller::run(services, shutdown.clone()).await
    };
    let app = run_with_transfer(&shutdown, server, work);
    tokio::pin!(app);
    let signal = tokio::select! {
        result = &mut app => return result,
        _ = term.recv() => Ok(()),
        result = tokio::signal::ctrl_c() => result,
    };
    shutdown.cancel();
    let result = app.await;
    signal?;
    result
}

async fn run_with_transfer(
    shutdown: &CancellationToken,
    server: impl Future<Output = Result<()>>,
    work: impl Future<Output = Result<()>>,
) -> Result<()> {
    tokio::pin!(server, work);
    tokio::select! {
        biased;
        () = shutdown.cancelled() => work.await,
        result = &mut server => {
            shutdown.cancel();
            if let Err(error) = work.await {
                tracing::warn!(%error, "planner work failed after transfer server exit");
            }
            result
        }
        result = &mut work => result,
    }
}
