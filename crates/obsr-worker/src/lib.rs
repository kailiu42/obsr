//! Domain: `obsr-worker`.
//!
//! Owns build worker sessions, executor abstractions, obs-build input
//! preparation, log streaming, and the binary cache.
//!
//! RFC-0001 §§4, 8–9; OBSR-23.

mod auth;
mod cache;
mod config;
mod executor;
mod gateway;
mod hostinfo;
mod inputs;
mod logs;
mod session;
mod slot;
mod upload;

use std::{path::Path, sync::Arc};

use anyhow::{Result, ensure};
use obsr_storage_client::worker::WorkerDataPlane;
use obsr_telemetry::{
    Health, LogFormat, LogOptions, admin_router, init_logging, install_metrics, serve_admin,
};
use tokio::sync::watch;

use config::WorkerConfig;

mod component {
    include!(concat!(env!("OUT_DIR"), "/component.rs"));
}

struct Runtime {
    config: WorkerConfig,
    gateway: gateway::Gateway,
    plane: WorkerDataPlane,
    cache: cache::BinaryCache,
    ready: watch::Sender<bool>,
}

/// Returns the daemon's JSON configuration schema.
pub fn schema() -> schemars::Schema {
    schemars::schema_for!(WorkerConfig)
}

/// Checks local settings and credentials without contacting the dispatcher.
pub async fn validate(path: &Path) -> Result<()> {
    let config = WorkerConfig::load(path)?;
    config.plane()?;
    gateway::Gateway::new(&config).await?;
    Ok(())
}

/// Runs the worker until shutdown, upgrade or a fatal startup error.
pub async fn run(path: &Path) -> Result<()> {
    let _guard = init_logging(&LogOptions {
        service: "obsr-worker",
        format: LogFormat::Auto,
        filter: None,
    })?;
    let config = WorkerConfig::load(path)?;
    let health = Health::new();
    let session_ready = health.component("gateway");
    let router = admin_router(health, Some(install_metrics()?));
    let admin = serve_admin(config.telemetry.listen, router, std::future::pending());
    let (ready, mut status) = watch::channel(false);
    let supervise = async {
        let cache = cache::BinaryCache::open(&config.cache).await?;
        tokio::fs::create_dir_all(&config.build.root_dir).await?;
        // The cache lock alone does not protect two differently configured
        // daemons pointing at the same build roots.
        let roots = std::fs::File::open(&config.build.root_dir)?;
        roots.try_lock()?;
        let hello = hostinfo::hello(&config)?;
        let plane = config.plane()?;
        let gateway = gateway::Gateway::new(&config).await?;
        for slot in 0..config.worker.slots {
            let root = config.build.root_dir.join(slot.to_string());
            if root.try_exists()? {
                ensure!(
                    root.symlink_metadata()?.is_dir()
                        && root.join(slot::OWNER).symlink_metadata()?.is_file(),
                    "refusing cleanup of an unmanaged slot directory"
                );
            }
            executor::cleanup(&config, slot).await?;
            executor::clear_root(&root).await?;
        }
        session::run(
            Arc::new(Runtime {
                config,
                gateway,
                plane,
                cache,
                ready,
            }),
            hello,
        )
        .await
    };
    let monitor = async {
        while status.changed().await.is_ok() {
            let active = *status.borrow_and_update();
            session_ready.set(active);
            metrics::gauge!("obsr_worker_ready").set(u8::from(active) as f64);
        }
        std::future::pending::<()>().await
    };
    tokio::select! {
        result = admin => Ok(result?),
        result = supervise => result,
        () = monitor => unreachable!(),
    }
}
