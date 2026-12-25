use obsr_db::redis::DaemonKind;
use obsr_storage_client::ShardKind;
use obsr_telemetry::{ComponentStatus, Health, MetricsHandle, bind_status_listener};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

pub mod cachestore;
pub mod dispatcher;
mod heartbeat;
pub mod publisher;
mod repostore;
pub mod scheduler;
mod search;
pub mod signer;
mod status_headers;
pub mod storage;
mod storage_metrics;
mod transfer;

mod build {
    include!(concat!(env!("OUT_DIR"), "/component.rs"));
}

#[derive(Clone, Copy)]
enum Component {
    Scheduler,
    Dispatcher,
    Signer,
    Storage(ShardKind),
    Cachestore,
    Publisher,
}

impl Component {
    const fn name(self) -> &'static str {
        match self {
            Self::Scheduler => DaemonKind::Scheduler.as_str(),
            Self::Dispatcher => DaemonKind::Dispatcher.as_str(),
            Self::Signer => DaemonKind::Signer.as_str(),
            Self::Storage(ShardKind::Source) => "srcstore",
            Self::Storage(ShardKind::Repository) => "repostore",
            Self::Cachestore => "cachestore",
            Self::Publisher => DaemonKind::Publisher.as_str(),
        }
    }

    fn status(self, health: Health) -> ComponentStatus {
        ComponentStatus::new(
            health,
            self.name(),
            build::VERSION,
            build::GIT_COMMIT,
            build::CRATES,
        )
    }
}

async fn serve_management(
    listener: TcpListener,
    component: ComponentStatus,
    metrics: MetricsHandle,
    shutdown: &CancellationToken,
) -> anyhow::Result<()> {
    serve_management_with_status(listener, component, metrics, shutdown, None).await
}

async fn serve_management_with_status(
    listener: TcpListener,
    component: ComponentStatus,
    metrics: MetricsHandle,
    shutdown: &CancellationToken,
    evidence: Option<status_headers::StatusHeaders>,
) -> anyhow::Result<()> {
    use anyhow::Context as _;

    let status = bind_status_listener()
        .await
        .context("bind backend status listener")?;
    let with_status = |router| match &evidence {
        Some(evidence) => evidence.clone().layer(router),
        None => router,
    };
    tokio::try_join!(
        async {
            axum::serve(listener, with_status(component.admin_router(Some(metrics))))
                .with_graceful_shutdown(shutdown.clone().cancelled_owned())
                .await
                .context("serve backend admin listener")
        },
        async {
            if let Some(status) = status {
                axum::serve(status, with_status(component.router()))
                    .with_graceful_shutdown(shutdown.clone().cancelled_owned())
                    .await
                    .context("serve backend status listener")?;
            }
            Ok::<(), anyhow::Error>(())
        },
    )?;
    Ok(())
}

async fn instance_name() -> std::io::Result<String> {
    if let Ok(hostname) = std::env::var("HOSTNAME")
        && !hostname.trim().is_empty()
    {
        return Ok(hostname);
    }
    let mut hostname = tokio::fs::read_to_string("/proc/sys/kernel/hostname").await?;
    hostname.truncate(hostname.trim_end().len());
    if hostname.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "system hostname is empty",
        ));
    }
    Ok(hostname)
}

fn started_at() -> u64 {
    std::time::SystemTime::UNIX_EPOCH
        .elapsed()
        .unwrap_or_default()
        .as_secs()
}

/// Register termination handlers before starting either listener.
fn shutdown_signal() -> std::io::Result<impl Future<Output = std::io::Result<()>>> {
    #[cfg(unix)]
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    Ok(async move {
        #[cfg(unix)]
        tokio::select! {
            result = tokio::signal::ctrl_c() => result,
            _ = terminate.recv() => Ok(()),
        }
        #[cfg(not(unix))]
        tokio::signal::ctrl_c().await
    })
}

#[cfg(test)]
mod tests {
    use axum::{
        body::{Body, to_bytes},
        http::{Request, StatusCode},
    };
    use serde_json::Value;
    use tower::ServiceExt;

    use super::*;

    #[tokio::test]
    async fn all_backend_roles_report_identity_and_current_readiness() -> anyhow::Result<()> {
        for (component, role, crate_name) in [
            (Component::Scheduler, "scheduler", "obsr-scheduler"),
            (Component::Dispatcher, "dispatcher", "obsr-dispatcher"),
            (Component::Signer, "signer", "obsr-signer"),
            (
                Component::Storage(ShardKind::Source),
                "srcstore",
                "obsr-source",
            ),
            (
                Component::Storage(ShardKind::Repository),
                "repostore",
                "obsr-repostore",
            ),
            (Component::Cachestore, "cachestore", "obsr-cachestore"),
            (Component::Publisher, "publisher", "obsr-publisher"),
        ] {
            let health = Health::new();
            let check = health.component("dependency");
            let component = component.status(health);
            let admin = component.admin_router(None);
            let status = component.router();

            for (ready, expected, router) in [(true, "healthy", admin), (false, "degraded", status)]
            {
                check.set(ready);
                let response = router
                    .oneshot(Request::get("/internal/status").body(Body::empty())?)
                    .await?;
                assert_eq!(response.status(), StatusCode::OK, "{role}");
                let body = to_bytes(response.into_body(), 16 * 1024).await?;
                let report: Value = serde_json::from_slice(&body)?;
                assert_eq!(report["name"], role);
                assert_eq!(report["version"], env!("CARGO_PKG_VERSION"));
                assert_eq!(report["status"], expected, "{role}");
                let crates = report["crates"].as_array().expect("component crates array");
                assert!(
                    crates.iter().any(|entry| entry["name"] == crate_name),
                    "{role}"
                );
                for entry in crates {
                    let name = entry["name"].as_str().expect("component crate name");
                    assert!(name.starts_with("obsr-"), "{role}: {name}");
                    assert!(!matches!(
                        name,
                        "obsr-backend-server" | "obsr-api" | "obsr-webui" | "obsr-service-runner"
                    ));
                }
            }
        }
        Ok(())
    }
}
