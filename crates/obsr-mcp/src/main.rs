use std::{future::Future, io, net::SocketAddr};

use anyhow::{Context as _, Result};
use clap::Parser as _;
use obsr_mcp::{Config, router};
use obsr_telemetry::{Health, Readiness, admin_router};
use tokio::{net::TcpListener, sync::watch};

#[tokio::main]
async fn main() -> Result<()> {
    let config = Config::parse();
    // Only this crate's reviewed audit fields may reach the process log.
    tracing_subscriber::fmt()
        .with_env_filter("off,obsr_mcp=info")
        .json()
        .init();
    let listen = config.listen;
    let admin_listen = config.admin_listen;
    let app = router(config)?;
    let health = Health::new();
    let readiness = health.component("mcp");
    let signal = shutdown_signal().context("install MCP shutdown handler")?;
    let (listener, admin_listener) = bind_listeners(listen, admin_listen, &readiness).await?;
    let admin = admin_router(health, None);

    let (shutdown, receiver) = watch::channel(());
    let admin_shutdown = receiver.clone();
    let graceful = |mut receiver: watch::Receiver<()>| async move {
        let _ = receiver.changed().await;
    };
    let servers = async {
        tokio::try_join!(
            async {
                axum::serve(
                    listener,
                    app.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .with_graceful_shutdown(graceful(receiver))
                .await
                .context("serve MCP requests")
            },
            async {
                axum::serve(admin_listener, admin)
                    .with_graceful_shutdown(graceful(admin_shutdown))
                    .await
                    .context("serve MCP probes")
            },
        )
        .map(|_| ())
    };
    tokio::pin!(servers);
    tokio::select! {
        result = &mut servers => result,
        signal = signal => {
            readiness.set(false);
            shutdown.send_replace(());
            servers.await?;
            signal.context("listen for MCP shutdown signal")
        }
    }
}

async fn bind_listeners(
    listen: SocketAddr,
    admin_listen: SocketAddr,
    readiness: &Readiness,
) -> Result<(TcpListener, TcpListener)> {
    let listener = TcpListener::bind(listen)
        .await
        .with_context(|| format!("bind MCP listener on {listen}"))?;
    let admin = TcpListener::bind(admin_listen)
        .await
        .with_context(|| format!("bind MCP admin listener on {admin_listen}"))?;
    readiness.set(true);
    Ok((listener, admin))
}

fn shutdown_signal() -> io::Result<impl Future<Output = io::Result<()>>> {
    #[cfg(unix)]
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    Ok(async move {
        #[cfg(unix)]
        {
            tokio::select! {
                result = tokio::signal::ctrl_c() => result,
                _ = terminate.recv() => Ok(()),
            }
        }
        #[cfg(not(unix))]
        tokio::signal::ctrl_c().await
    })
}

#[cfg(test)]
mod tests {
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use tower::ServiceExt as _;

    use super::*;

    #[tokio::test]
    async fn readiness_requires_both_listeners() {
        let address = ([127, 0, 0, 1], 0).into();
        let occupied = TcpListener::bind(address).await.expect("probe fixture");
        let health = Health::new();
        let readiness = health.component("mcp");
        let admin = admin_router(health, None);
        assert!(
            bind_listeners(address, occupied.local_addr().expect("bound"), &readiness)
                .await
                .is_err()
        );

        for expected in [StatusCode::SERVICE_UNAVAILABLE, StatusCode::OK] {
            let _listeners = if expected == StatusCode::OK {
                Some(
                    bind_listeners(address, address, &readiness)
                        .await
                        .expect("independent listeners"),
                )
            } else {
                None
            };
            let request = Request::get("/readyz")
                .body(Body::empty())
                .expect("readiness request");
            let response = admin
                .clone()
                .oneshot(request)
                .await
                .expect("admin response");
            assert_eq!(response.status(), expected);
        }
    }
}
