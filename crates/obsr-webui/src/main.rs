//! Serves the built OBSR Web UI and its operational endpoints.

mod server;

use std::{io, net::SocketAddr, path::PathBuf};

use anyhow::Context;
use clap::{Parser, Subcommand};
use obsr_telemetry::{LogFormat, LogOptions};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

#[derive(Parser)]
#[command(about = "Serve the OBSR Web UI", version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Serve the built Web UI.
    Serve(ServeArgs),
}

#[derive(clap::Args)]
struct ServeArgs {
    /// Public HTTP listen address.
    #[arg(long, value_name = "ADDR", default_value = "0.0.0.0:8080")]
    listen: SocketAddr,
    /// Listen address for probes, metrics, and status (trusted networks only).
    #[arg(long, value_name = "ADDR", default_value = "0.0.0.0:9464")]
    admin_listen: SocketAddr,
    /// Directory containing the built Web UI.
    #[arg(long, value_name = "PATH", default_value = "/usr/share/obsr/webui")]
    root: PathBuf,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    match Cli::parse().command {
        Command::Serve(args) => serve(args).await,
    }
}

async fn serve(args: ServeArgs) -> anyhow::Result<()> {
    let headers = server::security_headers()?;
    let _logging = obsr_telemetry::init_logging(&LogOptions {
        service: "obsr-webui",
        format: LogFormat::Auto,
        filter: None,
    })?;
    let metrics = obsr_telemetry::install_metrics()?;
    let app = server::public_router(&args.root, headers.clone());
    let admin = server::admin_router(&args.root, Some(metrics), headers).await;
    let (listener, admin_listener) = tokio::try_join!(
        async {
            TcpListener::bind(args.listen)
                .await
                .with_context(|| format!("bind Web UI listener on {}", args.listen))
        },
        async {
            TcpListener::bind(args.admin_listen)
                .await
                .with_context(|| format!("bind admin listener on {}", args.admin_listen))
        },
    )?;
    tracing::info!(
        listen = %listener.local_addr()?,
        admin_listen = %admin_listener.local_addr()?,
        root = %args.root.display(),
        "serving Web UI"
    );

    let shutdown = CancellationToken::new();
    let servers = async {
        tokio::try_join!(
            async {
                axum::serve(listener, app)
                    .with_graceful_shutdown(shutdown.clone().cancelled_owned())
                    .await
                    .context("serve Web UI")
            },
            async {
                axum::serve(admin_listener, admin)
                    .with_graceful_shutdown(shutdown.clone().cancelled_owned())
                    .await
                    .context("serve admin endpoints")
            },
        )
        .map(|_| ())
    };
    tokio::pin!(servers);
    tokio::select! {
        result = &mut servers => result,
        signal = shutdown_signal() => {
            signal.context("listen for shutdown signal")?;
            shutdown.cancel();
            servers.await
        }
    }
}

async fn shutdown_signal() -> io::Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};

        let mut terminate = signal(SignalKind::terminate())?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result,
            _ = terminate.recv() => Ok(()),
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await
}
