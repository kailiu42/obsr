//! Signing service and offline global key administration.

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Subcommand;
use obsr_config::components::SignerConfig;
use obsr_config::sections::LogFormat as ConfigLogFormat;
use obsr_config::{FileSource, LoadOptions, load};
use obsr_db::pool::{Db, DbOptions};
use obsr_db::redis::DaemonKind;
use obsr_signer::{GlobalKeyMode, Signer, SignerAuthLayer};
use obsr_telemetry::{Health, LogFormat, LogOptions, admin_router, init_logging};
use tokio::net::TcpListener;
use tokio::time::{self, MissedTickBehavior};
use tokio_util::sync::CancellationToken;

use super::heartbeat;

#[derive(clap::Args)]
pub struct Args {
    /// Load this YAML file instead of /etc/obsr/signer.yaml.
    #[arg(long, global = true, value_name = "PATH")]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Serve authenticated signing requests (default).
    Serve,
    /// Administer the global fallback key locally.
    #[command(subcommand)]
    Key(KeyCommand),
}

#[derive(Subcommand)]
enum KeyCommand {
    /// Generate a new RSA signing key, retiring the previous one.
    Generate {
        /// Explicitly select the global fallback key.
        #[arg(long, required = true)]
        global: bool,
        #[arg(long)]
        user_id: String,
        /// Keep an existing global key instead of rotating it.
        #[arg(long)]
        if_missing: bool,
    },
    /// Import an OpenPGP secret key into the envelope backend.
    Import {
        /// Explicitly select the global fallback key.
        #[arg(long, required = true)]
        global: bool,
        #[arg(long)]
        secret_key_file: PathBuf,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
}

pub async fn run(args: Args) -> Result<()> {
    let started_at = super::started_at();
    let config = load::<SignerConfig>(&LoadOptions {
        file: args.config.map_or(FileSource::Default, FileSource::Path),
        ..LoadOptions::default()
    })
    .context("load signer configuration")?;
    let _logging = init_logging(&LogOptions {
        service: "signer",
        format: match config.log.format {
            ConfigLogFormat::Json => LogFormat::Json,
            ConfigLogFormat::Pretty => LogFormat::Pretty,
            _ => LogFormat::Auto,
        },
        filter: config.log.filter,
    })?;
    let db = Db::connect(&DbOptions::from(&config.database).application_name("signer"))
        .await
        .context("connect signer to PostgreSQL")?;
    let signer = Signer::from_settings(db, &config.signer)?;
    if let Some(Command::Key(command)) = args.command {
        let key = match command {
            KeyCommand::Generate {
                user_id,
                if_missing,
                ..
            } => {
                let mode = if if_missing {
                    GlobalKeyMode::IfMissing
                } else {
                    GlobalKeyMode::Replace
                };
                signer.generate_global(&user_id, mode).await?
            }
            KeyCommand::Import {
                secret_key_file,
                passphrase_file,
                ..
            } => {
                signer
                    .import_global(&secret_key_file, passphrase_file.as_deref())
                    .await?
            }
        };
        println!("{}", key.fingerprint);
        return Ok(());
    }

    let auth = SignerAuthLayer::from_settings(&config.signer).await?;
    let listener = TcpListener::bind(config.signer.listen)
        .await
        .context("bind signer listener")?;
    let probes = TcpListener::bind(config.probes.listen)
        .await
        .context("bind signer admin listener")?;
    let health = Health::new();
    let ready = health.component("signing_keys");
    let router = admin_router(health, Some(obsr_telemetry::install_metrics()?));
    let shutdown = CancellationToken::new();
    let signal = super::shutdown_signal()?;
    let redis = heartbeat::configure(config.redis.as_ref(), DaemonKind::Signer);
    let (rpc, admin, signal, ()) = tokio::join!(
        async {
            let result = signer
                .serve(listener, auth, shutdown.clone().cancelled_owned())
                .await;
            shutdown.cancel();
            result.context("serve signing requests")
        },
        async {
            let result = axum::serve(probes, router)
                .with_graceful_shutdown(shutdown.clone().cancelled_owned())
                .await;
            shutdown.cancel();
            result.context("serve signer admin listener")
        },
        async {
            let mut ticks = time::interval(Duration::from_secs(5));
            ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
            tokio::pin!(signal);
            let result = loop {
                tokio::select! {
                    biased;
                    () = shutdown.cancelled() => break Ok(()),
                    result = &mut signal => break result.context("wait for shutdown signal"),
                    healthy = async {
                        ticks.tick().await;
                        signer.is_ready().await
                    } => ready.set(healthy),
                }
            };
            ready.set(false);
            shutdown.cancel();
            result
        },
        heartbeat::run_role(
            redis.as_ref(),
            DaemonKind::Signer,
            started_at,
            heartbeat::DEFAULT_INTERVAL,
            &shutdown,
        ),
    );
    rpc.and(admin).and(signal)
}
