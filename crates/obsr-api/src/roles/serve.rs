//! HTTP API process entry point (RFC-0001 §12; OBSR-11).

use std::{env, path::PathBuf, sync::Arc, time::Duration};

use anyhow::Context;
use obsr_backend::{
    BuildInfoService, SigningKeys, source::BackendSourceService, yocto::YoctoArtifacts,
};
use obsr_config::{FileSource, LoadOptions, components::ApiConfig};
use obsr_db::pool::{Db, DbOptions};
use obsr_db::redis::{Redis, RedisConnection, RedisOptions};
use obsr_model::types::Arch;
use obsr_telemetry::{LogFormat, LogOptions};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

const STORAGE_CLIENT_TOKEN: &str = "/var/run/secrets/obsr/storage/token";
const SIGNER_CLIENT_TOKEN: &str = "/var/run/secrets/obsr/signer/token";
const BUILDINFO_CLIENT_TOKEN: &str = "/var/run/secrets/obsr/buildinfo/token";
const COMPONENT_TARGETS: &str = "OBSR_COMPONENT_TARGETS";
const DIAGNOSTICS_METRICS_URL: &str = "OBSR_DIAGNOSTICS_METRICS_URL";
const CHECK_WRITES: &str = "OBSR_API_CHECK_WRITES";
const SCC_CAPABILITIES_FILE: &str = "OBSR_API_SCC_CAPABILITIES_FILE";

#[derive(clap::Args)]
pub struct Args {
    /// YAML layer (defaults to /etc/obsr/api.yaml).
    #[arg(long, value_name = "PATH")]
    config: Option<PathBuf>,
}

pub async fn run(args: Args) -> anyhow::Result<()> {
    let config = obsr_config::load::<ApiConfig>(&LoadOptions {
        file: args.config.map_or(FileSource::Default, FileSource::Path),
        ..LoadOptions::default()
    })
    .context("load API configuration")?;
    obsr_api::Api::check_mcp_environment(&config).context("configure MCP environment")?;
    let component_targets = optional_env(COMPONENT_TARGETS)?;
    let diagnostics_metrics_url = optional_env(DIAGNOSTICS_METRICS_URL)?;
    let check_writes = match optional_env(CHECK_WRITES)?.as_deref() {
        None | Some("false") => false,
        Some("true") => true,
        Some(_) => anyhow::bail!("{CHECK_WRITES} must be true or false"),
    };
    let _logging = obsr_telemetry::init_logging(&LogOptions {
        service: "obsr-api",
        format: match config.log.format {
            obsr_config::sections::LogFormat::Json => LogFormat::Json,
            obsr_config::sections::LogFormat::Pretty => LogFormat::Pretty,
            _ => LogFormat::Auto,
        },
        filter: config.log.filter.clone(),
    })?;
    let metrics = obsr_telemetry::install_metrics()?;
    let db = Db::connect(&DbOptions::from(&config.database).application_name("obsr-api")).await?;
    let cache = match Redis::with_connection(
        &RedisConnection::from(&config.redis),
        RedisOptions {
            command_timeout: Duration::from_millis(100),
            ..RedisOptions::default()
        },
    ) {
        Ok(cache) => Some(cache),
        Err(_) => {
            tracing::warn!("authorization cache could not be configured; using PostgreSQL");
            None
        }
    };
    let sources = Arc::new(BackendSourceService::connect(
        db.clone(),
        STORAGE_CLIENT_TOKEN,
    )?);
    let mut builds = obsr_backend::Backend::connect(db.clone(), STORAGE_CLIENT_TOKEN)?;
    if let Some(redis) = &cache {
        builds = builds.with_redis(redis.clone());
    }
    let builds = Arc::new(builds);
    let pool = db.pool().clone();
    let keys: Arc<dyn obsr_api::ProjectKeys> = match &config.signer {
        Some(signer) => Arc::new(SigningKeys::new(
            db.clone(),
            signer.endpoint.as_str(),
            SIGNER_CLIENT_TOKEN.into(),
        )?),
        None => Arc::new(obsr_api::ReadOnlyKeys(SigningKeys::read_only(db.clone()))),
    };
    let mut api = obsr_api::Api::new(&config, pool, cache, sources.clone())?
        .with_scc_policy_capabilities_file(env::var_os(SCC_CAPABILITIES_FILE).map(PathBuf::from))
        .with_check_writes(check_writes)
        .with_component_targets(component_targets.as_deref())?
        .with_diagnostics_metrics(diagnostics_metrics_url.as_deref())
        .context("configure diagnostics metrics")?
        .with_diagnostics_backend(builds.clone(), &db)
        .with_layers(sources)
        .with_worker_components(builds.clone())
        .with_source_service_wakeups(&db)
        .with_signing_keys(keys)
        .with_build_reads(builds.clone())
        .with_build_control(builds.clone())
        .with_published(builds.clone())
        .with_workers(builds.clone())
        .with_repository_uploads(builds);
    api.check_trigger_keys().await?;
    if let Some(yocto) = &config.yocto {
        let artifacts = YoctoArtifacts::new(yocto)
            .await
            .context("configure Yocto artifact reads")?;
        api = api.with_yocto_artifacts(Arc::new(artifacts));
    }
    if let Some(buildinfo) = config.buildinfo {
        let scheduler_arches = buildinfo
            .endpoints
            .keys()
            .map(|key| Arch::try_from(key.as_str()))
            .collect::<Result<_, _>>()
            .context("read buildinfo scheduler architectures")?;
        let buildinfo = BuildInfoService::new(buildinfo.endpoints, BUILDINFO_CLIENT_TOKEN)
            .context("configure buildinfo schedulers")?;
        api = api
            .with_scheduler_arches(scheduler_arches)
            .with_buildinfo_service(Arc::new(buildinfo));
    }
    let (listener, admin_listener) = tokio::try_join!(
        TcpListener::bind(config.api.listen),
        TcpListener::bind(config.probes.listen),
    )
    .context("bind API and admin listeners")?;
    let mcp_listener = api.bind_mcp_listener().await?;

    let shutdown = CancellationToken::new();
    #[cfg(unix)]
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let signals = {
        let shutdown = shutdown.clone();
        tokio::spawn(async move {
            #[cfg(unix)]
            tokio::select! {
                result = tokio::signal::ctrl_c() => {
                    if let Err(error) = result {
                        tracing::error!(%error, "could not listen for interrupt");
                    }
                }
                _ = terminate.recv() => {}
            }
            #[cfg(not(unix))]
            if let Err(error) = tokio::signal::ctrl_c().await {
                tracing::error!(%error, "could not listen for interrupt");
            }
            shutdown.cancel();
        })
    };
    let cleanup = tokio::spawn({
        let api = api.clone();
        let shutdown = shutdown.clone();
        async move {
            tokio::join!(
                api.rate_limit_cleanup(shutdown.clone()),
                api.ui_events(shutdown.clone()),
                api.session_cleanup(shutdown)
            );
        }
    });
    let serve_mcp = async {
        if let Some(listener) = mcp_listener
            && let Err(error) = listener.serve(shutdown.clone()).await
        {
            tracing::error!(%error, "internal MCP listener stopped");
        }
    };
    let serve_public = async {
        tokio::try_join!(
            async {
                axum::serve(
                    listener,
                    api.router()
                        .into_make_service_with_connect_info::<std::net::SocketAddr>(),
                )
                .with_graceful_shutdown(shutdown.clone().cancelled_owned())
                .await
                .context("serve API")
            },
            async {
                axum::serve(admin_listener, api.admin_router(metrics))
                    .with_graceful_shutdown(shutdown.clone().cancelled_owned())
                    .await
                    .context("serve API probes")
            },
        )
    };
    let (result, ()) = tokio::join!(
        async {
            let result = serve_public.await;
            shutdown.cancel();
            result
        },
        serve_mcp,
    );
    signals.abort();
    cleanup.await.context("join API cleanup")?;
    result.map(|_| ())
}

fn optional_env(name: &str) -> anyhow::Result<Option<String>> {
    match env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(env::VarError::NotPresent) => Ok(None),
        Err(env::VarError::NotUnicode(_)) => anyhow::bail!("{name} must be UTF-8"),
    }
}
