use std::{path::PathBuf, sync::Arc, time::Duration};

use anyhow::{Context, Result};
use axum::{Extension, Router};
use hyper::server::conn::http1;
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use obsr_cachestore::{
    CacheStore,
    gc::{self, GcOptions},
};
use obsr_config::components::{CacheGcConfig, CachestoreConfig, CachestoreTlsConfig};
use obsr_config::sections::{LogFormat as ConfigLogFormat, ServiceAuthConfig};
use obsr_config::{FileSource, LoadOptions, load};
use obsr_db::{
    pool::{Db, DbOptions},
    storage::{NewCacheShard, PgStorageShards, ShardDefault},
};
use obsr_filestore::{Volume, VolumeIdentity, VolumeOptions};
use obsr_storage_client::{
    ServiceToken,
    server::{
        auth::CallerAuthenticator,
        token_review::{TokenReviewOptions, TokenReviewVerifier},
    },
};
use obsr_telemetry::{Health, LogFormat, LogOptions, Readiness, init_logging};
use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::{self, Instant, MissedTickBehavior},
};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

use super::{Component, serve_management, shutdown_signal, storage};

const CHECK_INTERVAL: Duration = Duration::from_secs(5);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const HEADER_TIMEOUT: Duration = Duration::from_secs(15);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_CONNECTIONS: usize = 1024;

#[derive(clap::Args)]
pub struct Args {
    /// Load this YAML file instead of /etc/obsr/cachestore.yaml.
    #[arg(long, value_name = "PATH")]
    config: Option<PathBuf>,
}

struct Checks {
    volume: Readiness,
    database: Readiness,
    registration: Readiness,
}

impl Checks {
    fn new(health: &Health) -> Self {
        Self {
            volume: health.component("volume"),
            database: health.component("database"),
            registration: health.component("registration"),
        }
    }

    fn unready(&self) {
        self.volume.set(false);
        self.database.set(false);
        self.registration.set(false);
    }

    async fn monitor(&self, volume: &Volume, db: &Db, shutdown: &CancellationToken) {
        let mut ticks = time::interval_at(Instant::now() + CHECK_INTERVAL, CHECK_INTERVAL);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            let check = async {
                ticks.tick().await;
                let (volume, database) =
                    tokio::join!(volume.available_bytes(), storage::postgres_ready(db));
                self.volume.set(volume.is_ok());
                self.database.set(database);
            };
            tokio::select! {
                biased;
                () = shutdown.cancelled() => return,
                () = check => {}
            }
        }
    }
}

pub async fn run(args: Args) -> Result<()> {
    let mut config = load::<CachestoreConfig>(&LoadOptions {
        file: args.config.map_or(FileSource::Default, FileSource::Path),
        ..LoadOptions::default()
    })
    .context("load cachestore configuration")?;
    let component = Component::Cachestore;
    let _logging = init_logging(&LogOptions {
        service: component.name(),
        format: match config.log.format {
            ConfigLogFormat::Json => LogFormat::Json,
            ConfigLogFormat::Pretty => LogFormat::Pretty,
            _ => LogFormat::Auto,
        },
        filter: config.log.filter.take(),
    })?;
    let metrics = obsr_telemetry::install_metrics()?;
    let health = Health::new();
    let checks = Checks::new(&health);
    let signal = shutdown_signal().context("install shutdown handler")?;
    let admin = TcpListener::bind(config.probes.listen)
        .await
        .context("bind cachestore admin listener")?;
    let shutdown = CancellationToken::new();
    let admin_shutdown = CancellationToken::new();
    let (data, admin, signal) = tokio::join!(
        async {
            let result = serve(config, &checks, &shutdown).await;
            checks.unready();
            shutdown.cancel();
            admin_shutdown.cancel();
            result
        },
        async {
            let result =
                serve_management(admin, component.status(health), metrics, &admin_shutdown).await;
            shutdown.cancel();
            result
        },
        async {
            tokio::select! {
                () = shutdown.cancelled() => Ok(()),
                result = signal => {
                    tracing::info!("draining cachestore listeners");
                    checks.unready();
                    shutdown.cancel();
                    result.context("wait for shutdown signal")
                }
            }
        },
    );
    data.and(admin).and(signal)
}

async fn serve(
    config: CachestoreConfig,
    checks: &Checks,
    shutdown: &CancellationToken,
) -> Result<()> {
    let gc_options = gc_options(config.gc);
    let running = tokio::select! {
        biased;
        () = shutdown.cancelled() => return Ok(()),
        result = initialize(config, checks) => result?,
    };
    let RunningCache {
        listener,
        tls,
        router,
        volume,
        store,
        db,
    } = running;
    let service_shutdown = shutdown.child_token();
    let router = router.layer(Extension(service_shutdown.clone()));
    let (result, (), ()) = tokio::join!(
        async {
            let result = serve_http(listener, tls, router, &service_shutdown).await;
            service_shutdown.cancel();
            result
        },
        checks.monitor(&volume, &db, &service_shutdown),
        gc::run(
            store,
            db.pool().clone(),
            gc_options,
            service_shutdown.clone()
        ),
    );
    result
}

struct RunningCache {
    listener: TcpListener,
    tls: Option<TlsAcceptor>,
    router: Router,
    volume: Volume,
    store: CacheStore,
    db: Db,
}

async fn initialize(config: CachestoreConfig, checks: &Checks) -> Result<RunningCache> {
    let storage = config.storage;
    let volume = Volume::open(
        &storage.data_dir,
        VolumeIdentity::new("cache", &storage.shard),
        VolumeOptions {
            // The object size limit applies to the body, not the on-disk footer.
            max_object_bytes: None,
            reserve_free_bytes: storage.reserve_free_bytes,
        },
    )
    .await
    .with_context(|| format!("open cache volume {}", storage.data_dir.display()))?;
    volume
        .available_bytes()
        .await
        .context("check cache volume")?;
    // Low free space limits PUTs but must not take GETs out of service.
    checks.volume.set(true);
    let keyring = storage::load_capability_keyring(storage.capability_keys).await?;
    let service = load_service_verifier(storage.service_auth)
        .await
        .context("configure cache reader TokenReview")?;
    let fetch = load_service_verifier(storage.fetch_auth)
        .await
        .context("configure cache fetch supervisor TokenReview")?;
    let auth = CallerAuthenticator::new(keyring, service).with_fetch_service(fetch);
    let tls = storage.tls.as_ref().map(load_tls).transpose()?;
    let db = Db::connect(&DbOptions::from(&config.database).application_name("cachestore"))
        .await
        .context("connect cachestore to PostgreSQL")?;
    checks.database.set(true);
    let listener = TcpListener::bind(storage.listen)
        .await
        .context("bind cachestore data listener")?;
    let mut tx = db
        .pool()
        .begin()
        .await
        .context("begin cache registration")?;
    let shard = PgStorageShards
        .register_cache_shard(
            &mut tx,
            NewCacheShard {
                name: &storage.shard,
                internal_url: storage.internal_url.as_str(),
                external_url: storage.external_url.as_str(),
                default: if storage.default_shard {
                    ShardDefault::Promote
                } else {
                    ShardDefault::Keep
                },
            },
        )
        .await
        .context("register cache shard")?;
    tx.commit().await.context("commit cache registration")?;
    let store = CacheStore::new(volume.clone());
    let router = obsr_cachestore::router(
        store.clone(),
        db.pool().clone(),
        auth,
        storage.max_object_bytes.get(),
    );
    checks.registration.set(true);
    tracing::info!(
        shard = shard.name,
        shard_id = shard.id,
        "serving cache shard"
    );
    Ok(RunningCache {
        listener,
        tls,
        router,
        volume,
        store,
        db,
    })
}

fn gc_options(config: CacheGcConfig) -> GcOptions {
    GcOptions {
        interval: config.interval.as_std(),
        min_idle: config.min_idle.as_std(),
        download_retention: config.download_retention.map(Into::into),
        plan_grace: config.plan_grace.as_std(),
        hashequiv_retention: config.hashequiv_retention.as_std(),
        batch: config.batch.get(),
    }
}

async fn load_service_verifier(auth: ServiceAuthConfig) -> Result<TokenReviewVerifier> {
    let reviewer = auth.token_review;
    ServiceToken::new(&reviewer.token_file)
        .authorization()
        .await
        .context("read initial Kubernetes TokenReview service credential")?;
    TokenReviewVerifier::new(TokenReviewOptions::new(
        reviewer.api_server,
        reviewer.ca_file,
        reviewer.token_file,
        auth.audience,
        auth.allowed_service_accounts.into_iter().collect(),
        auth.cache_ttl.as_std(),
    ))
    .await
    .context("initialize Kubernetes TokenReview")
}

fn load_tls(settings: &CachestoreTlsConfig) -> Result<TlsAcceptor> {
    #[expect(
        deprecated,
        reason = "use the workspace's ring provider for the cachestore TLS listener"
    )]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let certs = CertificateDer::pem_file_iter(&settings.cert_file)
        .context("open cachestore server certificate chain")?
        .collect::<Result<Vec<_>, _>>()
        .context("read cachestore server certificate chain")?;
    let key = PrivateKeyDer::from_pem_file(&settings.key_file)
        .context("read cachestore server private key")?;
    let mut tls = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("configure cachestore server certificate and key")?;
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(tls)))
}

async fn serve_http(
    listener: TcpListener,
    tls: Option<TlsAcceptor>,
    router: Router,
    shutdown: &CancellationToken,
) -> Result<()> {
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            () = shutdown.cancelled() => break,
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                result.context("join cachestore connection")?;
            }
            accepted = listener.accept(), if tasks.len() < MAX_CONNECTIONS => {
                let (stream, _) = accepted.context("accept cachestore connection")?;
                tasks.spawn(serve_stream(stream, tls.clone(), router.clone(), shutdown.clone()));
            }
        }
    }
    drop(listener);
    let drained = time::timeout(SHUTDOWN_TIMEOUT, async {
        while let Some(result) = tasks.join_next().await {
            result.context("join cachestore connection on shutdown")?;
        }
        Ok(())
    })
    .await;
    match drained {
        Ok(result) => result,
        Err(_) => {
            tasks.shutdown().await;
            Ok(())
        }
    }
}

async fn serve_stream(
    stream: TcpStream,
    tls: Option<TlsAcceptor>,
    router: Router,
    shutdown: CancellationToken,
) {
    if let Some(tls) = tls {
        let stream = tokio::select! {
            () = shutdown.cancelled() => return,
            accepted = time::timeout(HANDSHAKE_TIMEOUT, tls.accept(stream)) => {
                let Ok(Ok(stream)) = accepted else { return };
                stream
            }
        };
        serve_connection(stream, router, shutdown).await;
    } else {
        serve_connection(stream, router, shutdown).await;
    }
}

async fn serve_connection(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    router: Router,
    shutdown: CancellationToken,
) {
    let connection = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT)
        .serve_connection(TokioIo::new(stream), TowerToHyperService::new(router))
        .with_upgrades();
    tokio::pin!(connection);
    tokio::select! {
        () = shutdown.cancelled() => {
            connection.as_mut().graceful_shutdown();
            let _ = connection.await;
        }
        _ = &mut connection => {}
    }
}
