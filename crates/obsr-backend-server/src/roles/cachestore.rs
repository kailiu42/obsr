use std::{io, path::PathBuf, sync::Arc, time::Duration};

use anyhow::{Context, Result};
use axum::{Extension, Router};
use hyper::server::conn::http1;
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use obsr_cachestore::{
    BbservSessions, CacheStore,
    gc::{self, GcOptions},
};
use obsr_config::components::{CacheGcConfig, CachestoreConfig, CachestoreTlsConfig};
use obsr_config::sections::LogFormat as ConfigLogFormat;
use obsr_config::{FileSource, LoadOptions, load};
use obsr_db::{
    pool::{Db, DbOptions},
    storage::{NewCacheShard, PgStorageShards, ShardDefault},
};
use obsr_filestore::{Volume, VolumeIdentity, VolumeOptions};
use obsr_storage_client::server::auth::CallerAuthenticator;
use obsr_telemetry::{Health, LogFormat, LogOptions, Readiness, init_logging};
use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
    task::JoinSet,
    time::{self, Instant, MissedTickBehavior},
};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

use super::{Component, serve_management, shutdown_signal, storage};

const CHECK_INTERVAL: Duration = Duration::from_secs(5);
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const HEADER_TIMEOUT: Duration = Duration::from_secs(15);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_CONNECTIONS: usize = 1024;
const MAX_BBSERV_SESSIONS: usize = 1024;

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
        sessions,
        volume,
        store,
        db,
    } = running;
    let service_shutdown = shutdown.child_token();
    let router = router.layer(Extension(service_shutdown.clone()));
    let (result, (), ()) = tokio::join!(
        serve_http(listener, tls, router, &sessions, &service_shutdown),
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
    sessions: BbservSessions,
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
    let service = storage::load_service_verifier(storage.service_auth)
        .await
        .context("configure cache reader TokenReview")?;
    let fetch = storage::load_service_verifier(storage.fetch_auth)
        .await
        .context("configure cache fetch supervisor TokenReview")?;
    let mut auth = CallerAuthenticator::new(keyring, service).with_fetch_service(fetch);
    if let Some(config) = storage.planner_auth {
        let planner = storage::load_service_verifier(config)
            .await
            .context("configure cache planner TokenReview")?;
        auth = auth.with_planner_service(planner);
    }
    if let Some(config) = storage.artifact_read_auth {
        let reader = storage::load_service_verifier(config)
            .await
            .context("configure cache artifact reader TokenReview")?;
        auth = auth.with_artifact_reader(reader);
    }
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
    let mut sessions = BbservSessions::new(MAX_BBSERV_SESSIONS);
    if let Some(limit) = storage.planner_bbserv_max_session {
        sessions = sessions.with_planner_max_session(limit.as_std());
    }
    let router = obsr_cachestore::router(
        store.clone(),
        db.pool().clone(),
        auth,
        storage.max_object_bytes.get(),
        sessions.clone(),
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
        sessions,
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

trait Accept {
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    fn accept(&mut self) -> impl Future<Output = io::Result<Self::Stream>> + Send;
}

impl Accept for TcpListener {
    type Stream = tokio::net::TcpStream;

    async fn accept(&mut self) -> io::Result<Self::Stream> {
        TcpListener::accept(self).await.map(|(stream, _)| stream)
    }
}

#[derive(Debug, PartialEq, Eq)]
enum AcceptError {
    Fatal,
    Retry,
    Backoff,
}

fn classify_accept_error(error: &io::Error) -> AcceptError {
    match error.raw_os_error() {
        Some(libc::EBADF | libc::ENOTSOCK | libc::EINVAL | libc::EOPNOTSUPP) => AcceptError::Fatal,
        Some(
            libc::ECONNABORTED
            | libc::ECONNRESET
            | libc::EPROTO
            | libc::EPERM
            | libc::EINTR
            | libc::EAGAIN,
        ) => AcceptError::Retry,
        _ => AcceptError::Backoff,
    }
}

async fn serve_http(
    mut listener: impl Accept,
    tls: Option<TlsAcceptor>,
    router: Router,
    sessions: &BbservSessions,
    shutdown: &CancellationToken,
) -> Result<()> {
    let mut tasks = JoinSet::new();
    let mut result = loop {
        tokio::select! {
            biased;
            () = shutdown.cancelled() => break Ok(()),
            Some(joined) = tasks.join_next(), if !tasks.is_empty() => {
                if let Err(error) = joined {
                    break Err(error).context("join cachestore connection");
                }
            }
            accepted = listener.accept(), if tasks.len() < MAX_CONNECTIONS => match accepted {
                Ok(stream) => {
                    tasks.spawn(serve_stream(stream, tls.clone(), router.clone(), shutdown.clone()));
                }
                Err(error) => match classify_accept_error(&error) {
                    AcceptError::Fatal => break Err(error).context("accept cachestore connection"),
                    AcceptError::Retry => {
                        tracing::debug!(%error, "retrying cachestore connection accept");
                    }
                    AcceptError::Backoff => {
                        tracing::warn!(%error, "backing off after cachestore connection accept error");
                        tokio::select! {
                            biased;
                            () = shutdown.cancelled() => break Ok(()),
                            () = time::sleep(ACCEPT_BACKOFF) => {}
                        }
                    }
                }
            }
        }
    };
    drop(listener);
    if result.is_err() {
        shutdown.cancel();
        tasks.abort_all();
    }
    let drained = time::timeout(SHUTDOWN_TIMEOUT, async {
        while let Some(joined) = tasks.join_next().await {
            if result.is_ok() {
                result = joined.context("join cachestore connection on shutdown");
            }
        }
        // HTTP handlers can still spawn upgrades until all connection tasks have stopped.
        sessions.drain().await;
    })
    .await;
    if drained.is_err() {
        tasks.shutdown().await;
    }
    result
}

async fn serve_stream(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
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

#[cfg(all(test, unix))]
#[path = "../../tests/role_config/mod.rs"]
mod role_config;

#[cfg(test)]
mod tests {
    use std::{collections::VecDeque, future::poll_fn, task::Poll};

    use axum::routing::get;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
    };

    use super::*;

    struct FlakyListener {
        listener: TcpListener,
        errors: VecDeque<i32>,
    }

    impl Accept for FlakyListener {
        type Stream = TcpStream;

        async fn accept(&mut self) -> io::Result<Self::Stream> {
            if let Some(errno) = self.errors.pop_front() {
                return Err(io::Error::from_raw_os_error(errno));
            }
            Accept::accept(&mut self.listener).await
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn starts_with_a_configured_artifact_reader() -> Result<()> {
        use obsr_config::EnvSource;
        use obsr_db::testing::TestDb;
        use rcgen::{CertificateParams, KeyPair};
        use serde_json::json;

        let temp = tempfile::tempdir()?;
        let dir = temp.path();
        let db = TestDb::start().await;
        let database = role_config::database(dir, &db.db().pool().connect_options())?;
        let token = dir.join("token");
        role_config::private_file(&token, b"fixture-token")?;
        let ca = dir.join("ca.pem");
        let reader_ca = dir.join("reader-ca.pem");
        let pem = CertificateParams::default()
            .self_signed(&KeyPair::generate()?)?
            .pem();
        tokio::fs::write(&ca, &pem).await?;
        tokio::fs::write(&reader_ca, b"invalid certificate").await?;
        let auth = |account: &str, audience: &str, ca_file: &std::path::Path| {
            json!({
                "allowed_service_accounts": [format!("system:serviceaccount:obsr:{account}")],
                "audience": audience,
                "token_review": {
                    "api_server": "https://127.0.0.1:1/",
                    "ca_file": ca_file,
                    "token_file": token
                }
            })
        };
        let volume = dir.join("cache");
        tokio::fs::create_dir(&volume).await?;
        let path = dir.join("cachestore.yaml");
        tokio::fs::write(
            &path,
            serde_json::to_vec(&json!({
                "database": database,
                "storage": {
                    "listen": "127.0.0.1:0",
                    "shard": "test",
                    "internal_url": "http://cache/",
                    "external_url": "https://cache.example.test/",
                    "data_dir": volume,
                    "service_auth": auth("scheduler", "obsr-storage", &ca),
                    "fetch_auth": auth("fetch", "obsr-cache-fetch", &ca),
                    "artifact_read_auth": auth("api", "obsr-storage", &reader_ca)
                }
            }))?,
        )
        .await?;
        let options = LoadOptions {
            file: FileSource::Path(path),
            env: EnvSource::None,
            ..LoadOptions::default()
        };
        let checks = Checks::new(&Health::new());
        let Err(error) = initialize(load(&options)?, &checks).await else {
            anyhow::bail!("startup accepted an invalid artifact reader CA");
        };
        assert_eq!(
            error.to_string(),
            "configure cache artifact reader TokenReview"
        );

        tokio::fs::write(reader_ca, pem).await?;
        let running = initialize(load(&options)?, &checks).await?;
        let client = TcpStream::connect(running.listener.local_addr()?).await?;
        let (accepted, _) = running.listener.accept().await?;
        drop((accepted, client, running));
        db.close().await;
        Ok(())
    }

    #[test]
    fn classifies_accept_errors_by_errno() {
        for (errno, expected) in [
            (libc::EBADF, AcceptError::Fatal),
            (libc::ENOTSOCK, AcceptError::Fatal),
            (libc::EINVAL, AcceptError::Fatal),
            (libc::EOPNOTSUPP, AcceptError::Fatal),
            (libc::ECONNABORTED, AcceptError::Retry),
            (libc::ECONNRESET, AcceptError::Retry),
            (libc::EPROTO, AcceptError::Retry),
            (libc::EPERM, AcceptError::Retry),
            (libc::EINTR, AcceptError::Retry),
            (libc::EAGAIN, AcceptError::Retry),
            (libc::EMFILE, AcceptError::Backoff),
            (libc::ENFILE, AcceptError::Backoff),
        ] {
            assert_eq!(
                classify_accept_error(&io::Error::from_raw_os_error(errno)),
                expected,
                "{errno}",
            );
        }
        assert_eq!(
            classify_accept_error(&io::Error::other("no raw errno")),
            AcceptError::Backoff,
        );
    }

    #[tokio::test]
    async fn serves_http_after_recoverable_accept_errors() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let listener = FlakyListener {
            listener,
            errors: [libc::EMFILE, libc::ECONNABORTED].into(),
        };
        let router = Router::new().route("/", get(|| async { "recovered" }));
        let shutdown = CancellationToken::new();
        let sessions = BbservSessions::new(MAX_BBSERV_SESSIONS);
        let (served, response) = tokio::join!(
            serve_http(listener, None, router, &sessions, &shutdown),
            async {
                let response = time::timeout(Duration::from_secs(2), async {
                    let mut client = TcpStream::connect(address).await?;
                    client
                        .write_all(
                            b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                        )
                        .await?;
                    let mut response = String::new();
                    client.read_to_string(&mut response).await?;
                    Ok::<_, io::Error>(response)
                })
                .await;
                shutdown.cancel();
                response
            },
        );
        served?;
        let response = response??;
        assert!(response.starts_with("HTTP/1.1 200 "), "{response:?}");
        assert!(response.ends_with("\r\n\r\nrecovered"), "{response:?}");
        Ok(())
    }

    #[tokio::test]
    async fn fatal_accept_error_stops_serving() -> Result<()> {
        let listener = FlakyListener {
            listener: TcpListener::bind("127.0.0.1:0").await?,
            errors: [libc::EINVAL].into(),
        };
        let shutdown = CancellationToken::new();
        let sessions = BbservSessions::new(MAX_BBSERV_SESSIONS);
        let error = time::timeout(
            Duration::from_secs(2),
            serve_http(listener, None, Router::new(), &sessions, &shutdown),
        )
        .await?
        .expect_err("EINVAL should stop the listener");
        assert_eq!(error.to_string(), "accept cachestore connection");
        assert_eq!(
            error
                .downcast_ref::<io::Error>()
                .and_then(io::Error::raw_os_error),
            Some(libc::EINVAL),
        );
        assert!(shutdown.is_cancelled());
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_interrupts_accept_backoff() -> Result<()> {
        let listener = FlakyListener {
            listener: TcpListener::bind("127.0.0.1:0").await?,
            errors: [libc::EMFILE].into(),
        };
        let shutdown = CancellationToken::new();
        let sessions = BbservSessions::new(MAX_BBSERV_SESSIONS);
        let start = Instant::now();
        let server = serve_http(listener, None, Router::new(), &sessions, &shutdown);
        tokio::pin!(server);
        poll_fn(|cx| {
            assert!(server.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        shutdown.cancel();
        server.await?;
        assert_eq!(start.elapsed(), Duration::ZERO);
        Ok(())
    }
}
