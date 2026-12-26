//! Configuration and lifecycle shared by the source and repository storage roles.

use std::collections::HashSet;
use std::future::IntoFuture;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result, ensure};
use axum::Router;
use obsr_config::components::{
    LayerLimitsConfig, PesignPolicy, RepostoreConfig, RepostorePlanCacheConfig, ScmsyncConfig,
    SrcstoreConfig, StorageConfig,
};
use obsr_config::sections::{
    CapabilityPublicKeyConfig, DatabaseConfig, LogConfig, LogFormat as ConfigLogFormat,
    ProbesConfig, RedisConfig, ServiceAuthConfig, SourceServicePolicy,
};
use obsr_config::{FileSource, LoadOptions, load};
use obsr_db::pool::{Db, DbOptions};
use obsr_db::redis::DaemonKind;
use obsr_db::storage::{
    NewStorageShard, PgStorageShards, ShardDefault, ShardKind as DbShardKind,
    StorageShardRepository,
};
use obsr_filestore::{StoreError, Volume, VolumeIdentity, VolumeOptions};
use obsr_proto::capability::CapabilityKeyring;
use obsr_repostore::{EvidenceSettings, PlanCache, Repostore, VolumeSettings};
use obsr_source::placement::PgShardCatalog;
use obsr_source::srcstore::SrcstoreState;
use obsr_storage_client::server::auth::CallerAuthenticator;
use obsr_storage_client::server::token_review::{TokenReviewOptions, TokenReviewVerifier};
use obsr_storage_client::sign::{DEFAULT_SIGNER_TOKEN_PATH, SignClient};
use obsr_storage_client::worker::CacheClient;
use obsr_storage_client::{
    ServiceToken, ShardDescription, ShardEndpoint, ShardId, ShardKind, ShardRouter, StorageClient,
};
use obsr_telemetry::{Health, LogFormat, LogOptions, Readiness, init_logging};
use sqlx::Connection;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::time::{self, Instant, MissedTickBehavior};
use tokio_util::sync::CancellationToken;

use super::status_headers::{SpaceSample, StatusHeaders, VolumeReport};
use super::storage_metrics::StorageMetrics;
use super::{Component, heartbeat, repostore, search, serve_management_with_status, transfer};

const CHECK_INTERVAL: Duration = Duration::from_secs(5);
const POSTGRES_CHECK_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(clap::Args)]
pub struct Args {
    /// Load this YAML file instead of /etc/obsr/<role>.yaml.
    #[arg(long, value_name = "PATH")]
    config: Option<PathBuf>,
}

struct Config {
    log: LogConfig,
    probes: ProbesConfig,
    database: DatabaseConfig,
    redis: Option<RedisConfig>,
    storage: StorageConfig,
    role: StorageRole,
}

enum StorageRole {
    Source(SourceServicePolicy, LayerLimitsConfig, ScmsyncConfig),
    Repository {
        signer: SignClient,
        evidence: Option<EvidenceSettings>,
        pesign: PesignPolicy,
        plan_cache: Option<RepostorePlanCacheConfig>,
    },
}

impl StorageRole {
    fn kind(&self) -> ShardKind {
        match self {
            Self::Source(..) => ShardKind::Source,
            Self::Repository { .. } => ShardKind::Repository,
        }
    }
}

impl Config {
    fn load(args: Args, kind: ShardKind) -> Result<Self> {
        let options = LoadOptions {
            file: args.config.map_or(FileSource::Default, FileSource::Path),
            ..LoadOptions::default()
        };
        let config = match kind {
            ShardKind::Source => {
                let config = load::<SrcstoreConfig>(&options)?;
                Self {
                    role: StorageRole::Source(config.source_service, config.layers, config.scmsync),
                    log: config.log,
                    probes: config.probes,
                    database: config.database,
                    redis: config.redis,
                    storage: config.storage,
                }
            }
            ShardKind::Repository => {
                let config = load::<RepostoreConfig>(&options)?;
                Self {
                    role: StorageRole::Repository {
                        signer: SignClient::new(
                            config.signer_endpoint.as_str(),
                            DEFAULT_SIGNER_TOKEN_PATH.into(),
                        )
                        .context("configure signer endpoint")?,
                        pesign: config.pesign,
                        plan_cache: config.plan_cache,
                        evidence: config.evidence.map(|evidence| EvidenceSettings {
                            root: evidence.root,
                            max_bytes: evidence.max_bytes,
                        }),
                    },
                    log: config.log,
                    probes: config.probes,
                    database: config.database,
                    redis: config.redis,
                    storage: config.storage,
                }
            }
        };
        ensure!(
            config.storage.internal_url.path() == "/",
            "storage.internal_url must use the root path"
        );
        Ok(config)
    }
}

struct Checks {
    volume: Readiness,
    database: Readiness,
    registration: Readiness,
    volume_report: watch::Sender<Option<VolumeReport>>,
}

impl Checks {
    fn new(health: &Health) -> Self {
        Self {
            volume: health.component("volume"),
            database: health.component("database"),
            registration: health.component("registration"),
            volume_report: watch::Sender::new(None),
        }
    }

    fn unready(&self) {
        self.volume.set(false);
        self.database.set(false);
        self.registration.set(false);
        self.volume_report.send_replace(None);
    }

    async fn open_volume(
        &self,
        kind: ShardKind,
        storage: &StorageConfig,
    ) -> Result<(Volume, SpaceSample)> {
        let volume = Volume::open(
            &storage.data_dir,
            VolumeIdentity::new(kind.to_string(), &storage.shard),
            VolumeOptions {
                max_object_bytes: (kind == ShardKind::Source)
                    .then(|| storage.max_object_bytes.get()),
                reserve_free_bytes: storage.reserve_free_bytes,
            },
        )
        .await
        .with_context(|| format!("open storage volume {}", storage.data_dir.display()))?;
        let sample = sample_space(&volume, StorageMetrics::for_shard(kind))
            .await
            .context("check storage volume free bytes")?;
        let free = sample.available_bytes;
        let reserve = storage.reserve_free_bytes;
        ensure!(
            free >= reserve,
            "storage volume has {free} free bytes, below its {reserve}-byte reserve"
        );
        self.volume.set(true);
        Ok((volume, sample))
    }

    async fn monitor(
        &self,
        dependencies: &Dependencies,
        metrics: StorageMetrics,
        shutdown: &CancellationToken,
    ) {
        let mut ticks = time::interval_at(Instant::now() + CHECK_INTERVAL, CHECK_INTERVAL);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            let check = async {
                ticks.tick().await;
                tokio::join!(
                    async {
                        let sample = sample_space(&dependencies.volume, metrics).await.ok();
                        let ready = sample.is_some_and(|sample| {
                            sample.available_bytes >= dependencies.reserve_free_bytes
                        });
                        self.volume_report
                            .send_replace(sample.map(|sample| VolumeReport {
                                shard_id: dependencies.shard_id,
                                role: dependencies.component.name(),
                                reserve_bytes: dependencies.reserve_free_bytes,
                                sample,
                            }));
                        self.volume.set(ready);
                    },
                    async {
                        self.database.set(postgres_ready(&dependencies.db).await);
                    },
                );
            };
            tokio::select! {
                biased;
                () = shutdown.cancelled() => break,
                () = check => {},
            }
        }
        self.unready();
    }
}

pub async fn run(args: Args, kind: ShardKind) -> Result<()> {
    let started_at = super::started_at();
    let Config {
        log,
        probes,
        database,
        redis,
        storage,
        role,
    } = Config::load(args, kind).context("load storage role configuration")?;
    let component = Component::Storage(kind);
    let _logging = init_logging(&LogOptions {
        service: component.name(),
        format: match log.format {
            ConfigLogFormat::Json => LogFormat::Json,
            ConfigLogFormat::Pretty => LogFormat::Pretty,
            _ => LogFormat::Auto,
        },
        filter: log.filter,
    })?;
    let metrics = obsr_telemetry::install_metrics()?;
    StorageMetrics::for_shard(kind).describe();
    let health = Health::new();
    let checks = Checks::new(&health);
    let admin = TcpListener::bind(probes.listen)
        .await
        .context("bind storage admin listener")?;
    let signal = super::shutdown_signal().context("install shutdown handler")?;

    let shutdown = CancellationToken::new();
    let admin_shutdown = CancellationToken::new();
    let admin = serve_management_with_status(
        admin,
        component.status(health),
        metrics,
        &admin_shutdown,
        Some(StatusHeaders::Storage(checks.volume_report.subscribe())),
    );
    let daemon = match kind {
        ShardKind::Source => DaemonKind::Srcserver,
        ShardKind::Repository => DaemonKind::Repserver,
    };
    let redis = heartbeat::configure(redis.as_ref(), daemon);
    let (data, admin, signal, ()) = tokio::join!(
        async {
            let result = serve(role, storage, database, &checks, &shutdown).await;
            checks.unready();
            shutdown.cancel();
            admin_shutdown.cancel();
            result
        },
        async {
            let result = admin.await.context("serve storage admin listener");
            shutdown.cancel();
            result
        },
        async {
            tokio::select! {
                () = shutdown.cancelled() => Ok(()),
                result = signal => {
                    tracing::info!("draining storage listeners");
                    checks.unready();
                    shutdown.cancel();
                    result.context("wait for shutdown signal")
                }
            }
        },
        heartbeat::run_role(
            redis.as_ref(),
            daemon,
            started_at,
            heartbeat::DEFAULT_INTERVAL,
            &shutdown,
        ),
    );
    data.and(admin).and(signal)
}

async fn serve(
    role: StorageRole,
    storage: StorageConfig,
    database: DatabaseConfig,
    checks: &Checks,
    shutdown: &CancellationToken,
) -> Result<()> {
    let kind = role.kind();
    let gc_grace = storage.gc_grace.as_std();
    let RunningStorage {
        listener,
        router,
        dependencies,
        repository,
        source,
    } = tokio::select! {
        biased;
        () = shutdown.cancelled() => return Ok(()),
        result = initialize(role, storage, database, checks) => result?,
    };
    let metrics = StorageMetrics::for_shard(kind);
    let server = axum::serve(listener, metrics.instrument(router))
        .with_graceful_shutdown(shutdown.clone().cancelled_owned())
        .into_future();
    tokio::pin!(server);
    let service_shutdown = shutdown.child_token();
    let (result, (), signing) = tokio::join!(
        async {
            let result = server.await;
            service_shutdown.cancel();
            result
        },
        checks.monitor(&dependencies, metrics, &service_shutdown),
        async {
            if let Some((repository, signer, transfers)) = repository {
                let ((), (), result) = tokio::join!(
                    repository.run(&service_shutdown),
                    transfers.recover(&service_shutdown),
                    async {
                        let result = repository.run_signing(&signer, &service_shutdown).await;
                        if result.is_err() {
                            shutdown.cancel();
                        }
                        result
                    }
                );
                result
            } else {
                if let Some((state, shard)) = source {
                    tokio::join!(
                        maintain_services(&state, &dependencies.db, &service_shutdown),
                        sweep_layers(&state, gc_grace, &service_shutdown),
                        search::run(
                            &dependencies.db,
                            search::Volume::Source(shard, state.clone()),
                            &service_shutdown,
                        ),
                    );
                }
                Ok(())
            }
        },
    );
    result.context("serve storage data listener").and(signing)
}

async fn maintain_services(state: &SrcstoreState, db: &Db, shutdown: &CancellationToken) {
    let mut reap = time::interval(Duration::from_secs(15));
    let sweep = Duration::from_secs(300);
    let mut prune = time::interval_at(Instant::now() + sweep, sweep);
    reap.set_missed_tick_behavior(MissedTickBehavior::Skip);
    prune.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            () = shutdown.cancelled() => return,
            _ = reap.tick() => {
                if let Err(error) = obsr_db::source::services::reap_expired(db.pool(), 64).await {
                    tracing::warn!(%error, "could not reap expired source services");
                }
            }
            _ = prune.tick() => {
                if state.recover_service_staging().await.is_err() {
                    tracing::warn!("could not prune source service staging");
                }
            }
        }
    }
}

async fn sweep_layers(state: &SrcstoreState, grace: Duration, shutdown: &CancellationToken) {
    const DAILY: Duration = Duration::from_secs(24 * 60 * 60);
    let mut timer = time::interval(DAILY);
    timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            () = shutdown.cancelled() => return,
            _ = timer.tick() => {
                let result = tokio::select! {
                    biased;
                    () = shutdown.cancelled() => return,
                    result = state.sweep_layers(grace, SystemTime::now()) => result,
                };
                if let Err(error) = result {
                    let (_, error) = error.into_parts();
                    tracing::warn!(code = %error.error, "could not sweep source layer objects");
                }
            }
        }
    }
}

struct RunningStorage {
    listener: TcpListener,
    router: Router,
    dependencies: Dependencies,
    repository: Option<(Repostore, SignClient, transfer::Coordinator)>,
    source: Option<(SrcstoreState, ShardId)>,
}

struct Dependencies {
    db: Db,
    volume: Volume,
    reserve_free_bytes: u64,
    shard_id: ShardId,
    component: Component,
}

async fn initialize(
    role: StorageRole,
    storage: StorageConfig,
    database: DatabaseConfig,
    checks: &Checks,
) -> Result<RunningStorage> {
    let kind = role.kind();
    let component = Component::Storage(kind);
    let (volume, sample) = checks.open_volume(kind, &storage).await?;

    let registration = NewStorageShard {
        kind: match kind {
            ShardKind::Source => DbShardKind::Src,
            ShardKind::Repository => DbShardKind::Repo,
        },
        name: &storage.shard,
        internal_url: storage.internal_url.as_str(),
        external_url: storage.external_url.as_str(),
        default: if storage.default_shard {
            ShardDefault::Promote
        } else {
            ShardDefault::Keep
        },
    };
    let auth = load_authenticator(
        kind,
        storage.capability_keys,
        storage.service_auth,
        storage.planner_auth,
    )
    .await?;
    let db_options = DbOptions::from(&database).application_name(component.name());
    let db = Db::connect(&db_options)
        .await
        .context("connect storage to PostgreSQL")?;
    checks.database.set(true);
    let listener = TcpListener::bind(storage.listen)
        .await
        .context("bind storage data listener")?;
    let mut transaction = db
        .pool()
        .begin()
        .await
        .context("begin shard registration")?;
    let registered = PgStorageShards
        .register_shard(&mut transaction, registration)
        .await
        .context("register storage shard")?;
    transaction
        .commit()
        .await
        .context("commit storage shard registration")?;
    let id = ShardId(registered.id);
    let endpoint = ShardEndpoint {
        kind,
        id,
        name: registered.name,
        internal_url: storage.internal_url,
        external_url: storage.external_url,
    };
    let (router, repository, source) = match role {
        StorageRole::Source(policy, limits, scmsync) => {
            let peers = StorageClient::new(
                ShardRouter::new(Arc::new(PgShardCatalog::new(db.clone()))),
                ServiceToken::default(),
            )
            .map_err(|error| error.without_url())
            .context("configure source peer storage client")?;
            let state = SrcstoreState::new(volume.clone(), &endpoint, db.clone(), auth)
                .context("configure source storage routes")?
                .with_service_policy(policy)
                .with_layer_limits(limits)
                .with_scmsync_limits(scmsync)
                .with_peer_storage(peers);
            state
                .recover_service_staging()
                .await
                .map_err(|_| anyhow::anyhow!("recover source service staging"))?;
            (
                obsr_source::srcstore::router(state.clone()),
                None,
                Some((state, id)),
            )
        }
        StorageRole::Repository {
            signer,
            evidence,
            pesign,
            plan_cache,
        } => {
            let peers = StorageClient::new(
                ShardRouter::new(Arc::new(PgShardCatalog::new(db.clone()))),
                ServiceToken::default(),
            )
            .map_err(|error| error.without_url())
            .context("configure repository transfer peer client")?;
            let repository = Repostore::open(
                volume.clone(),
                &endpoint,
                db.clone(),
                auth.clone(),
                VolumeSettings {
                    root: storage.data_dir,
                    max_object_bytes: storage.max_object_bytes.get(),
                    evidence,
                    pesign,
                    plan_cache: match plan_cache {
                        Some(config) => Some(open_plan_cache(config).await?),
                        None => None,
                    },
                },
            )
            .await
            .context("initialize repository storage")?;
            let transfers = transfer::Coordinator::new(db.clone(), id, auth.clone(), peers.clone());
            let transfer_routes = repository.transfer_router(peers, signer.clone());
            let identity = repostore::router(
                auth,
                ShardDescription {
                    kind,
                    id,
                    name: endpoint.name,
                },
            );
            (
                repository
                    .router()
                    .merge(identity)
                    .merge(transfer_routes)
                    .merge(transfers.router()),
                Some((repository, signer, transfers)),
                None,
            )
        }
    };
    checks.volume_report.send_replace(Some(VolumeReport {
        shard_id: id,
        role: component.name(),
        reserve_bytes: storage.reserve_free_bytes,
        sample,
    }));
    checks.registration.set(true);
    tracing::info!(
        shard = storage.shard,
        shard_id = id.0,
        "serving storage shard"
    );
    Ok(RunningStorage {
        listener,
        router,
        dependencies: Dependencies {
            db,
            volume,
            reserve_free_bytes: storage.reserve_free_bytes,
            shard_id: id,
            component,
        },
        repository,
        source,
    })
}

async fn open_plan_cache(config: RepostorePlanCacheConfig) -> Result<PlanCache> {
    let builder = CacheClient::builder(config.endpoint.as_str())
        .context("configure repository plan cache endpoint")?;
    let ca = match config.ca_file {
        Some(path) => Some(
            tokio::fs::read(&path)
                .await
                .with_context(|| format!("read plan cache CA {}", path.display()))?,
        ),
        None => None,
    };
    let builder = if let Some(ca) = &ca {
        builder.ca_pem(ca)
    } else {
        builder
    };
    let client = builder
        .build()
        .context("configure repository plan cache TLS")?;
    Ok(PlanCache::new(client, ServiceToken::default()))
}

async fn sample_space(volume: &Volume, metrics: StorageMetrics) -> Result<SpaceSample, StoreError> {
    let free = volume.available_bytes().await?;
    metrics.volume_free(free);
    Ok(SpaceSample::observe(free))
}

pub(super) async fn postgres_ready(db: &Db) -> bool {
    time::timeout(POSTGRES_CHECK_TIMEOUT, async {
        let mut connection = db.pool().acquire().await?;
        connection.ping().await
    })
    .await
    .is_ok_and(|result| result.is_ok())
}

// Helm names the dedicated controller `<release>-service-runner`. Classification
// only partitions complete, explicitly configured TokenReview usernames.
fn is_runner_account(account: &str) -> bool {
    account.ends_with("-service-runner") || account.ends_with(":service-runner")
}

fn storage_accounts(accounts: Vec<String>) -> (HashSet<String>, HashSet<String>) {
    accounts
        .into_iter()
        .partition(|account| is_runner_account(account))
}

pub(super) async fn load_capability_keyring(
    capability_keys: Vec<CapabilityPublicKeyConfig>,
) -> Result<CapabilityKeyring> {
    let mut entries = Vec::with_capacity(capability_keys.len());
    for key in capability_keys {
        let pem = tokio::fs::read_to_string(&key.public_key_file)
            .await
            .with_context(|| format!("read worker capability key {:?}", key.kid))?;
        entries.push((key.kid, pem));
    }
    CapabilityKeyring::from_pem_entries(entries).context("load worker capability keys")
}

pub(super) async fn load_service_verifier(auth: ServiceAuthConfig) -> Result<TokenReviewVerifier> {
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

async fn load_authenticator(
    kind: ShardKind,
    capability_keys: Vec<CapabilityPublicKeyConfig>,
    auth: ServiceAuthConfig,
    planner_auth: Option<ServiceAuthConfig>,
) -> Result<CallerAuthenticator> {
    if let Some(config) = &planner_auth {
        ensure!(
            config
                .allowed_service_accounts
                .iter()
                .all(|account| !is_runner_account(account)),
            "planner allowlist must not contain source service runners"
        );
    }
    let keyring = load_capability_keyring(capability_keys).await?;
    let reviewer = auth.token_review;
    ServiceToken::new(&reviewer.token_file)
        .authorization()
        .await
        .context("read initial Kubernetes TokenReview service credential")?;
    // Only explicitly allowlisted subjects are eligible. Never accept a runner
    // as an ordinary storage peer, even on a repository shard.
    let (runners, services) = storage_accounts(auth.allowed_service_accounts);
    let runner = if kind == ShardKind::Source && !runners.is_empty() {
        const AUDIENCE: &str = "obsr.source.service.v1";
        ensure!(
            auth.audience != AUDIENCE,
            "runner and storage audiences must differ"
        );
        Some(
            TokenReviewVerifier::new(TokenReviewOptions::new(
                reviewer.api_server.clone(),
                reviewer.ca_file.clone(),
                reviewer.token_file.clone(),
                AUDIENCE.to_owned(),
                runners,
                auth.cache_ttl.as_std(),
            ))
            .await
            .context("configure source runner TokenReview")?,
        )
    } else {
        None
    };
    let service = TokenReviewVerifier::new(TokenReviewOptions::new(
        reviewer.api_server,
        reviewer.ca_file,
        reviewer.token_file,
        auth.audience,
        services,
        auth.cache_ttl.as_std(),
    ))
    .await
    .context("configure Kubernetes TokenReview")?;
    let mut auth = CallerAuthenticator::new(keyring, service);
    if let Some(runner) = runner {
        auth = auth.with_runner(runner);
    }
    // Only the ordinary service allowlist participates in runner classification.
    if kind == ShardKind::Source
        && let Some(config) = planner_auth
    {
        let planner = load_service_verifier(config)
            .await
            .context("configure source planner TokenReview")?;
        auth = auth.with_planner_service(planner);
    }
    Ok(auth)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use axum::body::{Body, to_bytes};
    use axum::http::{Request, StatusCode};
    use metrics_exporter_prometheus::PrometheusBuilder;
    use obsr_config::EnvSource;
    use tower::ServiceExt;

    use super::*;

    #[test]
    fn runner_accounts_are_never_ordinary_storage_peers() {
        let runner = "system:serviceaccount:build:obsr-service-runner";
        let plain = "system:serviceaccount:build:service-runner";
        let api = "system:serviceaccount:service-runner:api";
        let (runners, services) = storage_accounts(vec![runner.into(), plain.into(), api.into()]);
        assert_eq!(runners, HashSet::from([runner.into(), plain.into()]));
        assert_eq!(services, HashSet::from([api.into()]));
    }

    #[tokio::test]
    async fn source_runner_cannot_be_configured_as_planner() {
        let dir = tempfile::tempdir().expect("temporary storage configuration");
        let config = storage_config(dir.path(), "main");
        let planner = serde_json::from_value(serde_json::json!({
            "audience": "obsr.planner.service.v1",
            "allowed_service_accounts": ["system:serviceaccount:build:obsr-service-runner"],
        }))
        .expect("planner authentication config");
        let error = load_authenticator(
            ShardKind::Source,
            config.capability_keys,
            config.service_auth,
            Some(planner),
        )
        .await
        .expect_err("runner identity must not acquire planner permissions");
        assert!(
            error
                .to_string()
                .contains("planner allowlist must not contain source service runners")
        );
    }

    fn storage_config(dir: &Path, shard: &str) -> StorageConfig {
        let file = dir.join(format!("{shard}.yaml"));
        fs::write(
            &file,
            format!(
                "\
database:
  url: postgres://postgres@database/obsr
storage:
  listen: 127.0.0.1:0
  shard: {shard}
  internal_url: http://srcstore/
  external_url: https://storage.example/srcstore/{shard}/
  data_dir: '{}'
  reserve_free_bytes: 0
  service_auth:
    allowed_service_accounts: ['system:serviceaccount:obsr:api']
",
                dir.join("volume").display()
            ),
        )
        .expect("write storage configuration");
        load::<SrcstoreConfig>(&LoadOptions {
            file: FileSource::Path(file),
            env: EnvSource::None,
            ..LoadOptions::default()
        })
        .expect("valid storage configuration")
        .storage
    }

    async fn unready_components(admin: &Router) -> String {
        let response = admin
            .clone()
            .oneshot(
                Request::get("/readyz")
                    .body(Body::empty())
                    .expect("probe request"),
            )
            .await
            .expect("infallible router");
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let bytes = to_bytes(response.into_body(), 1024)
            .await
            .expect("bounded probe response");
        str::from_utf8(&bytes)
            .expect("probe response UTF-8")
            .to_owned()
    }

    #[tokio::test]
    async fn volume_startup_checks_identity_and_free_space_before_readiness() {
        let dir = tempfile::tempdir().expect("temporary storage directory");
        fs::create_dir(dir.path().join("volume")).expect("create volume mount point");
        let config = storage_config(dir.path(), "main");
        let health = Health::new();
        let checks = Checks::new(&health);
        let admin = Component::Storage(ShardKind::Source)
            .status(health)
            .admin_router(None);

        let initial = unready_components(&admin).await;
        for dependency in ["volume", "database", "registration"] {
            assert!(initial.contains(dependency), "{initial}");
        }

        let mut insufficient_space = storage_config(dir.path(), "main");
        insufficient_space.reserve_free_bytes = u64::MAX;
        let error = checks
            .open_volume(ShardKind::Source, &insufficient_space)
            .await
            .expect_err("reserve larger than the volume must fail startup");
        assert!(error.to_string().contains("below its"));
        assert!(unready_components(&admin).await.contains("volume"));

        let mounted = checks
            .open_volume(ShardKind::Source, &config)
            .await
            .expect("correct volume with adequate space");
        let waiting_for_registration = unready_components(&admin).await;
        assert!(waiting_for_registration.contains("database"));
        assert!(waiting_for_registration.contains("registration"));
        assert!(!waiting_for_registration.contains("volume"));
        drop(mounted);

        checks.unready();
        let different_shard = storage_config(dir.path(), "another");
        let error = checks
            .open_volume(ShardKind::Source, &different_shard)
            .await
            .expect_err("wrong shard's volume must fail startup");
        assert!(matches!(
            error.downcast_ref::<StoreError>(),
            Some(StoreError::InvalidIdentity)
        ));
        assert!(unready_components(&admin).await.contains("volume"));
    }

    #[test]
    fn free_space_gauge_reports_the_measured_available_bytes() {
        let dir = tempfile::tempdir().expect("temporary volume mount point");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("test runtime");
        let recorder = PrometheusBuilder::new().build_recorder();
        let free = metrics::with_local_recorder(&recorder, || {
            runtime.block_on(async {
                let volume = Volume::open(
                    dir.path(),
                    VolumeIdentity::new("repo", "main"),
                    VolumeOptions::default(),
                )
                .await
                .expect("test volume");
                sample_space(&volume, StorageMetrics::for_shard(ShardKind::Repository))
                    .await
                    .expect("measure free space on test volume")
                    .available_bytes
            })
        });
        let scrape = recorder.handle().render();
        let gauge = scrape
            .lines()
            .find_map(|line| line.strip_prefix("obsr_repostore_volume_free_bytes "))
            .expect("repository free-space gauge exported");
        assert_eq!(gauge.parse::<f64>().expect("numeric gauge"), free as f64);
    }
}
