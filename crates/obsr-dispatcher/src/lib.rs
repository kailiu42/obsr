//! Domain: `obsr-backend-core`.
//!
//! Owns worker sessions, pull-based job dispatch, cancellation, worker
//! liveness, and live build log forwarding.
//!
//! RFC-0001 §§4, 8; OBSR-20.

pub mod auth;
pub mod capability;
mod clock;
mod dispatch;
mod inputs;
pub mod lease;
pub mod liveness;
mod logs;
pub mod matching;
pub mod reaper;
pub mod server;
mod service;
mod session;
#[cfg(feature = "testing")]
pub mod testing;
pub mod upload;
mod wakeup;

use std::sync::Arc;

use obsr_config::components::{DispatcherConfig, DispatcherSettings};
use obsr_db::{pool::Db, redis::Redis, wakeup::PgWakeupBus};
use obsr_proto::capability::{CapabilityKeyring, CapabilitySigner};
use obsr_storage_client::StorageClient;
use tokio_util::sync::CancellationToken;
use tonic::Status;

pub use clock::Clock;
#[cfg(feature = "testing")]
pub use clock::ManualClock;

/// Shared handle for all connections served by a single dispatcher replica.
#[derive(Clone)]
pub struct Gateway(Arc<Inner>);

struct Inner {
    db: Db,
    redis: Option<Redis>,
    settings: DispatcherSettings,
    auth: Arc<dyn auth::Authenticator>,
    signer: CapabilitySigner,
    keys: CapabilityKeyring,
    committer: Arc<dyn upload::ResultCommitter>,
    clock: Arc<dyn Clock>,
    live: Arc<dyn liveness::Liveness>,
    shutdown: CancellationToken,
    bus: PgWakeupBus,
    registry: session::Registry,
    claims: dispatch::Coordinator,
}

/// External services and key material used by a dispatcher replica.
pub struct GatewayDependencies {
    pub auth: Arc<dyn auth::Authenticator>,
    pub signer: CapabilitySigner,
    pub keys: CapabilityKeyring,
    pub committer: Arc<dyn upload::ResultCommitter>,
    pub clock: Arc<dyn Clock>,
    pub live: Arc<dyn liveness::Liveness>,
}

impl Gateway {
    /// Set up the authenticated gateway and start competing for reaper leadership.
    ///
    /// # Errors
    /// Returns an error if key loading, identity verification setup or PG subscription fails.
    pub async fn production(
        config: DispatcherConfig,
        db: Db,
        redis: Option<Redis>,
        storage: StorageClient,
        shutdown: CancellationToken,
    ) -> anyhow::Result<Self> {
        let (signer, keys) = capability::load(&config)?;
        let dependencies = GatewayDependencies {
            auth: Arc::new(auth::Oidc::new(&config).await?),
            signer,
            keys,
            committer: Arc::new(storage),
            clock: Arc::new(clock::SystemClock),
            live: Arc::new(liveness::RedisLiveness::new(redis.clone())),
        };
        let gateway = Self::new(config.dispatcher, db, redis, dependencies, shutdown).await?;
        tokio::spawn(reaper::run(gateway.clone()));
        Ok(gateway)
    }

    /// Start listening for dispatch events without starting the reaper.
    ///
    /// # Errors
    /// Returns an error if the dedicated PG listener cannot connect or subscribe.
    pub async fn new(
        settings: DispatcherSettings,
        db: Db,
        redis: Option<Redis>,
        dependencies: GatewayDependencies,
        shutdown: CancellationToken,
    ) -> anyhow::Result<Self> {
        let bus = PgWakeupBus::connect(&db).await?;
        let gateway = Self(Arc::new(Inner {
            db,
            redis,
            settings,
            auth: dependencies.auth,
            signer: dependencies.signer,
            keys: dependencies.keys,
            committer: dependencies.committer,
            clock: dependencies.clock,
            live: dependencies.live,
            shutdown,
            bus,
            registry: session::Registry::default(),
            claims: dispatch::Coordinator::default(),
        }));
        wakeup::start(&gateway).await?;
        Ok(gateway)
    }
}

// Database and transport errors may contain credentials or internal addresses.
fn unavailable<E>(_: E) -> Status {
    Status::unavailable("dispatcher dependency unavailable")
}
