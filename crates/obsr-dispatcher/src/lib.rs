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
mod healing;
mod inputs;
pub mod lease;
pub mod liveness;
mod logs;
mod maintenance;
pub mod matching;
mod pesign;
mod project_certificate;
mod project_public_key;
pub mod reaper;
mod reservations;
pub mod server;
mod service;
mod session;
mod sizing;
mod telemetry;
#[cfg(feature = "testing")]
pub mod testing;
pub mod upload;
mod wakeup;
mod yocto;
mod yocto_progress;

use std::{fmt::Display, sync::Arc};

use obsr_config::components::{DispatcherConfig, DispatcherSettings};
use obsr_db::build::jobs::YoctoDomainCaps;
use obsr_db::{pool::Db, redis::Redis, wakeup::PgWakeupBus};
use obsr_proto::capability::{CapabilityKeyring, CapabilitySigner};
use obsr_storage_client::StorageClient;
use tokio_util::sync::CancellationToken;
use tonic::Status;

pub use clock::Clock;
#[cfg(feature = "testing")]
pub use clock::ManualClock;
pub use project_certificate::{PesignPreflight, pesign_preflight};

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
    sizing: sizing::Sizing,
    yocto_caps: YoctoDomainCaps,
    yocto_progress: Option<yocto_progress::Publisher>,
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
    /// Returns an error for invalid sizing parameters or a PG listener failure.
    pub async fn new(
        mut settings: DispatcherSettings,
        db: Db,
        redis: Option<Redis>,
        dependencies: GatewayDependencies,
        shutdown: CancellationToken,
    ) -> anyhow::Result<Self> {
        let sizing = sizing::Sizing::new(&mut settings.sizing)?;
        let bus = PgWakeupBus::connect(&db).await?;
        let caps = &mut settings.yocto.domain_concurrency;
        let yocto_caps = YoctoDomainCaps {
            default: caps.default,
            overrides: std::mem::take(&mut caps.overrides),
        };
        let yocto_progress = redis.as_ref().map(|redis| {
            yocto_progress::Publisher::start(
                redis.clone(),
                dependencies.clock.clone(),
                shutdown.clone(),
            )
        });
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
            sizing,
            yocto_caps,
            yocto_progress,
        }));
        wakeup::start(&gateway).await?;
        if let Err(error) = sizing::refresh_pools(&gateway).await {
            tracing::warn!(%error, "could not load initial sizing pool state");
        }
        // Fixed-spec workers use recipe medians even when adaptive sizing is off.
        tokio::spawn(sizing::refresh(gateway.clone()));
        Ok(gateway)
    }
}

// Pass only credential-safe errors here; dependency diagnostics stay server-side.
fn unavailable<E: Display>(error: E) -> Status {
    tracing::warn!(%error, "dispatcher dependency unavailable");
    Status::unavailable("dispatcher dependency unavailable")
}

#[cfg(test)]
mod tests {
    use std::{io, str, sync::Mutex};

    use tonic::Code;
    use tracing::subscriber::with_default;
    use tracing_subscriber::fmt::MakeWriter;

    use super::*;

    struct BufferWriter(Arc<Mutex<Vec<u8>>>);

    impl<'writer> MakeWriter<'writer> for BufferWriter {
        type Writer = <Mutex<Vec<u8>> as MakeWriter<'writer>>::Writer;

        fn make_writer(&'writer self) -> Self::Writer {
            self.0.make_writer()
        }
    }

    #[test]
    fn dependency_error_is_logged_but_not_sent_to_the_worker() {
        const DETAIL: &str = "dependency-specific failure";
        let output = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(BufferWriter(Arc::clone(&output)))
            .finish();

        let status = with_default(subscriber, || unavailable(io::Error::other(DETAIL)));

        assert_eq!(status.code(), Code::Unavailable);
        assert_eq!(status.message(), "dispatcher dependency unavailable");
        let output = output.lock().expect("log buffer lock not poisoned");
        let output = str::from_utf8(&output).expect("logs are UTF-8");
        assert!(output.contains(DETAIL), "missing error detail: {output:?}");
    }
}
