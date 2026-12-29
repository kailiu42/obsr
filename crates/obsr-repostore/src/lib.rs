//! Domain: `obsr-backend-core`.
//!
//! Owns binary repository storage: uploads, result import, `:full` and solv
//! indexes, log archival, signing execution, and downloads.
//!
//! RFC-0001 §§4, 6, 10; OBSR-10, OBSR-18, and OBSR-21.

mod cpio;
mod cpio_view;
mod download;
mod evidence;
mod full;
mod headers;
mod importer;
mod published;
mod repository;
pub mod scc;
#[cfg(not(feature = "testing"))]
mod signing;
#[cfg(feature = "testing")]
pub mod signing;
mod state;
#[cfg(test)]
mod tests;
mod transfer;
mod upload;
mod wipe;
mod writer;

pub use evidence::EvidenceSettings;
pub use signing::steps::{StepError, WrittenOutputs, complete_with_outputs, write_arch_outputs};

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use axum::Router;
use futures_util::stream::{self, StreamExt as _};
use obsr_config::components::PesignPolicy;
use obsr_db::build::Target;
use obsr_db::pool::Db;
use obsr_db::wakeup::{PgWakeupBus, Subscription as _, Topic, Wakeup, WakeupBus as _};
use obsr_db::yocto::results::YoctoImportPlan;
use obsr_filestore::Volume;
use obsr_storage_client::server::auth::CallerAuthenticator;
use obsr_storage_client::sign::SignClient;
use obsr_storage_client::worker::CacheClient;
use obsr_storage_client::{
    ServiceToken, ShardDescription, ShardEndpoint, ShardKind, StorageClient,
};
use obsr_yocto::plan::PlanGraph;
use tokio::time::{self, MissedTickBehavior};
use tokio_util::sync::CancellationToken;

use crate::importer::{Progress, Queue};
use crate::state::{RepostoreHandle, RepostoreState};

const IMPORT_CONCURRENCY: usize = 4;
const RESCAN_INTERVAL: Duration = Duration::from_secs(5);
const GC_INTERVAL: Duration = Duration::from_secs(10 * 60);
const RETAINED_INTERVAL: Duration = Duration::from_secs(30);

/// Repository volume settings used for upload and import.
#[derive(Debug)]
pub struct VolumeSettings {
    /// Absolute local path to the root of the opened repository volume.
    pub root: PathBuf,
    /// Maximum aggregate bytes staged by one build attempt.
    pub max_object_bytes: u64,
    /// Optional pre-signing evidence archive for isolated QA shards.
    pub evidence: Option<EvidenceSettings>,
    /// Exact project/package pairs allowed to perform pesign follow-ups.
    pub pesign: PesignPolicy,
    /// Trusted cachestore used to import Yocto results, if enabled.
    pub plan_cache: Option<PlanCache>,
}

/// Service access to installed Yocto plan blobs.
#[derive(Clone)]
pub struct PlanCache {
    client: CacheClient,
    credential: ServiceToken,
}

impl std::fmt::Debug for PlanCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlanCache").finish_non_exhaustive()
    }
}

impl PlanCache {
    /// Binds one explicitly configured cache client to the projected service credential.
    #[must_use]
    pub fn new(client: CacheClient, credential: ServiceToken) -> Self {
        Self { client, credential }
    }
}

/// The HTTP endpoints and durable import loop for one repository shard.
#[derive(Debug, Clone)]
pub struct Repostore {
    state: RepostoreHandle,
    external_prefix: String,
}

impl Repostore {
    /// Binds one repository endpoint to the matching open volume.
    ///
    /// # Errors
    ///
    /// Returns an error for an endpoint of the wrong kind, an invalid route
    /// prefix, a pool too small for concurrent imports and reads, failure to
    /// open the configured QA archive, or failure to recover a pending
    /// volume transaction.
    pub async fn open(
        volume: Volume,
        endpoint: &ShardEndpoint,
        db: Db,
        auth: CallerAuthenticator,
        settings: VolumeSettings,
    ) -> Result<Self> {
        ensure!(
            endpoint.kind == ShardKind::Repository,
            "expected a repository shard endpoint"
        );
        ensure!(
            db.pool().options().get_max_connections() as usize > IMPORT_CONCURRENCY,
            "repository pool needs more than {IMPORT_CONCURRENCY} connections"
        );
        let path = endpoint.external_url.path();
        ensure!(
            path.starts_with('/') && !path.contains(['{', '}']),
            "invalid repository gateway prefix"
        );
        let evidence = match settings.evidence {
            Some(config) => Some(evidence::EvidenceStore::open(config, &settings.root).await?),
            None => None,
        };
        let state = RepostoreHandle(Arc::new(RepostoreState {
            db,
            volume,
            shard: ShardDescription {
                id: endpoint.id,
                kind: endpoint.kind,
                name: endpoint.name.clone(),
            },
            auth,
            root: settings.root,
            max_object_bytes: settings.max_object_bytes,
            evidence,
            pesign: settings.pesign,
            plan_cache: settings.plan_cache,
            scc_storage: Default::default(),
            yocto_backoff: Default::default(),
            yocto_unavailable: Default::default(),
            staging_id: Default::default(),
            staging: Default::default(),
            attempts: Default::default(),
            transfers: Default::default(),
            imports: Default::default(),
            views: Default::default(),
            unsettled: Default::default(),
            retained: Default::default(),
        }));
        importer::recovery::clear_staging(&state).await?;
        importer::recover(&state)
            .await
            .context("recover repository volume")?;
        scc::recover_prepares(&state)
            .await
            .context("recover local SCC preparations")?;
        Ok(Self {
            state,
            external_prefix: path.trim_end_matches('/').to_owned(),
        })
    }

    /// Serves internal operations, capability-only worker operations and public repositories.
    pub fn router(&self) -> Router {
        let worker = upload::worker_routes().merge(download::worker_routes());
        let mut router = Router::new()
            .without_v07_checks()
            .merge(upload::routes())
            .merge(download::routes())
            .merge(cpio_view::routes())
            .merge(published::routes())
            .merge(repository::routes())
            .merge(scc::routes())
            .merge(wipe::routes())
            .merge(worker.clone());
        if !self.external_prefix.is_empty() {
            router = router.nest(&self.external_prefix, worker);
        }
        router.with_state(self.state.clone())
    }

    /// Serves authenticated transfer preparation, input, and committed-result operations.
    pub fn transfer_router(&self, storage: StorageClient, signer: SignClient) -> Router {
        let _ = self.state.scc_storage.set(storage.clone());
        transfer::router(self.state.clone(), storage, signer)
    }

    /// Signs sealed results for this shard until shutdown, draining active claims before exit.
    ///
    /// # Errors
    ///
    /// Returns an error if the process cannot identify itself as the lease owner.
    pub async fn run_signing(
        &self,
        client: &SignClient,
        shutdown: &CancellationToken,
    ) -> Result<()> {
        signing::run(self, client, shutdown).await
    }

    /// Processes queued imports until shutdown, finishing in-flight work before returning.
    pub async fn run(&self, shutdown: &CancellationToken) {
        let state = &self.state;
        let hint = format!("import:{}", state.shard.id);
        let bus = match PgWakeupBus::connect(&state.db).await {
            Ok(bus) => Some(bus),
            Err(error) => {
                tracing::warn!(%error, "repository wakeups unavailable; polling import queue");
                None
            }
        };
        let mut subscription = match &bus {
            Some(bus) => bus.subscribe(&[Topic::Dispatch]).await.ok(),
            None => None,
        };
        let mut rescan = time::interval(RESCAN_INTERVAL);
        rescan.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut gc = time::interval_at(time::Instant::now() + GC_INTERVAL, GC_INTERVAL);
        gc.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut retained =
            time::interval_at(time::Instant::now() + RETAINED_INTERVAL, RETAINED_INTERVAL);
        retained.set_missed_tick_behavior(MissedTickBehavior::Delay);
        metrics::describe_histogram!(
            "obsr_repostore_import_seconds",
            "Repository result import time"
        );
        metrics::describe_counter!(
            "obsr_repostore_yocto_import_failures_total",
            "Rejected or deferred Yocto result imports"
        );
        metrics::describe_gauge!(
            "obsr_repostore_yocto_imports_deferred",
            "Yocto result imports waiting to retry"
        );
        metrics::describe_gauge!(
            "obsr_repostore_yocto_import_unavailable",
            "Pending Yocto result imports are paused because the plan cache is not configured"
        );
        metrics::gauge!("obsr_repostore_yocto_import_unavailable").set(0.0);
        loop {
            tokio::select! {
                biased;
                () = shutdown.cancelled() => break,
                _ = gc.tick() => {
                    if let Err(error) = importer::gc(state).await {
                        tracing::error!(?error, "repository volume maintenance failed");
                    }
                    if let Err(error) = scc::gc::sweep(state).await {
                        tracing::warn!(%error, "SCC volume reclamation deferred");
                    }
                    continue;
                }
                _ = retained.tick() => {
                    importer::yocto::retained::reconcile_pending(state).await;
                    continue;
                }
                _ = rescan.tick() => {}
                notification = async {
                    match &mut subscription {
                        Some(subscription) => subscription.recv().await,
                        None => std::future::pending().await,
                    }
                } => match notification {
                    Some(Wakeup::Resync) => {}
                    Some(Wakeup::Hint { hint: received, .. }) if received == hint => {}
                    Some(_) => continue,
                    None => {
                        subscription = None;
                        continue;
                    }
                }
            }
            importer::recovery::repair_unsettled(state).await;
            drain_imports(state, shutdown, importer::yocto::installed_plan).await;
        }
    }
}

async fn drain_imports(
    state: &RepostoreState,
    shutdown: &CancellationToken,
    load: impl AsyncFn(&RepostoreState, &Target, &YoctoImportPlan) -> Result<PlanGraph>,
) {
    // Let periodic volume maintenance run even if the queue stays busy.
    let deadline = time::Instant::now() + RESCAN_INTERVAL;
    let queues = [Queue::Package, Queue::Yocto];
    let mut active = [true; 2];
    let mut yocto_unavailable = false;
    let load = &load;
    while active.contains(&true) && !shutdown.is_cancelled() {
        let mut batch = stream::iter(0..IMPORT_CONCURRENCY)
            .map(move |_| async move {
                let mut outcomes = [const { Ok(Progress::Idle) }; 2];
                for (i, queue) in queues.into_iter().enumerate() {
                    if !active[i] {
                        continue;
                    }
                    let started = Instant::now();
                    let result = importer::import_one(state, queue, load).await;
                    if !matches!(result, Ok(Progress::Idle | Progress::Unavailable)) {
                        metrics::histogram!("obsr_repostore_import_seconds", "queue" => queue.label())
                            .record(started.elapsed().as_secs_f64());
                    }
                    outcomes[i] = result;
                }
                outcomes
            })
            .buffer_unordered(IMPORT_CONCURRENCY);
        let mut advanced = [false; 2];
        let mut stopped = [false; 2];
        while let Some(outcomes) = batch.next().await {
            for (i, result) in outcomes.into_iter().enumerate() {
                match result {
                    Ok(Progress::Imported) => advanced[i] = true,
                    Ok(Progress::Idle) => {}
                    Ok(Progress::Unavailable) => {
                        stopped[i] = true;
                        yocto_unavailable = true;
                    }
                    Err(error) => {
                        stopped[i] = true;
                        tracing::error!(
                            queue = queues[i].label(),
                            ?error,
                            "repository result import failed"
                        );
                    }
                }
            }
        }
        if time::Instant::now() >= deadline {
            break;
        }
        active = std::array::from_fn(|i| advanced[i] && !stopped[i]);
    }
    if !yocto_unavailable || shutdown.is_cancelled() {
        return;
    }
    // Check only once per drain for a configuration alert. Unconfigured slots
    // never scan or stage work, and this probe cannot stop package draining.
    let pending = match importer::yocto::has_pending(state).await {
        Ok(pending) => pending,
        Err(error) => {
            tracing::warn!(?error, "could not check paused Yocto import queue");
            return;
        }
    };
    metrics::gauge!("obsr_repostore_yocto_import_unavailable").set(if pending { 1.0 } else { 0.0 });
    let was_unavailable = state.yocto_unavailable.swap(pending, Ordering::Relaxed);
    if pending && !was_unavailable {
        tracing::error!("Yocto result imports paused: repository plan cache is not configured");
    }
}
