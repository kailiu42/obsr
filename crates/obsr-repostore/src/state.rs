use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::ops::Deref;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, Weak};

use axum::extract::FromRef;
use obsr_config::components::PesignPolicy;
use obsr_db::build::Target;
use obsr_db::build::jobs::JobAttempt;
use obsr_db::pool::Db;
use obsr_filestore::Volume;
use obsr_model::types::{Attempt, JobId};
use obsr_storage_client::ShardDescription;
use obsr_storage_client::server::auth::CallerAuthenticator;
use tokio::sync::{Mutex as AsyncMutex, RwLock};

use crate::PlanCache;
use crate::evidence::EvidenceStore;
use crate::importer::yocto::Backoff;

/// Target lock order: imports (staging and replay), views (publication), then PG.
/// Take the writer advisory lock last among target locks and hold it through COMMIT.
/// Resolve the local target and release that connection before taking locks.
/// Readers only perform plain SELECTs and open immutable files under a shared
/// view lock. Never wait for imports or a PG row lock there: up to
/// `IMPORT_CONCURRENCY` claim transactions can hold connections and row locks
/// while waiting for the view writer. The pool must leave room for a reader.
///
/// All package and `:full` mutations require the view writer. Writers touching
/// `:tmp` also need the import lock first. Tokio queues new readers behind a
/// waiting writer; neither preparation nor response streaming holds a view lock.
/// Keep the lock tables separate so owned guards keep their weak entries live.
#[derive(Debug)]
pub(crate) struct RepostoreState {
    pub(crate) db: Db,
    pub(crate) volume: Volume,
    pub(crate) shard: ShardDescription,
    pub(crate) auth: CallerAuthenticator,
    pub(crate) root: PathBuf,
    pub(crate) max_object_bytes: u64,
    pub(crate) evidence: Option<EvidenceStore>,
    pub(crate) pesign: PesignPolicy,
    pub(crate) plan_cache: Option<PlanCache>,
    pub(crate) scc_storage: std::sync::OnceLock<obsr_storage_client::StorageClient>,
    pub(crate) yocto_backoff: Mutex<HashMap<JobAttempt, Backoff>>,
    pub(crate) yocto_unavailable: AtomicBool,
    pub(super) staging_id: std::sync::atomic::AtomicU64,
    pub(super) staging: Locks<u64, AsyncMutex<()>>,
    // The protected value is the newest signing claim to validate or replace an RPM.
    pub(super) attempts: Locks<(JobId, Attempt), RwLock<i32>>,
    pub(super) transfers: Locks<i64, AsyncMutex<()>>,
    pub(super) imports: Locks<Target, AsyncMutex<()>>,
    pub(super) views: Locks<Target, RwLock<()>>,
    // Survives cancellation and eviction of both weak lock entries. Startup
    // recovery replays durable intents before the volume starts serving reads.
    pub(super) unsettled: Mutex<HashSet<Target>>,
    // A scheduling hint, rebuilt from the volume on recovery.
    pub(super) retained: Mutex<HashSet<Target>>,
}

impl RepostoreState {
    pub(crate) fn staging_lock(&self, id: u64) -> Arc<AsyncMutex<()>> {
        self.staging.get(&id)
    }

    pub(crate) fn attempt_lock(&self, job: JobId, attempt: Attempt) -> Arc<RwLock<i32>> {
        self.attempts.get(&(job, attempt))
    }

    pub(crate) fn transfer_lock(&self, id: i64) -> Arc<AsyncMutex<()>> {
        self.transfers.get(&id)
    }

    /// Acquire before staging or replay, never while holding a view lock.
    pub(crate) fn import_lock(&self, target: &Target) -> Arc<AsyncMutex<()>> {
        self.imports.get(target)
    }

    /// Acquire shared for selection, exclusive for publication or repair.
    pub(crate) fn view_lock(&self, target: &Target) -> Arc<RwLock<()>> {
        self.views.get(target)
    }

    /// Inspect under the view lock, or under the import lock before replay.
    pub(crate) fn is_unsettled(&self, target: &Target) -> bool {
        self.unsettled
            .lock()
            .expect("publication set poisoned")
            .contains(target)
    }

    pub(crate) fn unsettled_targets(&self) -> Vec<Target> {
        self.unsettled
            .lock()
            .expect("publication set poisoned")
            .iter()
            .cloned()
            .collect()
    }

    /// Under the view writer, fence readers before attempting PG commit.
    pub(crate) fn mark_unsettled(&self, target: &Target) {
        self.unsettled
            .lock()
            .expect("publication set poisoned")
            .insert(target.clone());
    }

    /// Under the view writer, release the fence only after publication or replay.
    pub(crate) fn mark_settled(&self, target: &Target) {
        self.unsettled
            .lock()
            .expect("publication set poisoned")
            .remove(target);
    }

    pub(crate) fn track_retained(&self, target: &Target) {
        let mut retained = self.retained.lock().expect("retained set poisoned");
        if !retained.contains(target) {
            retained.insert(target.clone());
        }
    }

    pub(crate) fn clear_retained(&self, target: &Target) {
        self.retained
            .lock()
            .expect("retained set poisoned")
            .remove(target);
    }

    pub(crate) fn has_retained(&self, target: &Target) -> bool {
        self.retained
            .lock()
            .expect("retained set poisoned")
            .contains(target)
    }

    pub(crate) fn retained_targets(&self) -> Vec<Target> {
        self.retained
            .lock()
            .expect("retained set poisoned")
            .iter()
            .cloned()
            .collect()
    }
}

#[derive(Debug, Clone)]
pub(crate) struct RepostoreHandle(pub(super) Arc<RepostoreState>);

impl Deref for RepostoreHandle {
    type Target = RepostoreState;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl FromRef<RepostoreHandle> for CallerAuthenticator {
    fn from_ref(state: &RepostoreHandle) -> Self {
        state.auth.clone()
    }
}

#[derive(Debug)]
pub(super) struct Locks<K, L>(Mutex<HashMap<K, Weak<L>>>);

impl<K, L> Default for Locks<K, L> {
    fn default() -> Self {
        Self(Mutex::default())
    }
}

impl<K: Clone + Eq + Hash, L: Default> Locks<K, L> {
    fn get(&self, key: &K) -> Arc<L> {
        let mut locks = self.0.lock().expect("repository lock table poisoned");
        if let Some(lock) = locks.get(key).and_then(Weak::upgrade) {
            return lock;
        }
        // Prune dead keys only when inserting would otherwise grow the table.
        if locks.len() == locks.capacity() {
            locks.retain(|_, lock| lock.strong_count() != 0);
        }
        let lock = Arc::new(L::default());
        locks.insert(key.clone(), Arc::downgrade(&lock));
        lock
    }
}
