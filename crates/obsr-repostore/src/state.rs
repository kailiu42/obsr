use std::collections::HashMap;
use std::hash::Hash;
use std::ops::Deref;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, Weak};

use axum::extract::FromRef;
use obsr_db::build::Target;
use obsr_db::pool::Db;
use obsr_filestore::Volume;
use obsr_model::types::{Attempt, JobId};
use obsr_storage_client::ShardDescription;
use obsr_storage_client::server::auth::CallerAuthenticator;
use tokio::sync::{Mutex as AsyncMutex, RwLock};

#[derive(Debug)]
pub(crate) struct RepostoreState {
    pub(crate) db: Db,
    pub(crate) volume: Volume,
    pub(crate) shard: ShardDescription,
    pub(crate) auth: CallerAuthenticator,
    pub(crate) root: PathBuf,
    pub(crate) max_object_bytes: u64,
    pub(super) attempts: Locks<(JobId, Attempt), RwLock<()>>,
    pub(super) targets: Locks<Target, AsyncMutex<()>>,
    pub(crate) import_claim: AsyncMutex<()>,
}

impl RepostoreState {
    pub(crate) fn attempt_lock(&self, job: JobId, attempt: Attempt) -> Arc<RwLock<()>> {
        self.attempts.get(&(job, attempt))
    }

    pub(crate) fn target_lock(&self, target: &Target) -> Arc<AsyncMutex<()>> {
        self.targets.get(target)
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
