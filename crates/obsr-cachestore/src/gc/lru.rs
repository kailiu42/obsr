use std::{num::NonZeroUsize, ops::ControlFlow, time::SystemTime};

use obsr_filestore::StoreError;
use obsr_storage_client::cache::CacheClass;
use tokio_util::sync::CancellationToken;

use super::{
    record_deletion,
    select::{Oldest, exceeds_high, exceeds_low},
};
use crate::{CacheStore, store::CacheCandidate};

#[derive(Clone, Copy)]
pub(super) enum Scope<'a> {
    Quota { domain: i64, limit: u64 },
    Volume(&'a [i64]),
}

impl Scope<'_> {
    async fn usage(self, store: &CacheStore) -> Result<(u64, u64), StoreError> {
        match self {
            Self::Quota { domain, limit } => {
                Ok((store.usage(domain, CacheClass::Sstate).bytes, limit))
            }
            Self::Volume(_) => {
                let usage = store.physical_usage().await?;
                Ok((usage.used_bytes, usage.total_bytes))
            }
        }
    }
}

pub(super) struct Lru<'a> {
    store: &'a CacheStore,
    cutoff: SystemTime,
    batch: NonZeroUsize,
    shutdown: &'a CancellationToken,
}

impl<'a> Lru<'a> {
    pub(super) fn new(
        store: &'a CacheStore,
        cutoff: SystemTime,
        batch: NonZeroUsize,
        shutdown: &'a CancellationToken,
    ) -> Self {
        Self {
            store,
            cutoff,
            batch,
            shutdown,
        }
    }

    pub(super) async fn reclaim(&self, scope: Scope<'_>) -> Result<(), StoreError> {
        if self.shutdown.is_cancelled() || matches!(scope, Scope::Volume([])) {
            return Ok(());
        }
        let (used, total) = scope.usage(self.store).await?;
        if !exceeds_high(used, total) {
            return Ok(());
        }
        let (domains, reason) = match &scope {
            Scope::Quota { domain, .. } => (std::slice::from_ref(domain), "quota"),
            Scope::Volume(domains) => (*domains, "volume"),
        };
        loop {
            let mut oldest = Oldest::<CacheCandidate>::new(self.cutoff, self.batch);
            for &domain in domains {
                if self.shutdown.is_cancelled() {
                    return Ok(());
                }
                let shutdown = self.shutdown.clone();
                oldest = self
                    .store
                    .scan(domain, CacheClass::Sstate, oldest, move |oldest, object| {
                        if shutdown.is_cancelled() {
                            return ControlFlow::Break(());
                        }
                        oldest.consider(object.mtime, object);
                        ControlFlow::Continue(())
                    })
                    .await?;
            }
            let mut candidates = oldest.ordered();
            let exhausted = candidates.len() < self.batch.get();
            for object in &mut candidates {
                if self.shutdown.is_cancelled() {
                    return Ok(());
                }
                let (used, total) = scope.usage(self.store).await?;
                if !exceeds_low(used, total) {
                    return Ok(());
                }
                if self.store.remove_if_unchanged(&object).await? {
                    record_deletion(&object.key, reason);
                }
            }
            if exhausted {
                return Ok(());
            }
            let (used, total) = scope.usage(self.store).await?;
            if !exceeds_low(used, total) {
                return Ok(());
            }
        }
    }
}
