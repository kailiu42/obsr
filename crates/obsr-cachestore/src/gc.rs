//! Cache reclamation and hash-equivalence retention.

mod lru;
mod retention;
mod select;
#[cfg(test)]
mod tests;

use std::{
    collections::HashMap,
    num::NonZeroUsize,
    time::{Duration, SystemTime},
};

use obsr_db::yocto::{domains, hashequiv};
use obsr_filestore::StoreError;
use sqlx::PgPool;
use time::OffsetDateTime;
use tokio::time::MissedTickBehavior;
use tokio_util::sync::CancellationToken;

use crate::CacheStore;

/// Settings for the single cache collector.
#[derive(Debug, Clone, Copy)]
pub struct GcOptions {
    /// Delay between collection rounds.
    pub interval: Duration,
    /// Minimum idle time before sstate can be reclaimed.
    pub min_idle: Duration,
    /// Minimum age of unreferenced plan and attribution objects.
    pub plan_grace: Duration,
    /// Minimum idle time for unreferenced downloads; `None` keeps all downloads.
    pub download_retention: Option<Duration>,
    /// Idle time before hash-equivalence bindings can be reclaimed.
    pub hashequiv_retention: Duration,
    /// Maximum candidates per LRU batch, retained plans per page, or bindings per domain.
    pub batch: u32,
}

impl Default for GcOptions {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(300),
            min_idle: Duration::from_secs(3_600),
            plan_grace: Duration::from_secs(86_400),
            download_retention: None,
            hashequiv_retention: Duration::from_secs(30 * 86_400),
            batch: 1_000,
        }
    }
}

#[derive(Debug, thiserror::Error)]
enum GcError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Database(#[from] sqlx::Error),
    #[error(transparent)]
    Domains(#[from] domains::DomainError),
}

/// Runs collection until cancelled. Usage accounting must be initialized
/// successfully before the first round; failed initialization is retried.
pub async fn run(store: CacheStore, pool: PgPool, options: GcOptions, shutdown: CancellationToken) {
    if options.interval.is_zero() || options.batch == 0 {
        tracing::error!("cache GC requires a nonzero interval and batch size");
        return;
    }
    let mut ticker = tokio::time::interval(options.interval);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut initialized = false;
    loop {
        tokio::select! {
            biased;
            () = shutdown.cancelled() => return,
            _ = ticker.tick() => {}
        }
        if !initialized {
            let result = tokio::select! {
                biased;
                () = shutdown.cancelled() => return,
                result = store.initialize_usage() => result,
            };
            match result {
                Ok(()) => initialized = true,
                Err(error) => {
                    tracing::warn!(%error, "cache GC could not initialize usage");
                    continue;
                }
            }
        }
        if let Err(error) = collect_once(&store, &pool, &options, &shutdown).await {
            tracing::warn!(%error, "cache GC round failed");
        }
    }
}

async fn collect_once(
    store: &CacheStore,
    pool: &PgPool,
    options: &GcOptions,
    shutdown: &CancellationToken,
) -> Result<(), GcError> {
    let Some(batch) = NonZeroUsize::new(options.batch as usize) else {
        return Ok(());
    };
    if shutdown.is_cancelled() {
        return Ok(());
    }
    let now = SystemTime::now();
    let hash_cutoff = time::Duration::try_from(options.hashequiv_retention)
        .ok()
        .and_then(|retention| OffsetDateTime::now_utc().checked_sub(retention));
    let mut snapshot = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *snapshot)
        .await?;
    // Read ancestry and retained plans from the same snapshot. Pairing newer
    // plan pages with older ancestry could miss a descendant's reference.
    let registered = domains::list(&mut snapshot).await?;
    let mut quotas = HashMap::new();
    let mut children = HashMap::<_, Vec<_>>::new();
    for summary in &registered {
        let domain = &summary.domain;
        if let Some(quota) = domain
            .quota_bytes
            .and_then(|quota| u64::try_from(quota).ok())
        {
            quotas.insert(domain.id, quota);
        }
        if options.download_retention.is_some()
            && let Some(parent) = domain.parent_id
        {
            children.entry(parent).or_default().push(domain.id);
        }
    }

    let mut lru_domains = store.usage_domains();
    let retention = retention::Retention::new(store, options, now, batch, shutdown);
    // If retained download references cannot be read, do not remove any
    // objects from the affected domain in this round.
    let mut index = 0;
    while index < lru_domains.len() && !shutdown.is_cancelled() {
        match retention
            .sweep(&mut snapshot, lru_domains[index], &children)
            .await
        {
            Ok(()) => index += 1,
            Err(retention::RetentionError::Database(error)) => return Err(error.into()),
            Err(error) => {
                let domain = lru_domains.swap_remove(index);
                tracing::warn!(domain, %error, "skipping cache collection in domain");
            }
        }
    }
    snapshot.commit().await?;

    if let Some(cutoff) = hash_cutoff {
        let mut conn = pool.acquire().await?;
        for summary in registered {
            if shutdown.is_cancelled() {
                return Ok(());
            }
            let domain = summary.domain.id;
            match hashequiv::gc_idle(&mut conn, domain, cutoff, options.batch).await {
                Ok(removed) if removed != 0 => {
                    metrics::counter!("obsr_cachestore_hashequiv_gc_deleted_total")
                        .increment(removed);
                }
                Ok(_) => {}
                Err(error) => tracing::warn!(domain, %error, "hash-equivalence cleanup failed"),
            }
        }
    }
    if let Some(cutoff) = now.checked_sub(options.min_idle) {
        let lru = lru::Lru::new(store, cutoff, batch, shutdown);
        for &domain in &lru_domains {
            if let Some(&limit) = quotas.get(&domain)
                && let Err(error) = lru.reclaim(lru::Scope::Quota { domain, limit }).await
            {
                tracing::warn!(domain, %error, "cache quota collection failed");
            }
        }
        lru.reclaim(lru::Scope::Volume(&lru_domains)).await?;
    }
    Ok(())
}

fn record_deletion(key: &obsr_storage_client::cache::CacheKey, reason: &'static str) {
    metrics::counter!(
        "obsr_cachestore_gc_deleted_total",
        "domain" => key.domain().to_string(),
        "class" => key.class().as_str(),
        "reason" => reason,
    )
    .increment(1);
}
