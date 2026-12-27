//! Read-only access to installed Yocto artifacts. Callers must authorize the
//! project and its referenced layers before selecting trusted domains and digests.

mod diff;
mod plan;

use std::{future::Future, io::Read, sync::Arc};

use moka::future::Cache;
use obsr_config::components::ApiYoctoConfig;
use obsr_model::types::Sha256;
use obsr_storage_client::{
    ServiceToken,
    cache::{AttributionKind, CacheClass, CacheKey, attribution::DiffArchiveLimits},
    worker::{CacheClient, CacheError, DataPlaneError},
};
use ruzstd::decoding::StreamingDecoder;
use tokio::sync::Semaphore;

pub use self::{
    diff::{SigDiff, SigDiffs},
    plan::{PlanGraph, PlanUnit},
};

// Allow framing overhead without relaxing the decoded size limit.
const COMPRESSED_OVERHEAD: u64 = 1024 * 1024;
// Bound compressed bodies and decode buffers in flight on cache misses.
const MAX_ACTIVE_READS: usize = 4;

/// Failures safe to classify at the API boundary without exposing object contents,
/// internal URLs, or credentials.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum YoctoArtifactError {
    #[error("Yocto artifact is missing")]
    Missing,
    #[error("Yocto artifact is invalid")]
    Invalid,
    #[error("Yocto artifact cache is unavailable")]
    Unavailable,
}

type ArtifactResult<T> = Result<T, YoctoArtifactError>;

struct ArtifactCache<T> {
    entries: Cache<Sha256, Arc<T>>,
    budget: usize,
    weight: fn(&T) -> usize,
}

enum LoadError<T> {
    Artifact(YoctoArtifactError),
    OverBudget(Arc<T>),
}

/// A shared client and byte-weighted cache for validated, immutable plan and diff
/// objects. A cache hit reuses content by digest, not a domain's access decision.
pub struct YoctoArtifacts {
    client: CacheClient,
    credential: ServiceToken,
    active: Arc<Semaphore>,
    plans: Option<ArtifactCache<PlanGraph>>,
    diffs: Option<ArtifactCache<SigDiffs>>,
    plan_bytes: usize,
    diff_entries: usize,
    diff_archive_bytes: usize,
    diff_file_bytes: usize,
    sigdiff_bytes: usize,
}

impl YoctoArtifacts {
    /// Configure the cache endpoint, TLS trust, and default storage service token.
    ///
    /// # Errors
    ///
    /// Returns [`YoctoArtifactError::Unavailable`] for an unusable endpoint or CA.
    pub async fn new(config: &ApiYoctoConfig) -> ArtifactResult<Self> {
        let builder = CacheClient::builder(config.cache.endpoint.as_str())
            .map_err(|_| YoctoArtifactError::Unavailable)?;
        let ca = match &config.cache.ca_file {
            Some(path) => Some(
                tokio::fs::read(path)
                    .await
                    .map_err(|_| YoctoArtifactError::Unavailable)?,
            ),
            None => None,
        };
        let builder = match &ca {
            Some(ca) => builder.ca_pem(ca),
            None => builder,
        };
        let client = builder
            .build()
            .map_err(|_| YoctoArtifactError::Unavailable)?;
        Ok(Self::with_client(client, ServiceToken::default(), config))
    }

    /// Use an already-configured HTTPS client and credential with validated limits.
    pub fn with_client(
        client: CacheClient,
        credential: ServiceToken,
        config: &ApiYoctoConfig,
    ) -> Self {
        let plan_budget = config.artifact_cache_bytes / 2;
        Self {
            client,
            credential,
            active: Arc::new(Semaphore::new(MAX_ACTIVE_READS)),
            plans: artifact_cache(plan_budget, PlanGraph::weight),
            diffs: artifact_cache(config.artifact_cache_bytes - plan_budget, SigDiffs::weight),
            plan_bytes: config.plan_max_bytes,
            diff_entries: config.diff_max_entries,
            diff_archive_bytes: config.diff_archive_max_bytes,
            diff_file_bytes: config.diff_file_max_bytes,
            sigdiff_bytes: config.sigdiff_max_bytes,
        }
    }

    /// Read the dependency graph for the installed plan's blob digest.
    ///
    /// # Errors
    ///
    /// Distinguishes missing objects, malformed artifacts, and unavailable cache access.
    pub async fn plan_graph(&self, domain: i64, blob: &Sha256) -> ArtifactResult<Arc<PlanGraph>> {
        check_domain(domain)?;
        let load = async {
            let key = CacheKey::new(domain, CacheClass::Plan, &format!("{blob}.json.zst"))
                .map_err(|_| YoctoArtifactError::Invalid)?;
            self.load(&key, blob, self.plan_bytes, PlanGraph::decode)
                .await
        };
        cached(&self.plans, blob, load).await
    }

    /// Read the native BitBake diffs named by the installed plan's
    /// `stats.attribution.diff_sha256` (not the separate sigdata archive).
    ///
    /// # Errors
    ///
    /// Distinguishes missing objects, malformed artifacts, and unavailable cache access.
    pub async fn sigdiffs(
        &self,
        domain: i64,
        plan: &Sha256,
        diff: &Sha256,
    ) -> ArtifactResult<Arc<SigDiffs>> {
        check_domain(domain)?;
        let load = async {
            let key = CacheKey::attribution(domain, plan, AttributionKind::Diff, diff)
                .map_err(|_| YoctoArtifactError::Invalid)?;
            let limits = DiffArchiveLimits {
                max_entries: self.diff_entries,
                max_file_bytes: self.diff_file_bytes,
                max_archive_bytes: self.diff_archive_bytes,
            };
            let preview = self.sigdiff_bytes;
            self.load(&key, diff, self.diff_archive_bytes, move |decoder, _| {
                SigDiffs::decode(decoder, limits, preview)
            })
            .await
        };
        cached(&self.diffs, diff, load).await
    }

    async fn load<T: Send + Sync + 'static>(
        &self,
        key: &CacheKey,
        digest: &Sha256,
        max_bytes: usize,
        decode: impl FnOnce(&mut dyn Read, usize) -> ArtifactResult<T> + Send + 'static,
    ) -> ArtifactResult<Arc<T>> {
        let permit = Arc::clone(&self.active)
            .acquire_owned()
            .await
            .map_err(|_| YoctoArtifactError::Unavailable)?;
        let mut compressed = Vec::new();
        self.client
            .read_internal(
                key,
                digest,
                &self.credential,
                (max_bytes as u64).saturating_add(COMPRESSED_OVERHEAD),
                &mut compressed,
            )
            .await
            .map_err(transfer_error)?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let mut remaining = compressed.as_slice();
            let mut decoder =
                StreamingDecoder::new_with_max_window_size(&mut remaining, max_bytes as u64)
                    .map_err(|_| YoctoArtifactError::Invalid)?;
            let value = decode(&mut decoder, max_bytes)?;
            if !decoder.decoder.is_finished()
                || decoder
                    .decoder
                    .get_checksum_from_data()
                    .is_some_and(|want| decoder.decoder.get_calculated_checksum() != Some(want))
                || !remaining.is_empty()
            {
                return Err(YoctoArtifactError::Invalid);
            }
            Ok(Arc::new(value))
        })
        .await
        .map_err(|_| YoctoArtifactError::Unavailable)?
    }
}

fn check_domain(domain: i64) -> ArtifactResult<()> {
    if domain <= 0 {
        return Err(YoctoArtifactError::Invalid);
    }
    Ok(())
}

fn transfer_error(error: CacheError) -> YoctoArtifactError {
    match error {
        CacheError::Transfer(DataPlaneError::NotFound) => YoctoArtifactError::Missing,
        CacheError::Transfer(
            DataPlaneError::DigestMismatch | DataPlaneError::TooLarge | DataPlaneError::Protocol,
        ) => YoctoArtifactError::Invalid,
        _ => YoctoArtifactError::Unavailable,
    }
}

fn artifact_cache<T: Send + Sync + 'static>(
    budget: usize,
    weight: fn(&T) -> usize,
) -> Option<ArtifactCache<T>> {
    (budget != 0).then(|| ArtifactCache {
        budget,
        weight,
        entries: Cache::builder()
            .max_capacity(budget as u64)
            .weigher(move |_: &Sha256, artifact: &Arc<T>| {
                u32::try_from(entry_weight(weight(artifact))).unwrap_or(u32::MAX)
            })
            .build(),
    })
}

fn entry_weight(payload: usize) -> usize {
    payload + size_of::<Sha256>() + 64
}

async fn cached<T: Send + Sync + 'static>(
    cache: &Option<ArtifactCache<T>>,
    digest: &Sha256,
    load: impl Future<Output = ArtifactResult<Arc<T>>>,
) -> ArtifactResult<Arc<T>> {
    let Some(cache) = cache else {
        return load.await;
    };
    let result = cache
        .entries
        .try_get_with_by_ref(digest, async {
            let artifact = load.await.map_err(LoadError::Artifact)?;
            if entry_weight((cache.weight)(&artifact)) > cache.budget {
                // Share the successful result with waiters but do not admit it.
                return Err(LoadError::OverBudget(artifact));
            }
            Ok(artifact)
        })
        .await;
    match result {
        Ok(artifact) => Ok(artifact),
        Err(error) => match error.as_ref() {
            LoadError::Artifact(error) => Err(*error),
            LoadError::OverBudget(artifact) => Ok(Arc::clone(artifact)),
        },
    }
}
