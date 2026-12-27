use obsr_db::build::jobs::JobLease;
use obsr_model::types::MultibuildName;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::Backend;

const MAX_SNAPSHOT_BYTES: usize = 4096;

/// One best-effort progress sample, without assignment identifiers or credentials.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct YoctoProgressSnapshot {
    /// Assigned OBS build unit, including the flavor when applicable.
    pub unit: MultibuildName,
    /// Sequence within the assignment.
    pub sequence: u64,
    /// Number of completed BitBake tasks.
    pub completed: u64,
    /// Total number of BitBake tasks.
    pub total: u64,
    /// Sample time in Unix milliseconds.
    pub sampled_at_ms: i64,
    /// Expiration time in Unix milliseconds.
    pub expires_at_ms: i64,
    /// Aggregate shared-state cache counters, when reported.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sstate: Option<YoctoProgressSstate>,
}

/// Aggregate shared-state cache counters from one sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct YoctoProgressSstate {
    /// Number of cache hits.
    pub hits: u64,
    /// Number of cache queries.
    pub queries: u64,
}

impl Backend {
    /// Reads the latest cached sample for an authorized, current Yocto assignment.
    ///
    /// The caller must obtain `lease` from current assignment state and authorize
    /// access before reading. Before emitting the sample, recheck that the
    /// assignment is still current and that it owns the reported unit. This
    /// cache is telemetry, not a source of assignment state.
    ///
    /// Returns `None` when Redis is not configured or is unavailable (including
    /// timeouts), or when the cached value is missing, oversized, invalid, or expired.
    pub async fn yocto_progress(&self, lease: JobLease) -> Option<YoctoProgressSnapshot> {
        let redis = self.redis.as_ref()?;
        let key = format!(
            "{}:{}:{}",
            lease.job.id,
            lease.job.attempt.get(),
            lease.lease_id.get()
        );
        let bytes = redis.get_cache("yocto-progress", 1, &key).await.ok()??;
        if bytes.len() > MAX_SNAPSHOT_BYTES {
            return None;
        }

        let sample: YoctoProgressSnapshot = serde_json::from_slice(&bytes).ok()?;
        let now_ms = OffsetDateTime::now_utc()
            .unix_timestamp_nanos()
            .div_euclid(1_000_000);
        (sample.completed <= sample.total
            && sample.sampled_at_ms >= 0
            && sample.sampled_at_ms < sample.expires_at_ms
            && i128::from(sample.expires_at_ms) > now_ms
            && sample
                .sstate
                .is_none_or(|sstate| sstate.hits <= sstate.queries))
        .then_some(sample)
    }
}
