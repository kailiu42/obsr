//! Epoch-fenced scheduler state and package status snapshots.

use std::collections::BTreeMap;
use std::future::Future;

use obsr_model::types::{MultibuildName, PackageCode, RepoStateCode};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::types::Json;
use sqlx::{PgConnection, PgTransaction};
use time::OffsetDateTime;

use super::{BuildError, SchedulerEpoch, Target};

/// Build status reported for one package or multibuild flavor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageStatus {
    /// Current state of the package build.
    pub code: PackageCode,
    /// Optional explanation of the package status.
    pub details: Option<String>,
}

/// Versioned package status payload for one project/repository/architecture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackStatusSnapshot {
    /// Snapshot format version.
    pub format: u32,
    /// Status keyed by the package or `package:flavor` name.
    pub packages: BTreeMap<MultibuildName, PackageStatus>,
}

/// Scheduler-owned content of a target's state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrpaStateUpdate {
    /// Current repository state.
    pub state: RepoStateCode,
    /// Optional explanation of the repository state.
    pub details: Option<String>,
    /// Whether the target needs another scheduling pass.
    pub dirty: bool,
    /// Last package status snapshot.
    pub packstatus: PackStatusSnapshot,
    /// Opaque scheduler checkpoint.
    pub lastcheck: Option<Value>,
}

/// Persisted scheduler state, including the provenance of its last change.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PrpaState {
    /// Scheduler epoch that last stored a check, not a dirty notification.
    pub epoch: i64,
    /// Scheduler state and snapshot.
    pub content: PrpaStateUpdate,
    /// Database time of the persisted check.
    pub checked_at: OffsetDateTime,
    /// Database time of the most recent change.
    pub updated_at: OffsetDateTime,
    /// Opaque compare-and-store token for a scheduling pass based on this snapshot.
    pub generation: DecisionGeneration,
}

/// The persisted generation of a target's scheduler snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecisionGeneration(pub(super) i64);

/// Reads and writes scheduler state using caller-owned connections and transactions.
pub trait PrpaStateRepository: Sync {
    /// Loads the target's last persisted scheduler state, if any.
    ///
    /// # Errors
    ///
    /// Returns a database error if the state cannot be read or decoded.
    fn load(
        &self,
        conn: &mut PgConnection,
        target: &Target,
    ) -> impl Future<Output = Result<Option<PrpaState>, BuildError>> + Send;

    /// Mark existing clean targets dirty and return the number changed.
    ///
    /// Missing targets already need a check. Serialize notifications with the
    /// entire read/check/store cycle per target: a later snapshot can clear dirty.
    ///
    /// # Errors
    ///
    /// Returns [`BuildError::Fenced`] for a stale epoch or any mismatched
    /// architecture, or a database error if the update fails.
    fn mark_dirty(
        &self,
        tx: &mut PgTransaction<'_>,
        epoch: &SchedulerEpoch,
        targets: &[Target],
    ) -> impl Future<Output = Result<u64, BuildError>> + Send;

    /// Stores changed content after fencing the caller's scheduler epoch.
    ///
    /// Returns `false` without modifying the row if the content is unchanged.
    /// An election by itself does not change the stored epoch or timestamps.
    ///
    /// # Errors
    ///
    /// Returns [`BuildError::Fenced`] for a stale scheduler or a scheduler for
    /// a different architecture, or a database error if storage fails.
    fn store_if_changed(
        &self,
        tx: &mut PgTransaction<'_>,
        epoch: &SchedulerEpoch,
        target: &Target,
        update: &PrpaStateUpdate,
    ) -> impl Future<Output = Result<bool, BuildError>> + Send;
}

/// PostgreSQL scheduler state repository.
#[derive(Debug, Default, Clone, Copy)]
pub struct PgPrpaState;

impl PrpaStateRepository for PgPrpaState {
    async fn load(
        &self,
        conn: &mut PgConnection,
        target: &Target,
    ) -> Result<Option<PrpaState>, BuildError> {
        let row = sqlx::query!(
            r#"SELECT epoch, state, details, dirty,
                      packstatus AS "packstatus: Json<PackStatusSnapshot>", lastcheck,
                      checked_at, updated_at, decision_generation
               FROM prpa_state WHERE repository_id = $1 AND arch = $2"#,
            target.repository_id,
            target.arch.as_str(),
        )
        .fetch_optional(conn)
        .await?;
        Ok(row.map(|row| PrpaState {
            epoch: row.epoch,
            content: PrpaStateUpdate {
                state: row.state.into(),
                details: row.details,
                dirty: row.dirty,
                packstatus: row.packstatus.0,
                lastcheck: row.lastcheck,
            },
            checked_at: row.checked_at,
            updated_at: row.updated_at,
            generation: DecisionGeneration(row.decision_generation),
        }))
    }

    async fn mark_dirty(
        &self,
        tx: &mut PgTransaction<'_>,
        epoch: &SchedulerEpoch,
        targets: &[Target],
    ) -> Result<u64, BuildError> {
        epoch.fence(tx).await?;
        if targets.is_empty() {
            return Ok(0);
        }
        if targets.iter().any(|target| target.arch != epoch.arch) {
            return Err(BuildError::Fenced);
        }
        let ids: Vec<_> = targets.iter().map(|target| target.repository_id).collect();
        let result = sqlx::query!(
            "WITH locked AS MATERIALIZED (
                 SELECT repository_id FROM prpa_state
                 WHERE repository_id = ANY($1::bigint[]) AND arch = $2 AND NOT dirty
                 ORDER BY repository_id FOR UPDATE
             )
             UPDATE prpa_state s
             SET dirty = true, updated_at = clock_timestamp()
             FROM locked WHERE s.repository_id = locked.repository_id AND s.arch = $2",
            &ids,
            epoch.arch.as_str(),
        )
        .execute(&mut **tx)
        .await?;
        Ok(result.rows_affected())
    }

    async fn store_if_changed(
        &self,
        tx: &mut PgTransaction<'_>,
        epoch: &SchedulerEpoch,
        target: &Target,
        update: &PrpaStateUpdate,
    ) -> Result<bool, BuildError> {
        epoch.fence_arch(tx, &target.arch).await?;
        store_snapshot(tx, epoch, target, update, StoreMode::Replace).await
    }
}

pub(super) enum StoreMode {
    Replace,
    InsertOnly,
}

// The caller fences leadership before locking or changing the target.
pub(super) async fn store_snapshot(
    tx: &mut PgTransaction<'_>,
    epoch: &SchedulerEpoch,
    target: &Target,
    update: &PrpaStateUpdate,
    mode: StoreMode,
) -> Result<bool, BuildError> {
    // Hash PostgreSQL's normalized JSONB representation, not the input JSON spelling.
    let changed = sqlx::query!(
        "INSERT INTO prpa_state
                 (repository_id, arch, epoch, state, details, dirty,
                  packstatus, packstatus_digest, lastcheck)
             VALUES ($1, $2, $3, $4, $5, $6, $7, sha256(convert_to(($7::jsonb)::text, 'UTF8')), $8)
             ON CONFLICT (repository_id, arch) DO UPDATE
             SET epoch = EXCLUDED.epoch, state = EXCLUDED.state, details = EXCLUDED.details,
                 dirty = EXCLUDED.dirty, packstatus = EXCLUDED.packstatus,
                 packstatus_digest = EXCLUDED.packstatus_digest, lastcheck = EXCLUDED.lastcheck,
                 checked_at = EXCLUDED.checked_at, updated_at = clock_timestamp()
             WHERE $9 AND prpa_state.epoch <= EXCLUDED.epoch AND
                   (prpa_state.state, prpa_state.details, prpa_state.dirty,
                    prpa_state.packstatus_digest, prpa_state.lastcheck) IS DISTINCT FROM
                   (EXCLUDED.state, EXCLUDED.details, EXCLUDED.dirty,
                    EXCLUDED.packstatus_digest, EXCLUDED.lastcheck)",
        target.repository_id,
        target.arch.as_str(),
        epoch.epoch,
        update.state.as_str(),
        update.details.as_deref(),
        update.dirty,
        Json(&update.packstatus) as _,
        update.lastcheck.as_ref(),
        matches!(mode, StoreMode::Replace),
    )
    .execute(&mut **tx)
    .await?;
    Ok(changed.rows_affected() != 0)
}
