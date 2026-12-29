//! Database-only retention roots and cross-target sweep admission.
//!
//! Before storing or reusing a volume object, writers commit a prepare pin.
//! They bind the durable root and release that pin in the same transaction.
//! While a sweep permit lives, registration fails with PostgreSQL SQLSTATE
//! `55P03`; callers can roll back and retry after the permit is released.
//! No PostgreSQL transaction needs to stay open during volume I/O.

use std::num::NonZeroU32;

use obsr_model::scc::ArtifactRef;
use sqlx::{PgConnection, PgPool, PgTransaction, Postgres, QueryBuilder, Row, postgres::PgRow};
use time::OffsetDateTime;

use super::{SccError, require_read_committed};

/// Maximum number of roots returned by one keyset page.
pub const MAX_ROOT_PAGE_SIZE: u32 = 1_000;

/// Durable identity of a pending writer's preparation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PreparePinId(pub i64);

/// Durable identity of an independent reader's manifest pin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReaderPinId(pub i64);

/// Exact durable sweep identity to record in the volume deletion journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SweepPermitId(pub i64);

/// An admitted bounded deletion batch, committed before it is returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SweepPermit {
    /// Identifier to use for journal recovery and final release.
    pub id: SweepPermitId,
    /// Maximum number of objects this batch may delete.
    pub max_objects: NonZeroU32,
}

/// Source of a reference in the global root set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootKind {
    /// Any uncollected repository view.
    View,
    /// A job's exact input snapshot, including ordinary jobs.
    ActualInput,
    /// The stored differences for a suppressed comparison.
    Suppression,
    /// A stored interface evidence document.
    Evidence,
    /// A pending volume write.
    Prepare,
    /// A reader of a manifest independent of repository view retention.
    Reader,
}

/// A root envelope. Distinct rows may refer to the same immutable object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Root {
    /// Why the reference is retained.
    pub kind: RootKind,
    /// Opaque object key and verification metadata, not the object payload.
    /// The storage owner must mark every volume match for a shared key. If it
    /// cannot resolve which volumes this envelope can refer to, it must not sweep.
    pub artifact: ArtifactRef,
}

/// A paged walk of the entire database, tied to the root epoch at its start.
/// Pages are not a snapshot; admission rejects a changed epoch or server restart.
#[derive(Debug)]
pub struct RootScan<'a> {
    pool: &'a PgPool,
    epoch: i64,
    epoch_called: bool,
    postmaster_started_at: OffsetDateTime,
    cursor: Cursor,
}

#[derive(Debug)]
enum Cursor {
    Views(Option<(i64, String, i64)>),
    Inputs(Option<i64>),
    Suppressions(Option<(i64, String, i64, String, i64, String)>),
    Evidence(Option<(String, String)>),
    Pins(Option<i64>),
    Done,
}

impl Cursor {
    fn query(&self) -> QueryBuilder<Postgres> {
        match self {
            Self::Views(after) => {
                let mut query = QueryBuilder::new(
                    "SELECT repository_id, arch, revision, manifest_key AS key,
                            manifest_sha256 AS sha256, manifest_size_bytes AS size_bytes
                     FROM repo_view",
                );
                if let Some((repo, arch, rev)) = after {
                    query
                        .push(" WHERE (repository_id, arch, revision) > (")
                        .push_bind(*repo)
                        .push(", ")
                        .push_bind(arch)
                        .push(", ")
                        .push_bind(*rev)
                        .push(")");
                }
                query.push(" ORDER BY repository_id, arch, revision");
                query
            }
            Self::Inputs(after) => {
                let mut query =
                    QueryBuilder::new("SELECT job_id, actual_ref AS reference FROM scc_job_input");
                if let Some(id) = after {
                    query.push(" WHERE job_id > ").push_bind(*id);
                }
                query.push(" ORDER BY job_id");
                query
            }
            Self::Suppressions(after) => {
                let mut query = QueryBuilder::new(
                    "SELECT repository_id, arch, generation, member, baseline_job_id,
                            comparison_key, differences_ref AS reference FROM scc_suppression",
                );
                if let Some((repo, arch, generation, member, job, key)) = after {
                    query
                        .push(
                            " WHERE (repository_id, arch, generation, member, baseline_job_id,
                                       comparison_key) > (",
                        )
                        .push_bind(*repo)
                        .push(", ")
                        .push_bind(arch)
                        .push(", ")
                        .push_bind(*generation)
                        .push(", ")
                        .push_bind(member)
                        .push(", ")
                        .push_bind(*job)
                        .push(", ")
                        .push_bind(key)
                        .push(")");
                }
                query.push(
                    " ORDER BY repository_id, arch, generation, member, baseline_job_id,
                               comparison_key",
                );
                query
            }
            Self::Evidence(after) => {
                let mut query = QueryBuilder::new(
                    "SELECT binary_identity, algorithm, evidence_key AS key,
                            evidence_sha256 AS sha256, evidence_size_bytes AS size_bytes
                     FROM binary_interface_evidence WHERE evidence_key IS NOT NULL",
                );
                if let Some((binary, algorithm)) = after {
                    query
                        .push(" AND (binary_identity, algorithm) > (")
                        .push_bind(binary)
                        .push(", ")
                        .push_bind(algorithm)
                        .push(")");
                }
                query.push(" ORDER BY binary_identity, algorithm");
                query
            }
            Self::Pins(after) => {
                let mut query = QueryBuilder::new(
                    "SELECT id, is_prepare, artifact_key AS key, artifact_sha256 AS sha256,
                            artifact_size_bytes AS size_bytes FROM scc_root_pin",
                );
                if let Some(id) = after {
                    query.push(" WHERE id > ").push_bind(*id);
                }
                query.push(" ORDER BY id");
                query
            }
            Self::Done => unreachable!("an exhausted cursor is never queried"),
        }
    }

    fn root(&self, row: &PgRow) -> Result<Root, SccError> {
        let kind = match self {
            Self::Views(_) => RootKind::View,
            Self::Inputs(_) => RootKind::ActualInput,
            Self::Suppressions(_) => RootKind::Suppression,
            Self::Evidence(_) => RootKind::Evidence,
            Self::Pins(_) if row.try_get("is_prepare")? => RootKind::Prepare,
            Self::Pins(_) => RootKind::Reader,
            Self::Done => unreachable!("an exhausted cursor returns no rows"),
        };
        let artifact = match kind {
            RootKind::ActualInput | RootKind::Suppression => {
                row.try_get::<sqlx::types::Json<ArtifactRef>, _>("reference")?
                    .0
            }
            _ => ArtifactRef {
                key: row.try_get("key")?,
                sha256: row.try_get("sha256")?,
                size_bytes: row.try_get("size_bytes")?,
            },
        };
        if !artifact.is_valid() {
            return Err(SccError::InvalidInput);
        }
        Ok(Root { kind, artifact })
    }

    fn after(&self, last: &PgRow) -> Result<Self, sqlx::Error> {
        Ok(match self {
            Self::Views(_) => Self::Views(Some((
                last.try_get("repository_id")?,
                last.try_get("arch")?,
                last.try_get("revision")?,
            ))),
            Self::Inputs(_) => Self::Inputs(Some(last.try_get("job_id")?)),
            Self::Suppressions(_) => Self::Suppressions(Some((
                last.try_get("repository_id")?,
                last.try_get("arch")?,
                last.try_get("generation")?,
                last.try_get("member")?,
                last.try_get("baseline_job_id")?,
                last.try_get("comparison_key")?,
            ))),
            Self::Evidence(_) => Self::Evidence(Some((
                last.try_get("binary_identity")?,
                last.try_get("algorithm")?,
            ))),
            Self::Pins(_) => Self::Pins(Some(last.try_get("id")?)),
            Self::Done => Self::Done,
        })
    }

    const fn next_kind(&self) -> Self {
        match self {
            Self::Views(_) => Self::Inputs(None),
            Self::Inputs(_) => Self::Suppressions(None),
            Self::Suppressions(_) => Self::Evidence(None),
            Self::Evidence(_) => Self::Pins(None),
            Self::Pins(_) | Self::Done => Self::Done,
        }
    }
}

/// Starts a global scan, without retaining a database transaction.
/// `None` means a registration or sweep is in progress; retry from the start.
///
/// # Errors
///
/// Requires READ COMMITTED and propagates database failures.
pub async fn begin_scan(pool: &PgPool) -> Result<Option<RootScan<'_>>, SccError> {
    let mut tx = pool.begin().await?;
    require_read_committed(&mut tx).await?;
    if !try_exclusive(&mut tx).await? || read_permit(&mut tx).await?.is_some() {
        return Ok(None);
    }
    // An in-flight writer may already have bumped the nontransactional
    // sequence. Do not sample it until that writer has committed or aborted.
    // The first nextval changes is_called without changing last_value.
    // A crash can rewind an uncommitted sequence advance. Never carry this
    // token across a postmaster restart even if the epoch matches.
    let (epoch, epoch_called, postmaster_started_at) = sqlx::query_as(
        "SELECT last_value, is_called, pg_postmaster_start_time() FROM scc_root_epoch",
    )
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Some(RootScan {
        pool,
        epoch,
        epoch_called,
        postmaster_started_at,
        cursor: Cursor::Views(None),
    }))
}

impl RootScan<'_> {
    /// Returns one keyset page, capped at `limit` or [`MAX_ROOT_PAGE_SIZE`],
    /// whichever is smaller. Only an empty page means exhaustion. Pages include
    /// roots across all repository targets and shards.
    ///
    /// # Errors
    ///
    /// Invalid references and database errors abort the page. Never sweep on
    /// a failed scan, or if any referenced manifest cannot be read or verified.
    pub async fn next_page(&mut self, limit: NonZeroU32) -> Result<Vec<Root>, SccError> {
        let limit = i64::from(limit.get().min(MAX_ROOT_PAGE_SIZE));
        while !matches!(self.cursor, Cursor::Done) {
            let rows = self
                .cursor
                .query()
                .push(" LIMIT ")
                .push_bind(limit)
                .build()
                .fetch_all(self.pool)
                .await?;
            if let Some(last) = rows.last() {
                let roots = rows
                    .iter()
                    .map(|row| self.cursor.root(row))
                    .collect::<Result<_, _>>()?;
                self.cursor = self.cursor.after(last)?;
                return Ok(roots);
            }
            self.cursor = self.cursor.next_kind();
        }
        Ok(Vec::new())
    }

    /// Admits one bounded deletion batch after a complete root walk.
    ///
    /// The storage owner must call this **only** once all writers of the
    /// affected volume, including legacy paths, use committed prepare pins,
    /// and after reading and verifying all referenced manifests and computing
    /// the dead objects for this batch. The database cannot attest either
    /// storage condition. Persist the returned permit ID in the deletion
    /// journal and do not exceed its object budget.
    ///
    /// `None` means the epoch or server changed, a root writer or sweep is
    /// active, or a prepare is pending. Discard the batch and start a new scan.
    ///
    /// # Errors
    ///
    /// Rejects an incomplete scan or non-READ COMMITTED transaction, and
    /// propagates database failures. On an ambiguous commit, inspect the
    /// durable permit and reconcile with the volume journal before proceeding.
    pub async fn admit(self, max_objects: NonZeroU32) -> Result<Option<SweepPermit>, SccError> {
        if !matches!(self.cursor, Cursor::Done) {
            return Err(SccError::InvalidInput);
        }
        let mut tx = self.pool.begin().await?;
        require_read_committed(&mut tx).await?;
        if !try_exclusive(&mut tx).await? {
            return Ok(None);
        }
        // Use a separate statement after taking the lock: an earlier snapshot
        // could miss a just-committed prepare or permit.
        let admitted: Option<i64> = sqlx::query_scalar(
            "INSERT INTO scc_root_sweep (max_objects)
             SELECT $1
             WHERE ($2, $3) = (SELECT last_value, is_called FROM scc_root_epoch)
               AND pg_postmaster_start_time() = $4
               AND NOT EXISTS (SELECT FROM scc_root_pin WHERE is_prepare)
               AND NOT EXISTS (SELECT FROM scc_root_sweep)
             RETURNING id",
        )
        .bind(i64::from(max_objects.get()))
        .bind(self.epoch)
        .bind(self.epoch_called)
        .bind(self.postmaster_started_at)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(admitted.map(|id| SweepPermit {
            id: SweepPermitId(id),
            max_objects,
        }))
    }
}

async fn try_exclusive(connection: &mut PgConnection) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT pg_try_advisory_xact_lock(hashtextextended('obsr:scc:root-admission', 0))",
    )
    .fetch_one(connection)
    .await
}

async fn read_permit(connection: &mut PgConnection) -> Result<Option<SweepPermit>, SccError> {
    let row: Option<(i64, i64)> = sqlx::query_as("SELECT id, max_objects FROM scc_root_sweep")
        .fetch_optional(connection)
        .await?;
    row.map(|(id, max_objects)| {
        let max_objects = u32::try_from(max_objects)
            .ok()
            .and_then(NonZeroU32::new)
            .ok_or(SccError::InvalidInput)?;
        Ok(SweepPermit {
            id: SweepPermitId(id),
            max_objects,
        })
    })
    .transpose()
}

/// Reads the durable outstanding permit to reconcile with the deletion journal.
/// No timeout expires it. Inspecting it does not acquire authority to delete.
///
/// # Errors
///
/// Returns a database or invalid permit error.
pub async fn active_sweep(pool: &PgPool) -> Result<Option<SweepPermit>, SccError> {
    read_permit(&mut *pool.acquire().await?).await
}

/// Releases the exact permit after the holder has completed or reconciled its
/// batch and ensured that no deletion can continue using it.
///
/// # Errors
///
/// Propagates database failures.
pub async fn finish_sweep(pool: &PgPool, id: SweepPermitId) -> Result<bool, SccError> {
    Ok(sqlx::query("DELETE FROM scc_root_sweep WHERE id = $1")
        .bind(id.0)
        .execute(pool)
        .await?
        .rows_affected()
        != 0)
}

/// Commits a prepare pin before the caller writes or reuses volume objects.
/// One pending prepare prevents any sweep admission, even during assembly of
/// the referenced object. Check that reused objects still exist after pinning.
/// Use [`register_prepare`] if the pin ID must be journaled before commit.
///
/// # Errors
///
/// Rejects invalid references and propagates admission or database failures.
pub async fn begin_prepare(
    pool: &PgPool,
    artifact: &ArtifactRef,
) -> Result<PreparePinId, SccError> {
    Ok(PreparePinId(
        insert_pin(&mut *pool.acquire().await?, artifact, true).await?,
    ))
}

/// Inserts a prepare pin and returns its ID without committing.
///
/// Record the returned ID and the operation owner in the local journal and
/// fsync it before committing `tx`. Do not access shared objects until the
/// commit is known to have succeeded. After commit, check that any reused
/// objects still exist. Bind the durable roots and call [`release_prepare`]
/// in the same business transaction.
///
/// # Errors
///
/// Rejects invalid references and propagates admission or database failures.
pub async fn register_prepare(
    tx: &mut PgTransaction<'_>,
    artifact: &ArtifactRef,
) -> Result<PreparePinId, SccError> {
    Ok(PreparePinId(insert_pin(tx, artifact, true).await?))
}

/// Releases the exact prepare pin in the same transaction that binds its
/// durable roots. Returns `false` if that pin is absent, so release is idempotent.
///
/// In recovery, release an abandoned pin only after the original writer has
/// stopped and the prepare and business transaction outcomes have been
/// reconciled with the operation journal.
///
/// # Errors
///
/// Propagates database failures.
pub async fn release_prepare(
    tx: &mut PgTransaction<'_>,
    id: PreparePinId,
) -> Result<bool, SccError> {
    remove_pin(tx, id.0, true).await
}

/// Pins an independent reader's manifest. Keep its original root live until
/// this pin commits, and do not open the manifest until then.
///
/// # Errors
///
/// Rejects invalid references and propagates admission or database failures.
pub async fn pin_reader(
    tx: &mut PgTransaction<'_>,
    artifact: &ArtifactRef,
) -> Result<ReaderPinId, SccError> {
    Ok(ReaderPinId(insert_pin(tx, artifact, false).await?))
}

/// Releases an independent reader's pin after all access has stopped.
///
/// # Errors
///
/// Propagates database failures.
pub async fn release_reader(pool: &PgPool, id: ReaderPinId) -> Result<bool, SccError> {
    remove_pin(&mut *pool.acquire().await?, id.0, false).await
}

async fn insert_pin(
    connection: &mut PgConnection,
    artifact: &ArtifactRef,
    is_prepare: bool,
) -> Result<i64, SccError> {
    if !artifact.is_valid() {
        return Err(SccError::InvalidInput);
    }
    Ok(sqlx::query_scalar(
        "INSERT INTO scc_root_pin (is_prepare, artifact_key, artifact_sha256, artifact_size_bytes)
         VALUES ($1, $2, $3, $4) RETURNING id",
    )
    .bind(is_prepare)
    .bind(&artifact.key)
    .bind(&artifact.sha256)
    .bind(artifact.size_bytes)
    .fetch_one(connection)
    .await?)
}

async fn remove_pin(
    connection: &mut PgConnection,
    id: i64,
    is_prepare: bool,
) -> Result<bool, SccError> {
    Ok(sqlx::query(
        "DELETE FROM scc_root_pin WHERE id = $1 AND is_prepare = $2 AND view_pin_id IS NULL",
    )
    .bind(id)
    .bind(is_prepare)
    .execute(connection)
    .await?
    .rows_affected()
        != 0)
}
