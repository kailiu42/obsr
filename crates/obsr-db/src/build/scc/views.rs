//! Versioned repository manifests, stable publication, and interface evidence.

use obsr_model::{
    scc::{ArtifactRef, ViewRevision},
    types::Sha256,
};
use sqlx::{PgConnection, PgPool, PgTransaction};

use super::{SccError, lock_active_writer};
use crate::build::{SchedulerEpoch, Target, lock_repository_writer};

/// The publisher authorized to make a view stable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewKind {
    /// An ordinary repository result, not produced by an SCC run.
    Ordinary,
    /// An isolated SCC result, publishable only through the run ledger.
    Candidate,
}

impl ViewKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Ordinary => "ordinary",
            Self::Candidate => "candidate",
        }
    }
}

/// Retention purpose of a durable view pin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinKind {
    /// An artifact or success-meta reader is using the manifest.
    Reader,
    /// The manifest is being kept for possible rollback.
    Rollback,
}

impl PinKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Reader => "reader",
            Self::Rollback => "rollback",
        }
    }
}

/// Durable lease identity to retain and later pass to [`release_pin`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ViewPinId(pub i64);

/// A stable revision protected from GC until its lease is released.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PinnedView {
    /// Durable retention lease.
    pub id: ViewPinId,
    /// Revision to use when opening the manifest.
    pub revision: ViewRevision,
}

/// The content identity of an immutable binary, independent of its filename.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BinaryIdentity(pub Sha256);

/// Evidence from a specific version of the interface extractor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InterfaceEvidence {
    /// A valid digest backed by a checksummed evidence document.
    Verified {
        /// Digest of the extracted interface.
        digest: Sha256,
        /// Immutable evidence document.
        evidence: ArtifactRef,
    },
    /// The extractor does not support this binary.
    Unsupported(Option<ArtifactRef>),
    /// Extraction failed; there is no usable interface digest.
    Failed(Option<ArtifactRef>),
}

/// Registers an immutable view of both the artifact files and their success
/// metadata. The object must already be stored under its immutable key. Pass
/// the stable revision from which the manifest was built as `base`.
///
/// # Errors
///
/// Returns an error if the reference is invalid or the database write fails.
pub async fn create_view(
    connection: &mut PgConnection,
    target: &Target,
    kind: ViewKind,
    base: Option<ViewRevision>,
    manifest: &ArtifactRef,
) -> Result<ViewRevision, SccError> {
    if !manifest.is_valid() || base.is_some_and(|revision| revision.0 <= 0) {
        return Err(SccError::InvalidInput);
    }

    let revision = sqlx::query_scalar(
        "INSERT INTO repo_view
             (repository_id, arch, kind, base_revision, manifest_key, manifest_sha256,
              manifest_size_bytes)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         RETURNING revision",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .bind(kind.as_str())
    .bind(base.map(|revision| revision.0))
    .bind(&manifest.key)
    .bind(&manifest.sha256)
    .bind(manifest.size_bytes)
    .fetch_one(connection)
    .await?;
    Ok(ViewRevision(revision))
}

/// Looks up the manifest reference. Hold a pin if the object will be used
/// after the lookup and is no longer otherwise referenced.
///
/// # Errors
///
/// Returns an error if the database read fails.
pub async fn read_view(
    connection: &mut PgConnection,
    target: &Target,
    revision: ViewRevision,
) -> Result<Option<ArtifactRef>, SccError> {
    let row: Option<(String, String, i64)> = sqlx::query_as(
        "SELECT manifest_key, manifest_sha256, manifest_size_bytes
         FROM repo_view WHERE repository_id = $1 AND arch = $2 AND revision = $3",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .bind(revision.0)
    .fetch_optional(connection)
    .await?;
    Ok(row.map(|(key, sha256, size_bytes)| ArtifactRef {
        key,
        sha256,
        size_bytes,
    }))
}

/// Publishes an ordinary view in the caller's stable publisher transaction.
/// `expected = None` bootstraps a target with no stable view.
///
/// # Errors
///
/// Returns an error for a fenced scheduler or inactive target, a stale
/// expected revision or manifest base, a non-ordinary or non-advancing
/// view, or a database error.
pub async fn publish_ordinary(
    tx: &mut PgTransaction<'_>,
    epoch: &SchedulerEpoch,
    target: &Target,
    expected: Option<ViewRevision>,
    new: ViewRevision,
) -> Result<(), SccError> {
    epoch.fence_arch(tx, &target.arch).await?;
    publish_ordinary_with_writer(tx, target, expected, new).await
}

/// Publishes an ordinary view under the repository writer lock without a
/// scheduler epoch. `expected = None` bootstraps a target with no stable view.
///
/// Take the writer lock before any associated result changes and commit them
/// together with the view. Roll back those changes if publication fails.
/// Scheduler-owned publishers must use [`publish_ordinary`] instead.
///
/// # Errors
///
/// Returns an error for an inactive target, a stale expected revision or
/// manifest base, a wrong-target, non-ordinary, or non-advancing view, or a
/// database error.
pub async fn publish_ordinary_with_writer(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    expected: Option<ViewRevision>,
    new: ViewRevision,
) -> Result<(), SccError> {
    lock_active_writer(tx, target).await?;
    compare_and_swap(tx, target, expected, new, ViewKind::Ordinary).await
}

pub(crate) async fn stable_revision(
    connection: &mut PgConnection,
    target: &Target,
) -> Result<Option<ViewRevision>, SccError> {
    let revision = sqlx::query_scalar(
        "SELECT revision FROM repo_stable_view WHERE repository_id = $1 AND arch = $2",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .fetch_optional(connection)
    .await?;
    Ok(revision.map(ViewRevision))
}

/// The caller must hold the scheduler fence, repository writer lock, and run
/// guards in the transaction.
pub(crate) async fn promote_locked(
    connection: &mut PgConnection,
    target: &Target,
    expected: Option<ViewRevision>,
    new: ViewRevision,
) -> Result<(), SccError> {
    compare_and_swap(connection, target, expected, new, ViewKind::Candidate).await
}

/// Retains a candidate against GC until its run has installed a foreign key.
pub(crate) async fn ensure_candidate(
    connection: &mut PgConnection,
    target: &Target,
    base: Option<ViewRevision>,
    revision: ViewRevision,
) -> Result<(), SccError> {
    lock_view(connection, target, base, revision, ViewKind::Candidate).await
}

async fn lock_view(
    connection: &mut PgConnection,
    target: &Target,
    base: Option<ViewRevision>,
    revision: ViewRevision,
    kind: ViewKind,
) -> Result<(), SccError> {
    let stored_base: Option<i64> = sqlx::query_scalar(
        "SELECT base_revision FROM repo_view
         WHERE repository_id = $1 AND arch = $2 AND revision = $3 AND kind = $4
         FOR KEY SHARE",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .bind(revision.0)
    .bind(kind.as_str())
    .fetch_optional(connection)
    .await?
    .ok_or(SccError::InvalidInput)?;
    if stored_base.map(ViewRevision) != base {
        return Err(SccError::Conflict);
    }
    Ok(())
}

async fn compare_and_swap(
    connection: &mut PgConnection,
    target: &Target,
    expected: Option<ViewRevision>,
    new: ViewRevision,
    kind: ViewKind,
) -> Result<(), SccError> {
    if stable_revision(connection, target).await? != expected {
        return Err(SccError::Conflict);
    }
    // A rollback must register a fresh revision as well: restoring an old
    // revision number would let a CAS miss intervening publications.
    if expected.is_some_and(|revision| new.0 <= revision.0) {
        return Err(SccError::InvalidInput);
    }
    lock_view(connection, target, expected, new, kind).await?;
    sqlx::query(
        "INSERT INTO repo_stable_view (repository_id, arch, revision) VALUES ($1, $2, $3)
         ON CONFLICT (repository_id, arch) DO UPDATE SET revision = EXCLUDED.revision",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .bind(new.0)
    .execute(connection)
    .await?;
    Ok(())
}

/// Pins the current stable revision. Commit the transaction before using the
/// protected object outside it, and release the lease when no longer needed.
/// Use a dedicated pin transaction or take any required scheduler fence first:
/// this acquires the repository writer lock to keep the pointer stable until pinned.
///
/// # Errors
///
/// Returns an error if the stable revision cannot be read or pinned.
pub async fn pin_stable(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    kind: PinKind,
) -> Result<Option<PinnedView>, SccError> {
    lock_repository_writer(tx, target).await?;
    let Some(revision) = stable_revision(tx, target).await? else {
        return Ok(None);
    };
    Ok(pin_view(tx, target, revision, kind)
        .await?
        .map(|id| PinnedView { id, revision }))
}

/// Pins a known revision, or returns `None` if it has already been collected.
/// A committed reader lease retains the manifest through repository deletion;
/// a rollback lease retains the view only while the repository exists.
///
/// # Errors
///
/// Returns an error if the database write fails.
pub async fn pin_view(
    connection: &mut PgConnection,
    target: &Target,
    revision: ViewRevision,
    kind: PinKind,
) -> Result<Option<ViewPinId>, SccError> {
    let id = sqlx::query_scalar(
        "WITH repository AS MATERIALIZED (
             SELECT id FROM repositories WHERE id = $1 FOR KEY SHARE
         )
         INSERT INTO repo_view_pin (repository_id, arch, revision, kind)
         SELECT v.repository_id, v.arch, v.revision, $4
         FROM repository r JOIN repo_view v ON v.repository_id = r.id
         WHERE v.arch = $2 AND v.revision = $3
         FOR KEY SHARE OF v
         RETURNING id",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .bind(revision.0)
    .bind(kind.as_str())
    .fetch_optional(connection)
    .await?;
    Ok(id.map(ViewPinId))
}

/// Releases a durable retention lease; returns whether one was removed.
///
/// # Errors
///
/// Returns an error if the database write fails.
pub async fn release_pin(connection: &mut PgConnection, id: ViewPinId) -> Result<bool, SccError> {
    Ok(sqlx::query_scalar(
        "WITH view_pin AS (
             DELETE FROM repo_view_pin WHERE id = $1 RETURNING 1
         ), reader_root AS (
             DELETE FROM scc_root_pin WHERE view_pin_id = $1 RETURNING 1
         )
         SELECT EXISTS (SELECT FROM view_pin) OR EXISTS (SELECT FROM reader_root)",
    )
    .bind(id.0)
    .fetch_one(connection)
    .await?)
}

/// Retires an unreferenced view row, returning whether it was removed. The
/// object store still owns its bytes, which may be shared by other references.
///
/// # Errors
///
/// Returns an error if the delete fails for a reason other than a live reference.
pub async fn collect_view(
    pool: &PgPool,
    target: &Target,
    revision: ViewRevision,
) -> Result<bool, SccError> {
    // DELETE takes an exclusive row lock against new FK references. Execute
    // outside the caller's transaction: an FK veto rolls back this delete only.
    let deleted = sqlx::query(
        "DELETE FROM repo_view WHERE repository_id = $1 AND arch = $2 AND revision = $3",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .bind(revision.0)
    .execute(pool)
    .await;
    match deleted {
        Ok(result) => Ok(result.rows_affected() != 0),
        Err(sqlx::Error::Database(error)) if error.is_foreign_key_violation() => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// Records immutable evidence keyed by binary identity and extractor version.
/// Identical replays are allowed; conflicting evidence never replaces a result.
///
/// # Errors
///
/// Returns an error for invalid input, a conflicting record, or a database failure.
pub async fn record_interface_evidence(
    connection: &mut PgConnection,
    binary: &BinaryIdentity,
    algorithm: &str,
    evidence: &InterfaceEvidence,
) -> Result<(), SccError> {
    let (status, digest, artifact) = match evidence {
        InterfaceEvidence::Verified { digest, evidence } => {
            ("verified", Some(digest.as_str()), Some(evidence))
        }
        InterfaceEvidence::Unsupported(evidence) => ("unsupported", None, evidence.as_ref()),
        InterfaceEvidence::Failed(evidence) => ("failed", None, evidence.as_ref()),
    };
    if algorithm.trim().is_empty()
        || algorithm.as_bytes().contains(&0)
        || artifact.is_some_and(|reference| !reference.is_valid())
    {
        return Err(SccError::InvalidInput);
    }

    let result = sqlx::query(
        "INSERT INTO binary_interface_evidence
             (binary_identity, algorithm, status, digest,
              evidence_key, evidence_sha256, evidence_size_bytes)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (binary_identity, algorithm) DO NOTHING",
    )
    .bind(binary.0.as_str())
    .bind(algorithm)
    .bind(status)
    .bind(digest)
    .bind(artifact.map(|reference| reference.key.as_str()))
    .bind(artifact.map(|reference| reference.sha256.as_str()))
    .bind(artifact.map(|reference| reference.size_bytes))
    .execute(&mut *connection)
    .await?;
    if result.rows_affected() != 0
        || read_interface_evidence(connection, binary, algorithm)
            .await?
            .as_ref()
            == Some(evidence)
    {
        Ok(())
    } else {
        Err(SccError::Conflict)
    }
}

#[derive(sqlx::FromRow)]
struct EvidenceRow {
    status: String,
    digest: Option<String>,
    evidence_key: Option<String>,
    evidence_sha256: Option<String>,
    evidence_size_bytes: Option<i64>,
}

/// Looks up the evidence for a binary and extractor version. Missing or
/// unverified evidence must not stand in for a verified digest.
///
/// # Errors
///
/// Returns an error if the evidence cannot be read or decoded.
pub async fn read_interface_evidence(
    connection: &mut PgConnection,
    binary: &BinaryIdentity,
    algorithm: &str,
) -> Result<Option<InterfaceEvidence>, SccError> {
    let Some(row) = sqlx::query_as::<_, EvidenceRow>(
        "SELECT status, digest, evidence_key, evidence_sha256, evidence_size_bytes
         FROM binary_interface_evidence WHERE binary_identity = $1 AND algorithm = $2",
    )
    .bind(binary.0.as_str())
    .bind(algorithm)
    .fetch_optional(connection)
    .await?
    else {
        return Ok(None);
    };

    let evidence = match (
        row.evidence_key,
        row.evidence_sha256,
        row.evidence_size_bytes,
    ) {
        (Some(key), Some(sha256), Some(size_bytes)) => Some(ArtifactRef {
            key,
            sha256,
            size_bytes,
        }),
        (None, None, None) => None,
        _ => return Err(SccError::InvalidInput),
    };
    let result = match (row.status.as_str(), row.digest, evidence) {
        ("verified", Some(digest), Some(evidence)) => InterfaceEvidence::Verified {
            digest: Sha256::try_from(digest).map_err(crate::build::BuildError::from)?,
            evidence,
        },
        ("unsupported", None, evidence) => InterfaceEvidence::Unsupported(evidence),
        ("failed", None, evidence) => InterfaceEvidence::Failed(evidence),
        _ => return Err(SccError::InvalidInput),
    };
    Ok(Some(result))
}
