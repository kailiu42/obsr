//! PostgreSQL queue for fetching and applying registered Git sources.

use std::num::NonZeroU32;
use std::time::Duration;

use obsr_model::events::{EventPayload, SourceChange, SourceChangedV1};
use obsr_model::scm::{CommitSha, CredentialName, ScmUrl};
use obsr_model::types::ProjectName;
use sqlx::{PgConnection, PgPool, PgTransaction, Row};
use time::OffsetDateTime;

use crate::dispatch::DispatchQueue;
use crate::events::{self, NewEvent};
use crate::lease::{Attempt, Claim, LeaseLost};
use crate::pool::{self, Db};
use crate::wakeup::{self, Topic};

use super::credentials::{self, CredentialError};
use super::parse_url;

/// The wakeup hint for SCM synchronization work.
pub const QUEUE: &str = "scm.sync.v1";

/// Source and credential selection for one synchronization attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ScmSource {
    /// Owning project.
    pub project_id: i64,
    /// Directly managed package, if any.
    pub package_id: Option<i64>,
    /// Parsed Git URL for the active configuration.
    pub url: ScmUrl,
    /// Selected credential name; no credential material is stored here.
    pub credential_name: Option<CredentialName>,
    /// Worker identity that holds the claim.
    pub owner: String,
}

/// A leased SCM synchronization attempt.
pub type ScmClaim = Claim<ScmSource>;

/// A currently leased SCM attempt with its owning project's storage location.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ActiveScmClaim {
    /// The current lease and registered source.
    pub claim: ScmClaim,
    /// Name of the project that owns the source.
    pub project: ProjectName,
    /// Source storage shard assigned to the project.
    pub src_shard_id: i64,
}

/// Limits consecutive attempts for a single scheduled check.
#[derive(Debug, Clone, Copy)]
pub struct RetryPolicy {
    /// Total attempts allowed, including the initial attempt and expired leases.
    pub max_attempts: NonZeroU32,
    /// Delay before retrying a transient failure.
    pub delay: Duration,
}

/// A safe, persisted classification of an unsuccessful synchronization attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ScmFailure {
    /// The fetch was rejected by OBSR's source policy.
    FetchRejected,
    /// The repository could not be fetched.
    FetchFailed,
    /// The original SSH repository address is not available over HTTPS.
    SshUnsupported,
    /// The upstream repository was not found or denied access.
    AccessDenied,
    /// The requested Git ref does not exist in the repository.
    RefNotFound,
    /// Storage could not persist synchronization output.
    Storage,
    /// The source did not produce a valid synchronization result.
    InvalidResult,
    /// The worker could not obtain a required resource lock.
    Lock,
    /// The repository contains unsupported submodules.
    Submodule,
    /// The repository contains unsupported Git LFS files.
    Lfs,
    /// The repository contains an unsafe path or symbolic link.
    UnsafePath,
    /// The repository exceeds the configured limits.
    LimitExceeded,
    /// The repository is missing the required layer or BitBake layout.
    MissingLayout,
    /// Writes are disabled by the project's lock.
    ProjectLocked,
    /// Writes are disabled by the package's lock.
    PackageLocked,
}

impl ScmFailure {
    fn diagnostic(self) -> (&'static str, &'static str, bool) {
        match self {
            Self::FetchRejected => ("fetch_rejected", "repository fetch rejected", false),
            Self::FetchFailed => ("fetch_failed", "repository fetch failed", true),
            Self::SshUnsupported => (
                "ssh_unsupported",
                "SSH repository address is not available over HTTPS",
                false,
            ),
            Self::AccessDenied => (
                "access_denied",
                "repository not found or access denied",
                false,
            ),
            Self::RefNotFound => (
                "ref_not_found",
                "Git ref not found in the repository",
                false,
            ),
            Self::Storage => ("storage", "could not store synchronization output", true),
            Self::InvalidResult => ("invalid_result", "invalid synchronization output", false),
            Self::Lock => ("lock", "could not obtain synchronization lock", true),
            Self::Submodule => (
                "submodule_unsupported",
                "repository contains unsupported submodules",
                false,
            ),
            Self::Lfs => (
                "lfs_unsupported",
                "repository contains unsupported Git LFS files",
                false,
            ),
            Self::UnsafePath => (
                "unsafe_path",
                "repository contains an unsafe path or symbolic link",
                false,
            ),
            Self::LimitExceeded => (
                "limit_exceeded",
                "repository exceeds the configured limits",
                false,
            ),
            Self::MissingLayout => (
                "missing_layout",
                "conf/layer.conf or bin/bitbake not found",
                false,
            ),
            Self::ProjectLocked => ("project_locked", "project is locked", false),
            Self::PackageLocked => ("package_locked", "package is locked", false),
        }
    }
}

/// Failure to read, change, or process an SCM registration.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ScmError {
    /// The source or its requested scope does not exist or is not live.
    #[error("SCM source or scope not found")]
    NotFound,
    /// Stored source configuration did not parse.
    #[error("invalid stored SCM source")]
    InvalidSource,
    /// The target project role requires a project-wide source.
    #[error("project role requires a project-wide SCM source")]
    ProjectSourceRequired,
    /// The registered URL does not meet layer requirements.
    #[error("invalid Git URL for a layer source")]
    InvalidLayerUrl,
    /// A registration change requires a fresh statement snapshot after taking scope locks.
    #[error("SCM source registration requires a read committed transaction")]
    RequiresReadCommitted,
    /// A fixed source cannot be settled with a different result.
    #[error("synchronized commit does not match the fixed SCM ref")]
    CommitMismatch,
    /// The interval is not representable at PostgreSQL clock precision.
    #[error("invalid SCM queue interval")]
    InvalidInterval,
    /// The supplied attempt no longer has a live lease.
    #[error(transparent)]
    LeaseLost(#[from] LeaseLost),
    /// Credential selection failed.
    #[error(transparent)]
    Credential(#[from] CredentialError),
    /// PostgreSQL could not perform the operation.
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

/// Runs SCM queue operations in short PostgreSQL transactions.
#[derive(Debug, Clone)]
pub struct PgScmQueue {
    pool: PgPool,
}

impl PgScmQueue {
    /// Creates an SCM queue handle for the supplied database.
    #[must_use]
    pub fn new(db: &Db) -> Self {
        Self {
            pool: db.pool().clone(),
        }
    }

    /// Schedules due checks for ordinary branches and retries stale failed managed packages.
    ///
    /// Managed packages have both a direct registration and a project-wide registration.
    /// Only their stale failed checks can be scheduled when fixed to a commit.
    ///
    /// # Errors
    ///
    /// Returns an error if the interval is invalid or PostgreSQL cannot schedule checks.
    pub async fn enqueue_due(&self, interval: Duration, limit: u32) -> Result<u64, ScmError> {
        let interval = positive_micros(interval)?;
        let mut tx = self.pool.begin().await?;
        let result = Self::enqueue_due_in_tx(&mut tx, interval, limit).await;
        pool::finish(tx, result).await
    }

    async fn enqueue_due_in_tx(
        tx: &mut PgTransaction<'_>,
        interval: i64,
        limit: u32,
    ) -> Result<u64, ScmError> {
        let result = sqlx::query(
            "WITH due AS (
                 SELECT s.id FROM scm_sources s
                 JOIN projects p ON p.id = s.project_id AND p.deleted_at IS NULL
                 LEFT JOIN packages k ON k.id = s.package_id AND k.project_id = s.project_id
                                     AND k.deleted_at IS NULL
                 WHERE s.state IN ('idle', 'failed') AND (NOT s.fixed_ref OR s.stale)
                   AND CASE WHEN s.package_id IS NOT NULL AND EXISTS (
                       SELECT 1 FROM scm_sources project_source
                       WHERE project_source.project_id = s.project_id
                         AND project_source.package_id IS NULL
                   ) THEN s.state = 'failed' AND s.stale ELSE NOT s.fixed_ref END
                   AND (s.package_id IS NULL OR k.id IS NOT NULL)
                   AND s.checked_at <= statement_timestamp() - $1::bigint * interval '1 microsecond'
                 ORDER BY s.checked_at, s.id LIMIT $2 FOR NO KEY UPDATE OF s SKIP LOCKED
             )
             UPDATE scm_sources s SET state = 'pending', failures = 0, run_at = clock_timestamp()
             FROM due WHERE s.id = due.id",
        )
        .bind(interval)
        .bind(i64::from(limit))
        .execute(&mut **tx)
        .await?;
        let scheduled = result.rows_affected();
        if scheduled != 0 {
            wake(tx).await?;
        }
        Ok(scheduled)
    }

    /// Claims ready sources without locking projects or packages.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid lease duration, a failed credential lookup,
    /// invalid persisted source data, or a database failure.
    pub async fn claim(
        &self,
        limit: u32,
        lease: Duration,
        owner: &str,
    ) -> Result<Vec<ScmClaim>, ScmError> {
        let lease = positive_micros(lease)?;
        let mut tx = self.pool.begin().await?;
        let result = Self::claim_in_tx(&mut tx, limit, lease, owner).await;
        pool::finish(tx, result).await
    }

    async fn claim_in_tx(
        tx: &mut PgTransaction<'_>,
        limit: u32,
        lease: i64,
        owner: &str,
    ) -> Result<Vec<ScmClaim>, ScmError> {
        let rows = sqlx::query(
            "WITH ready AS MATERIALIZED (
                 SELECT s.id, s.run_at FROM scm_sources s
                 JOIN projects p ON p.id = s.project_id AND p.deleted_at IS NULL
                 LEFT JOIN packages k ON k.id = s.package_id AND k.project_id = s.project_id
                                     AND k.deleted_at IS NULL
                 WHERE s.state = 'pending' AND s.run_at <= statement_timestamp()
                   AND (s.package_id IS NULL OR k.id IS NOT NULL)
                 ORDER BY s.run_at, s.id LIMIT $1 FOR NO KEY UPDATE OF s SKIP LOCKED
             ), claimed AS (
                 UPDATE scm_sources s
                 SET state = 'running', run_at = NULL, attempt = s.attempt + 1, lease_owner = $2,
                     lease_expires_at = clock_timestamp() + $3::bigint * interval '1 microsecond'
                 FROM ready WHERE s.id = ready.id
                 RETURNING s.id, s.project_id, s.package_id, s.url, s.credential_name,
                           s.attempt, s.lease_expires_at, ready.run_at
             )
             SELECT * FROM claimed ORDER BY run_at, id",
        )
        .bind(i64::from(limit))
        .bind(owner)
        .bind(lease)
        .fetch_all(&mut **tx)
        .await?;
        let mut claims = Vec::with_capacity(rows.len());
        for row in rows {
            let id: i64 = row.try_get("id")?;
            let project_id = row.try_get("project_id")?;
            let url = parse_url(row.try_get("url")?)?;
            let credential_name = credentials::credential_for_project(tx, project_id, &url).await?;
            let selected = credential_name.as_ref().map(CredentialName::as_str);
            if row.try_get::<Option<&str>, _>("credential_name")? != selected {
                sqlx::query("UPDATE scm_sources SET credential_name = $2 WHERE id = $1")
                    .bind(id)
                    .bind(selected)
                    .execute(&mut **tx)
                    .await?;
            }
            claims.push(Claim {
                id,
                attempt: Attempt::new(row.try_get("attempt")?),
                lease_expires_at: row.try_get("lease_expires_at")?,
                item: ScmSource {
                    project_id,
                    package_id: row.try_get("package_id")?,
                    url,
                    credential_name,
                    owner: owner.to_owned(),
                },
            });
        }
        Ok(claims)
    }

    /// Renews a lease only if the same owner and attempt still hold it.
    ///
    /// # Errors
    ///
    /// Returns an error for a lost lease, an invalid duration, or a database failure.
    pub async fn renew(
        &self,
        claim: &ScmClaim,
        lease: Duration,
    ) -> Result<OffsetDateTime, ScmError> {
        let lease = positive_micros(lease)?;
        let mut tx = self.pool.begin().await?;
        let result = Self::renew_in_tx(&mut tx, claim, lease).await;
        pool::finish(tx, result).await
    }

    async fn renew_in_tx(
        tx: &mut PgTransaction<'_>,
        claim: &ScmClaim,
        lease: i64,
    ) -> Result<OffsetDateTime, ScmError> {
        lock_claim(tx, claim).await?;
        sqlx::query_scalar(
            "UPDATE scm_sources
             SET lease_expires_at = clock_timestamp() + $2::bigint * interval '1 microsecond'
             WHERE id = $1 AND lease_expires_at > clock_timestamp() RETURNING lease_expires_at",
        )
        .bind(claim.id)
        .bind(lease)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or_else(|| lost(claim))
    }

    /// Settles a failure, prioritizing an explicit follow-up request over retries.
    ///
    /// # Errors
    ///
    /// Returns an error for a lost lease, an invalid retry delay, or a database failure.
    pub async fn fail(
        &self,
        claim: &ScmClaim,
        failure: ScmFailure,
        policy: &RetryPolicy,
    ) -> Result<(), ScmError> {
        let delay = micros(policy.delay)?;
        let mut tx = self.pool.begin().await?;
        let result = Self::fail_in_tx(&mut tx, claim, failure, policy.max_attempts, delay).await;
        pool::finish(tx, result).await
    }

    async fn fail_in_tx(
        tx: &mut PgTransaction<'_>,
        claim: &ScmClaim,
        failure: ScmFailure,
        max_attempts: NonZeroU32,
        delay: i64,
    ) -> Result<(), ScmError> {
        let (code, detail, retryable) = failure.diagnostic();
        lock_claim(tx, claim).await?;
        let (pending, stale): (bool, bool) = sqlx::query_as(
            "UPDATE scm_sources
             SET state = CASE WHEN rerun OR ($2 AND failures + 1 < $3)
                              THEN 'pending' ELSE 'failed' END,
                 run_at = CASE WHEN rerun THEN clock_timestamp()
                               WHEN $2 AND failures + 1 < $3
                               THEN clock_timestamp() + $4::bigint * interval '1 microsecond' END,
                 failures = CASE WHEN rerun THEN 0 ELSE failures + 1 END, rerun = false,
                 lease_owner = NULL, lease_expires_at = NULL, checked_at = clock_timestamp(),
                 last_error_code = $5, last_error_detail = $6
             WHERE id = $1 AND lease_expires_at > clock_timestamp()
             RETURNING state = 'pending', stale",
        )
        .bind(claim.id)
        .bind(retryable)
        .bind(i64::from(max_attempts.get()))
        .bind(delay)
        .bind(code)
        .bind(detail)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or_else(|| lost(claim))?;
        if pending {
            wake(tx).await?;
        } else if stale {
            notify_claim_package(tx, claim).await?;
        }
        Ok(())
    }

    /// Processes up to `limit` expired leases, respecting reruns and the retry budget.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid retry delay or a database failure.
    pub async fn requeue_expired(&self, policy: &RetryPolicy, limit: u32) -> Result<u64, ScmError> {
        let delay = micros(policy.delay)?;
        let mut tx = self.pool.begin().await?;
        let result = Self::requeue_expired_in_tx(&mut tx, policy.max_attempts, delay, limit).await;
        pool::finish(tx, result).await
    }

    async fn requeue_expired_in_tx(
        tx: &mut PgTransaction<'_>,
        max_attempts: NonZeroU32,
        delay: i64,
        limit: u32,
    ) -> Result<u64, ScmError> {
        // Queue sweeps lock source rows only. Reading scope names must not take a
        // project/package lock after the source lock: scope writers take them first.
        let rows = sqlx::query(
            "WITH expired AS (
                 SELECT s.id, p.name AS project, k.name AS package FROM scm_sources s
                 JOIN projects p ON p.id = s.project_id AND p.deleted_at IS NULL
                 LEFT JOIN packages k ON k.id = s.package_id AND k.project_id = s.project_id
                                     AND k.deleted_at IS NULL
                 WHERE s.state = 'running' AND s.lease_expires_at <= statement_timestamp()
                   AND (s.package_id IS NULL OR k.id IS NOT NULL)
                 ORDER BY s.lease_expires_at, s.id LIMIT $1 FOR NO KEY UPDATE OF s SKIP LOCKED
             )
             UPDATE scm_sources s
             SET state = CASE WHEN rerun OR failures + 1 < $2
                              THEN 'pending' ELSE 'failed' END,
                 run_at = CASE WHEN rerun THEN clock_timestamp()
                               WHEN failures + 1 < $2
                               THEN clock_timestamp() + $3::bigint * interval '1 microsecond' END,
                 failures = CASE WHEN rerun THEN 0 ELSE failures + 1 END, rerun = false,
                 lease_owner = NULL, lease_expires_at = NULL, checked_at = clock_timestamp(),
                 last_error_code = 'lease_expired', last_error_detail = 'worker lease expired'
             FROM expired WHERE s.id = expired.id
             RETURNING s.state = 'pending' AS pending,
                       s.state = 'failed' AND s.stale AS stale_failure,
                       expired.project, expired.package",
        )
        .bind(i64::from(limit))
        .bind(i64::from(max_attempts.get()))
        .bind(delay)
        .fetch_all(&mut **tx)
        .await?;
        let count = rows.len() as u64;
        let mut pending = false;
        for row in rows {
            pending |= row.try_get::<bool, _>("pending")?;
            if row.try_get::<bool, _>("stale_failure")?
                && let Some(package) = row.try_get::<Option<&str>, _>("package")?
            {
                notify_package(tx, row.try_get("project")?, package).await?;
            }
        }
        if pending {
            wake(tx).await?;
        }
        Ok(count)
    }
}

impl DispatchQueue for PgScmQueue {
    type Item = ScmSource;
    type Selector = ();
    type Renewal = OffsetDateTime;
    type ReapFence = RetryPolicy;
    type Error = ScmError;

    async fn claim(
        &self,
        _: &(),
        limit: u32,
        lease: Duration,
        owner: &str,
    ) -> Result<Vec<ScmClaim>, ScmError> {
        PgScmQueue::claim(self, limit, lease, owner).await
    }

    async fn renew(&self, claim: &ScmClaim, lease: Duration) -> Result<OffsetDateTime, ScmError> {
        PgScmQueue::renew(self, claim, lease).await
    }

    async fn requeue_expired(&self, policy: &RetryPolicy, limit: u32) -> Result<u64, ScmError> {
        PgScmQueue::requeue_expired(self, policy, limit).await
    }
}

/// Reads a current SCM claim and its live project without taking row locks.
///
/// This lookup does not authorize writes. A writing transaction must lock its
/// target scope and recheck the claim before changing output.
///
/// # Errors
///
/// Returns [`ScmError::LeaseLost`] if the lease or its owning scope is not live
/// or the worker and attempt do not match. Invalid stored data and database
/// failures are reported separately.
pub async fn find_claim(
    conn: &mut PgConnection,
    id: i64,
    attempt: Attempt,
    owner: &str,
) -> Result<ActiveScmClaim, ScmError> {
    let row = sqlx::query(
        "SELECT s.project_id, s.package_id, s.url, s.credential_name, s.lease_expires_at,
                p.name, p.src_shard_id
         FROM scm_sources s
         JOIN projects p ON p.id = s.project_id AND p.deleted_at IS NULL
         LEFT JOIN packages k ON k.id = s.package_id AND k.project_id = p.id
                             AND k.deleted_at IS NULL
         WHERE s.id = $1 AND s.attempt = $2 AND s.lease_owner = $3
           AND s.state = 'running' AND s.lease_expires_at > clock_timestamp()
           AND (s.package_id IS NULL OR k.id IS NOT NULL)",
    )
    .bind(id)
    .bind(attempt.number())
    .bind(owner)
    .fetch_optional(conn)
    .await?
    .ok_or(LeaseLost { id, attempt })?;

    Ok(ActiveScmClaim {
        claim: Claim {
            id,
            attempt,
            lease_expires_at: row.try_get("lease_expires_at")?,
            item: ScmSource {
                project_id: row.try_get("project_id")?,
                package_id: row.try_get("package_id")?,
                url: parse_url(row.try_get("url")?)?,
                credential_name: row
                    .try_get::<Option<&str>, _>("credential_name")?
                    .map(str::parse)
                    .transpose()
                    .map_err(|_| ScmError::InvalidSource)?,
                owner: owner.to_owned(),
            },
        },
        project: row
            .try_get::<&str, _>("name")?
            .parse()
            .map_err(|_| ScmError::InvalidSource)?,
        src_shard_id: row.try_get("src_shard_id")?,
    })
}

/// Locks the live, matching claim in the caller's transaction.
pub(crate) async fn lock_claim(tx: &mut PgConnection, claim: &ScmClaim) -> Result<(), ScmError> {
    sqlx::query_scalar::<_, i64>(
        "WITH locked AS MATERIALIZED (
             SELECT s.id, s.lease_expires_at FROM scm_sources s
             JOIN projects p ON p.id = s.project_id AND p.deleted_at IS NULL
             LEFT JOIN packages k ON k.id = s.package_id AND k.project_id = s.project_id
                                 AND k.deleted_at IS NULL
             WHERE s.id = $1 AND s.attempt = $2 AND s.lease_owner = $3 AND s.state = 'running'
               AND s.project_id = $4 AND s.package_id IS NOT DISTINCT FROM $5 AND s.url = $6
               AND (s.package_id IS NULL OR k.id IS NOT NULL)
             FOR NO KEY UPDATE OF s
         )
         SELECT id FROM locked WHERE lease_expires_at > clock_timestamp()",
    )
    .bind(claim.id)
    .bind(claim.attempt.number())
    .bind(&claim.item.owner)
    .bind(claim.item.project_id)
    .bind(claim.item.package_id)
    .bind(claim.item.url.as_str())
    .fetch_optional(tx)
    .await?
    .ok_or_else(|| lost(claim))?;
    Ok(())
}

/// Records a completed check in the same transaction as its published result.
///
/// The caller must lock the live project and any package it will write before
/// locking the claim or changing output. Roll back all work if this call fails.
///
/// # Errors
///
/// Returns an error for a lost lease, unexpected fixed commit, or database failure.
pub async fn finish(
    tx: &mut PgTransaction<'_>,
    claim: &ScmClaim,
    commit: &CommitSha,
) -> Result<(), ScmError> {
    lock_claim(tx, claim).await?;
    if claim
        .item
        .url
        .git_ref()
        .and_then(|git_ref| git_ref.as_str().parse::<CommitSha>().ok())
        .is_some_and(|fixed| fixed != *commit)
    {
        return Err(ScmError::CommitMismatch);
    }
    // The claim is locked: the self-join exposes its pre-update staleness.
    let (pending, stale_changed): (bool, bool) = sqlx::query_as(
        "UPDATE scm_sources s
         SET state = CASE WHEN s.rerun THEN 'pending' ELSE 'idle' END,
             run_at = CASE WHEN s.rerun THEN clock_timestamp() END,
             stale = s.stale AND s.rerun,
             rerun = false, failures = 0, lease_owner = NULL, lease_expires_at = NULL,
             synced_at = CASE WHEN s.current_commit IS DISTINCT FROM $2 THEN statement_timestamp()
                              ELSE s.synced_at END,
             current_commit = $2, checked_at = statement_timestamp(),
             last_error_code = NULL, last_error_detail = NULL
         FROM scm_sources old_source
         WHERE s.id = $1 AND old_source.id = s.id AND s.lease_expires_at > clock_timestamp()
         RETURNING s.state = 'pending', s.stale IS DISTINCT FROM old_source.stale",
    )
    .bind(claim.id)
    .bind(commit.as_str())
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(|| lost(claim))?;
    if pending {
        wake(tx).await?;
    }
    if stale_changed {
        notify_claim_package(tx, claim).await?;
    }
    Ok(())
}

async fn notify_claim_package(tx: &mut PgConnection, claim: &ScmClaim) -> Result<(), ScmError> {
    let Some(package_id) = claim.item.package_id else {
        return Ok(());
    };
    let names: Option<(String, String)> = sqlx::query_as(
        "SELECT p.name, k.name FROM projects p
         JOIN packages k ON k.project_id = p.id AND k.deleted_at IS NULL
         WHERE p.id = $1 AND p.deleted_at IS NULL AND k.id = $2",
    )
    .bind(claim.item.project_id)
    .bind(package_id)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some((project, package)) = names {
        notify_package(tx, &project, &package).await?;
    }
    Ok(())
}

async fn notify_package(
    tx: &mut PgConnection,
    project: &str,
    package: &str,
) -> Result<(), ScmError> {
    let payload = serde_json::json!(SourceChangedV1::new(
        project.parse().map_err(|_| ScmError::InvalidSource)?,
        package.parse().map_err(|_| ScmError::InvalidSource)?,
        SourceChange::Commit,
    ));
    events::append(
        tx,
        &NewEvent {
            kind: SourceChangedV1::TYPE,
            version: SourceChangedV1::VERSION as i16,
            payload: &payload,
        },
    )
    .await?;
    Ok(())
}

pub(super) async fn wake(tx: &mut PgConnection) -> Result<(), ScmError> {
    wakeup::notify(tx, Topic::Tasks, QUEUE).await?;
    Ok(())
}

fn micros(duration: Duration) -> Result<i64, ScmError> {
    i64::try_from(duration.as_micros()).map_err(|_| ScmError::InvalidInterval)
}

fn positive_micros(duration: Duration) -> Result<i64, ScmError> {
    let value = micros(duration)?;
    if value == 0 {
        return Err(ScmError::InvalidInterval);
    }
    Ok(value)
}

fn lost(claim: &ScmClaim) -> ScmError {
    LeaseLost {
        id: claim.id,
        attempt: claim.attempt,
    }
    .into()
}
