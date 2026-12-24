use obsr_model::types::{Attempt, JobId, MultibuildName, ProjectName};
use sqlx::{PgPool, PgTransaction};
use time::OffsetDateTime;

use super::{
    PgSigningKeys, PublicSigningKey, SignTask, SigningKeyError, SigningKeyRepository, WrappedSecret,
};
use crate::build::jobs::JobLease;
use crate::lease::Claim;
use crate::pool::{self, Db};

/// The exact project key and certificate used by a pesign build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PesignBinding {
    /// Database identity of the project signing key.
    pub key_id: i64,
    /// Exact stored OpenPGP fingerprint.
    pub fingerprint: String,
    /// SHA-256 digest of the certificate's DER bytes.
    pub cert_der_sha256: [u8; 32],
}

/// Identifies a live signing queue claim and the build attempt it authorizes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PesignSignClaim {
    /// Durable signing task identity.
    pub task_id: i64,
    /// Signing queue claim generation.
    pub claim_attempt: i32,
    /// Job whose outputs the claim may sign.
    pub job_id: JobId,
    /// Build attempt that produced the outputs.
    pub job_attempt: Attempt,
}

impl From<&Claim<SignTask>> for PesignSignClaim {
    fn from(claim: &Claim<SignTask>) -> Self {
        Self {
            task_id: claim.id,
            claim_attempt: claim.attempt.number(),
            job_id: claim.item.job_id,
            job_attempt: claim.item.job_attempt,
        }
    }
}

/// Errors while binding or authorizing a pesign key.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PesignBindingError {
    /// The worker assignment or signing claim does not authorize this job.
    #[error("pesign work is not authorized by a live lease")]
    Fenced,
    /// The requested key or certificate does not match the build's binding.
    #[error("pesign binding is missing or does not match")]
    BindingMismatch,
    /// The project's bound RSA key, certificate, or wrapped secret is unavailable.
    #[error("bound project RSA signing key is not usable")]
    KeyUnavailable,
    /// A database operation failed.
    #[error(transparent)]
    Database(#[from] sqlx::Error),
    /// The signing key repository could not load the key material.
    #[error(transparent)]
    SigningKey(#[from] SigningKeyError),
}

/// Stores immutable pesign bindings and authorizes access from fenced signing claims.
#[derive(Debug, Clone)]
pub struct PgPesignBindings {
    pool: PgPool,
}

impl PgPesignBindings {
    /// Uses the supplied database for pesign binding and authorization.
    #[must_use]
    pub fn new(db: &Db) -> Self {
        Self {
            pool: db.pool().clone(),
        }
    }

    /// Binds a live build lease to the given key, or verifies its existing binding.
    ///
    /// A follow-up must use the source attempt's immutable binding and never
    /// creates a new one.
    ///
    /// # Errors
    ///
    /// Returns an error for a stale lease, a different existing binding, an
    /// unusable project key, or a storage failure.
    pub async fn bind(
        &self,
        lease: JobLease,
        binding: &PesignBinding,
    ) -> Result<PesignBinding, PesignBindingError> {
        let job_id = lease.job.id.get();
        let attempt =
            i32::try_from(lease.job.attempt.get()).map_err(|_| PesignBindingError::Fenced)?;
        let lease_id =
            i64::try_from(lease.lease_id.get()).map_err(|_| PesignBindingError::Fenced)?;
        let mut tx = self.pool.begin().await?;
        let result = bind_in_tx(&mut tx, job_id, attempt, lease_id, binding).await;
        pool::finish(tx, result).await
    }

    /// Reads the effective binding of a live signing claim, if the job uses pesign.
    ///
    /// # Errors
    ///
    /// Returns an error if the claim does not authorize the project and package,
    /// an expected source binding is unavailable, or a database operation fails.
    pub async fn expected_for_signing(
        &self,
        claim: PesignSignClaim,
        project: &ProjectName,
        package: &MultibuildName,
    ) -> Result<Option<PesignBinding>, PesignBindingError> {
        let mut tx = self.pool.begin().await?;
        let result = async {
            let (_, attempt, expires_at) =
                lock_signing_claim(&mut tx, claim, project, package).await?;
            let binding = load_binding(&mut tx, claim.job_id.get(), attempt).await?;
            ensure_live(&mut tx, expires_at).await?;
            Ok(binding)
        }
        .await;
        pool::finish(tx, result).await
    }

    /// Loads only the bound project key and wrapped secret for a live signing claim.
    ///
    /// # Errors
    ///
    /// Returns an error for a stale or mismatched claim, a different binding,
    /// an unusable project key, or a storage failure.
    pub async fn load_for_signing(
        &self,
        claim: PesignSignClaim,
        project: &ProjectName,
        package: &MultibuildName,
        expected: &PesignBinding,
    ) -> Result<(PublicSigningKey, WrappedSecret), PesignBindingError> {
        let mut tx = self.pool.begin().await?;
        let result = async {
            let (project_id, attempt, expires_at) =
                lock_signing_claim(&mut tx, claim, project, package).await?;
            let binding = load_binding(&mut tx, claim.job_id.get(), attempt)
                .await?
                .ok_or(PesignBindingError::BindingMismatch)?;
            if binding != *expected {
                return Err(PesignBindingError::BindingMismatch);
            }
            lock_current_key(&mut tx, project_id, &binding).await?;
            let key = PgSigningKeys
                .public_key(&mut tx, binding.key_id)
                .await?
                .ok_or(PesignBindingError::KeyUnavailable)?;
            let secret = PgSigningKeys
                .load_secret(&mut tx, binding.key_id)
                .await?
                .ok_or(PesignBindingError::KeyUnavailable)?;
            ensure_live(&mut tx, expires_at).await?;
            Ok((key, secret))
        }
        .await;
        pool::finish(tx, result).await
    }
}

async fn bind_in_tx(
    tx: &mut PgTransaction<'_>,
    job_id: i64,
    attempt: i32,
    lease_id: i64,
    binding: &PesignBinding,
) -> Result<PesignBinding, PesignBindingError> {
    let (project_id, expires_at) = sqlx::query_as::<_, (i64, OffsetDateTime)>(
        "WITH locked_job AS MATERIALIZED (
             SELECT r.project_id, j.lease_expires_at
             FROM build_jobs j JOIN repositories r ON r.id = j.repository_id
             WHERE j.id = $1 AND j.attempt = $2 AND j.lease_id = $3
               AND j.sign AND j.state IN ('dispatched', 'building') AND j.cancel_mode IS NULL
             FOR UPDATE OF j
         )
         SELECT project_id, lease_expires_at FROM locked_job
         WHERE lease_expires_at > clock_timestamp()",
    )
    .bind(job_id)
    .bind(attempt)
    .bind(lease_id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(PesignBindingError::Fenced)?;

    let stored = load_binding(tx, job_id, attempt).await?;
    if stored.as_ref().is_some_and(|value| value != binding) {
        return Err(PesignBindingError::BindingMismatch);
    }
    lock_current_key(tx, project_id, binding).await?;
    if let Some(stored) = stored {
        ensure_live(tx, expires_at).await?;
        return Ok(stored);
    }
    let inserted = sqlx::query(
        "INSERT INTO build_pesign_bindings (job_id, attempt, key_id, fingerprint, cert_der_sha256)
         SELECT $1, $2, $3, $4, $5 WHERE $6::timestamptz > clock_timestamp()",
    )
    .bind(job_id)
    .bind(attempt)
    .bind(binding.key_id)
    .bind(&binding.fingerprint)
    .bind(binding.cert_der_sha256.as_slice())
    .bind(expires_at)
    .execute(&mut **tx)
    .await?;
    if inserted.rows_affected() == 0 {
        return Err(PesignBindingError::Fenced);
    }
    Ok(binding.clone())
}

async fn lock_signing_claim(
    tx: &mut PgTransaction<'_>,
    claim: PesignSignClaim,
    project: &ProjectName,
    package: &MultibuildName,
) -> Result<(i64, i32, OffsetDateTime), PesignBindingError> {
    let attempt = i32::try_from(claim.job_attempt.get()).map_err(|_| PesignBindingError::Fenced)?;
    // Cancellation and settlement lock the job before its signing task.
    sqlx::query_as(
        "WITH locked_job AS MATERIALIZED (
             SELECT j.id, j.attempt, p.id AS project_id
             FROM sign_tasks t JOIN build_jobs j ON j.id = t.job_id
             JOIN repositories r ON r.id = j.repository_id
             JOIN projects p ON p.id = r.project_id
             WHERE t.id = $1 AND t.attempt = $2 AND t.state = 'running'
               AND t.job_attempt = j.attempt AND t.repo_shard_id = j.repo_shard_id
               AND j.id = $3 AND j.attempt = $4 AND j.state = 'signing' AND j.sign
               AND j.cancel_mode IS NULL AND j.package_name = $5
               AND p.name = $6 AND p.deleted_at IS NULL
             FOR UPDATE OF j
         ), locked_task AS MATERIALIZED (
             SELECT j.project_id, j.attempt, t.lease_expires_at
             FROM locked_job j JOIN sign_tasks t ON (t.job_id, t.job_attempt) = (j.id, j.attempt)
             WHERE t.id = $1 AND t.attempt = $2 AND t.state = 'running'
             FOR UPDATE OF t
         )
         SELECT project_id, attempt, lease_expires_at FROM locked_task
         WHERE lease_expires_at > clock_timestamp()",
    )
    .bind(claim.task_id)
    .bind(claim.claim_attempt)
    .bind(claim.job_id.get())
    .bind(attempt)
    .bind(package.as_str())
    .bind(project.as_str())
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(PesignBindingError::Fenced)
}

async fn ensure_live(
    tx: &mut PgTransaction<'_>,
    expires_at: OffsetDateTime,
) -> Result<(), PesignBindingError> {
    let live = sqlx::query_scalar::<_, bool>("SELECT $1::timestamptz > clock_timestamp()")
        .bind(expires_at)
        .fetch_one(&mut **tx)
        .await?;
    if live {
        Ok(())
    } else {
        Err(PesignBindingError::Fenced)
    }
}

/// Resolves the source binding once a follow-up exists, never falling back to this attempt.
///
/// The caller holds the job lock.
pub(super) async fn load_binding(
    tx: &mut PgTransaction<'_>,
    job_id: i64,
    attempt: i32,
) -> Result<Option<PesignBinding>, PesignBindingError> {
    let row = sqlx::query_as::<_, (bool, Option<i64>, Option<String>, Option<Vec<u8>>)>(
        "SELECT f.job_id IS NOT NULL, b.key_id, b.fingerprint, b.cert_der_sha256
         FROM (VALUES ($1::bigint, $2::integer)) AS job(id, attempt)
         LEFT JOIN build_followups f ON f.job_id = job.id AND f.step = 1
         LEFT JOIN build_pesign_bindings b ON b.job_id = job.id AND b.attempt = CASE
             WHEN f.job_id IS NULL THEN job.attempt
             WHEN f.state = 'active' AND f.source_attempt <= job.attempt THEN f.source_attempt
         END",
    )
    .bind(job_id)
    .bind(attempt)
    .fetch_one(&mut **tx)
    .await?;
    match row {
        (_, Some(key_id), Some(fingerprint), Some(digest)) => Ok(Some(PesignBinding {
            key_id,
            fingerprint,
            cert_der_sha256: digest
                .try_into()
                .map_err(|_| PesignBindingError::BindingMismatch)?,
        })),
        (false, None, None, None) => Ok(None),
        _ => Err(PesignBindingError::BindingMismatch),
    }
}

/// Checks and locks the exact project RSA key and DER certificate through settlement.
pub(super) async fn lock_current_key(
    tx: &mut PgTransaction<'_>,
    project_id: i64,
    binding: &PesignBinding,
) -> Result<(), PesignBindingError> {
    sqlx::query_scalar::<_, i64>(
        "WITH locked_key AS MATERIALIZED (
             SELECT k.id, k.expires_at FROM signing_keys k JOIN projects p ON p.id = k.project_id
             WHERE p.id = $1 AND p.deleted_at IS NULL AND k.id = $2
               AND k.retired_at IS NULL AND k.algorithm = 'RSA' AND k.fingerprint = $3
               AND pesign_cert_der_sha256(k.ssl_certificate) = $4
             FOR SHARE OF k
         )
         SELECT id FROM locked_key WHERE expires_at IS NULL OR expires_at > clock_timestamp()",
    )
    .bind(project_id)
    .bind(binding.key_id)
    .bind(&binding.fingerprint)
    .bind(binding.cert_der_sha256.as_slice())
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(PesignBindingError::KeyUnavailable)?;
    Ok(())
}
