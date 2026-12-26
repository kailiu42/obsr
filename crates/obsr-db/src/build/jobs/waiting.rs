//! Fenced classification of scheduled jobs without blocking dispatch.

use obsr_model::types::{Arch, EffectivePolicy, JobId, MultibuildName, ResourceVector, WaitReason};
use sqlx::PgTransaction;
use sqlx::types::Json;

use super::{BuildError, PgBuildJobQueue, ReaperEpoch, job_write, policies, pool};

/// A scheduled job and the effective policy a worker must satisfy.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct WaitingJob {
    /// Job ID.
    pub id: JobId,
    /// Target architecture.
    pub arch: Arch,
    /// Repository of the build destination.
    pub repository_id: i64,
    /// Source package, with its flavor if applicable.
    pub package_name: MultibuildName,
    /// Bounds from resource failures of this job, if any.
    pub resource_floor: Option<ResourceVector>,
    /// Parallelism ceiling on the next retry, if any.
    pub retry_jobs_cap: Option<u32>,
    /// Effective control-plane policy for the destination package.
    pub policy: EffectivePolicy,
}

impl PgBuildJobQueue {
    /// Classifies a page of eligible jobs and stores only changed wait reasons.
    ///
    /// Each page commits independently. Continue from the returned ID when the scan
    /// filled the page, even if a job was claimed or locked before the update. The
    /// classifier runs before acquiring job row locks and must not block.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for a zero limit, `Fenced` for stale leadership,
    /// or an error when reading policies or updating jobs fails.
    pub async fn refresh_wait_reasons(
        &self,
        fence: &ReaperEpoch,
        after: Option<JobId>,
        limit: u32,
        classify: impl FnMut(&WaitingJob) -> Option<WaitReason> + Send,
    ) -> Result<Option<JobId>, BuildError> {
        if limit == 0 {
            return Err(BuildError::InvalidInput);
        }
        let mut tx = self.db.pool().begin().await?;
        let result = refresh_in_tx(&mut tx, fence, after, limit, classify).await;
        pool::finish(tx, result).await
    }
}

async fn refresh_in_tx(
    tx: &mut PgTransaction<'_>,
    fence: &ReaperEpoch,
    after: Option<JobId>,
    limit: u32,
    mut classify: impl FnMut(&WaitingJob) -> Option<WaitReason> + Send,
) -> Result<Option<JobId>, BuildError> {
    fence.fence(tx).await?;
    let rows = sqlx::query!(
        r#"SELECT id, attempt, arch, repository_id, package_name,
                resource_floor AS "resource_floor: Json<ResourceVector>", retry_jobs_cap
         FROM build_jobs
         WHERE id > $1 AND kind = 'package' AND state = 'scheduled' AND attempt < max_attempts
         ORDER BY id LIMIT $2"#,
        after.map_or(0, JobId::get),
        i64::from(limit),
    )
    .fetch_all(&mut **tx)
    .await?;
    if rows.is_empty() {
        return Ok(None);
    }
    let next = rows
        .last()
        .filter(|_| rows.len() == limit as usize)
        .map(|row| JobId::new(row.id));
    let rows = rows
        .into_iter()
        .map(|mut row| {
            let package = std::mem::take(&mut row.package_name).try_into()?;
            Ok((row, package))
        })
        .collect::<Result<Vec<(_, MultibuildName)>, BuildError>>()?;
    let keys: Vec<_> = rows
        .iter()
        .map(|(row, package)| (row.repository_id, package))
        .collect();
    let policies = policies::load_effective_batch(tx, &keys).await?;
    let mut ids = Vec::with_capacity(rows.len());
    let mut attempts = Vec::with_capacity(rows.len());
    let mut reasons = Vec::with_capacity(rows.len());
    for ((row, package_name), policy) in rows.into_iter().zip(policies) {
        let job = WaitingJob {
            id: JobId::new(row.id),
            arch: row.arch.try_into()?,
            repository_id: row.repository_id,
            package_name,
            resource_floor: row.resource_floor.map(|value| value.0),
            retry_jobs_cap: row
                .retry_jobs_cap
                .map(u32::try_from)
                .transpose()
                .map_err(|_| BuildError::InvalidInput)?,
            policy,
        };
        ids.push(row.id);
        attempts.push(row.attempt);
        reasons.push(classify(&job).map(WaitReason::as_str));
    }
    store_reasons(tx, &ids, &attempts, &reasons).await?;
    Ok(next)
}

pub(super) async fn store_reasons(
    tx: &mut PgTransaction<'_>,
    ids: &[i64],
    attempts: &[i32],
    reasons: &[Option<&str>],
) -> Result<(), BuildError> {
    sqlx::query!(
        "WITH locked AS MATERIALIZED (
             SELECT j.id, reason.value
             FROM unnest($1::bigint[], $2::integer[], $3::text[]) AS reason(id, attempt, value)
             JOIN build_jobs j ON j.id = reason.id AND j.attempt = reason.attempt
             WHERE j.state = 'scheduled' AND j.attempt < j.max_attempts
               AND j.wait_reason IS DISTINCT FROM reason.value
             ORDER BY j.id FOR UPDATE OF j SKIP LOCKED
         )
         UPDATE build_jobs j SET wait_reason = locked.value
         FROM locked WHERE j.id = locked.id",
        ids,
        attempts,
        reasons as _,
    )
    .execute(&mut **tx)
    .await
    .map_err(job_write)?;
    Ok(())
}
