use obsr_model::types::JobId;
use sqlx::PgExecutor;

/// Backdates a test build job's lease without changing its fencing token or state.
///
/// Returns `false` if the job does not exist or has no lease.
///
/// # Errors
///
/// Returns a database error if the update fails.
pub async fn expire_build_job_lease<'executor>(
    executor: impl PgExecutor<'executor>,
    id: JobId,
) -> Result<bool, sqlx::Error> {
    let updated = sqlx::query!(
        "UPDATE build_jobs SET lease_expires_at = now() - interval '1 second'
         WHERE id = $1 AND state IN ('dispatched', 'building')",
        id.get(),
    )
    .execute(executor)
    .await?;
    Ok(updated.rows_affected() != 0)
}

/// Backdates a test signing task's lease without changing its attempt or state.
///
/// Returns `false` if the task does not exist or has no lease.
///
/// # Errors
///
/// Returns a database error if the update fails.
pub async fn expire_sign_task_lease<'executor>(
    executor: impl PgExecutor<'executor>,
    id: i64,
) -> Result<bool, sqlx::Error> {
    let updated = sqlx::query!(
        "UPDATE sign_tasks SET lease_expires_at = now() - interval '1 second'
         WHERE id = $1 AND state = 'running'",
        id,
    )
    .execute(executor)
    .await?;
    Ok(updated.rows_affected() != 0)
}
