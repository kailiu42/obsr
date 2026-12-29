use obsr_model::types::{Arch, JobId};
use sqlx::PgExecutor;

/// Inserts a ready build job and its routing prerequisites in a fresh test database.
///
/// Claim it through the build queue to obtain a real attempt and lease.
///
/// # Errors
///
/// Returns a database error if the fixture rows cannot be inserted.
pub async fn seed_scheduled_build_job<'executor>(
    executor: impl PgExecutor<'executor>,
    arch: &Arch,
) -> Result<JobId, sqlx::Error> {
    sqlx::query_scalar(
        "WITH shards AS (
             INSERT INTO storage_shards (kind, name, internal_url, external_url)
             VALUES ('src', 'lease-test', 'http://src.test', 'https://src.test'),
                    ('repo', 'lease-test', 'http://repo.test', 'https://repo.test')
             RETURNING id, kind
         ), project AS (
             INSERT INTO projects (name, src_shard_id, repo_shard_id)
             SELECT 'LeaseTest', src.id, repo.id FROM shards src, shards repo
             WHERE src.kind = 'src' AND repo.kind = 'repo' RETURNING id, repo_shard_id
         ), repo AS (
             INSERT INTO repositories (project_id, name)
             SELECT id, 'standard' FROM project RETURNING id
         )
         INSERT INTO build_jobs (
             repository_id, repo_shard_id, arch, package_name, job_name, srcmd5,
             versrel, bcnt, buildinfo, epoch
         )
         SELECT repo.id, project.repo_shard_id, $1, 'test-package', 'test-package',
                'd41d8cd98f00b204e9800998ecf8427e', '1-1', 1, '<buildinfo/>', 1
         FROM repo, project
         RETURNING id",
    )
    .bind(arch.as_str())
    .fetch_one(executor)
    .await
    .map(JobId::new)
}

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

/// Backdates one worker's badhost penalty without changing other penalties or the job state.
///
/// Returns `false` if the job or the worker's penalty does not exist.
///
/// # Errors
///
/// Returns a database error if the update fails.
pub async fn expire_build_job_badhost<'executor>(
    executor: impl PgExecutor<'executor>,
    id: JobId,
    worker: &str,
) -> Result<bool, sqlx::Error> {
    let updated = sqlx::query!(
        "UPDATE build_jobs
         SET badhosts = jsonb_set(badhosts, ARRAY[$2::text],
                                 to_jsonb(clock_timestamp() - interval '1 second'), false)
         WHERE id = $1 AND badhosts ? $2::text",
        id.get(),
        worker,
    )
    .execute(executor)
    .await?;
    Ok(updated.rows_affected() != 0)
}

/// Reads the badhost generation of a registered worker.
///
/// # Errors
///
/// Returns a database error if the worker is missing or the query fails.
pub async fn worker_badhost_generation<'executor>(
    executor: impl PgExecutor<'executor>,
    worker_id: &str,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT badhost_generation FROM workers WHERE worker_id = $1")
        .bind(worker_id)
        .fetch_one(executor)
        .await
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
