use sqlx::PgConnection;

use super::BuildError;

/// Reads the worker's generation for candidate scans without blocking registration.
pub(super) async fn generation(
    conn: &mut PgConnection,
    worker: &str,
    incarnation: Option<&str>,
) -> Result<i64, BuildError> {
    let row = sqlx::query_as!(
        WorkerGeneration,
        "SELECT incarnation, badhost_generation FROM workers WHERE worker_id = $1",
        worker,
    )
    .fetch_optional(conn)
    .await?;
    resolve_generation(row, incarnation)
}

/// Locks the current generation against clear or restart for final assignment.
///
/// Acquire this after the job row locks, in the same order as reservations.
pub(super) async fn lock_generation(
    conn: &mut PgConnection,
    worker: &str,
    incarnation: Option<&str>,
) -> Result<i64, BuildError> {
    let row = sqlx::query_as!(
        WorkerGeneration,
        "SELECT incarnation, badhost_generation FROM workers WHERE worker_id = $1 FOR SHARE",
        worker,
    )
    .fetch_optional(conn)
    .await?;
    resolve_generation(row, incarnation)
}

struct WorkerGeneration {
    incarnation: Option<String>,
    badhost_generation: i64,
}

fn resolve_generation(
    row: Option<WorkerGeneration>,
    incarnation: Option<&str>,
) -> Result<i64, BuildError> {
    if incarnation.is_some()
        && row.as_ref().and_then(|row| row.incarnation.as_deref()) != incarnation
    {
        return Err(BuildError::Fenced);
    }
    // Legacy low-level callers can claim work without registering a worker row.
    Ok(row.map_or(0, |row| row.badhost_generation))
}
