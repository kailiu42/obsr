//! Dispatch reservations for jobs that must wait for worker capacity.

use obsr_model::types::{JobId, ResourceVector};
use sqlx::types::Json;
use sqlx::{PgConnection, PgTransaction};
use time::OffsetDateTime;

use super::BuildError;

/// Capacity held on one worker for a scheduled build.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct WorkerReservation {
    /// Worker whose capacity is held.
    pub worker_id: String,
    /// Scheduled job that owns the reservation.
    #[sqlx(try_from = "i64")]
    pub job_id: JobId,
    /// Held CPU, memory and disk capacity.
    #[sqlx(json)]
    pub reserved: ResourceVector,
    /// Expected start of the reserved build; backfills must finish before it.
    pub starts_at: OffsetDateTime,
    /// Time at which the reservation ceases to block other dispatches.
    pub expires_at: OffsetDateTime,
    generation: i64,
}

/// The capacity and time window to reserve for a job.
#[derive(Debug, Clone, Copy)]
pub struct ReservationRequest<'a> {
    /// Worker whose capacity is held.
    pub worker_id: &'a str,
    /// Scheduled job to reserve for.
    pub job_id: JobId,
    /// CPU, memory and disk capacity to hold.
    pub reserved: ResourceVector,
    /// Expected start of the reserved build.
    pub starts_at: OffsetDateTime,
    /// Time this reservation expires if the job does not start.
    pub expires_at: OffsetDateTime,
}

/// Removes expired conflicting reservations and inserts a new hold if both keys are free.
///
/// The job is locked before touching the reservations, as in assignment. A hold
/// for a non-scheduled job, an elapsed request, or an active reservation conflict
/// returns `None`.
///
/// # Errors
///
/// Returns an error for invalid input or if cleanup or reservation fails.
pub async fn reserve(
    tx: &mut PgTransaction<'_>,
    request: &ReservationRequest<'_>,
) -> Result<Option<WorkerReservation>, BuildError> {
    if request.starts_at >= request.expires_at {
        return Err(BuildError::InvalidInput);
    }
    let scheduled = sqlx::query_scalar::<_, i64>(
        "SELECT id FROM build_jobs WHERE id = $1 AND state = 'scheduled'
         AND cancel_requested_at IS NULL FOR NO KEY UPDATE",
    )
    .bind(request.job_id.get())
    .fetch_optional(&mut **tx)
    .await?;
    if scheduled.is_none() {
        return Ok(None);
    }
    // A request can conflict with two expired rows. Lock in worker order so
    // swapped job/worker requests cannot deadlock.
    sqlx::query(
        "WITH expired AS MATERIALIZED (
             SELECT worker_id, generation FROM dispatch_reservations
             WHERE (worker_id = $1 OR job_id = $2) AND expires_at <= statement_timestamp()
             ORDER BY worker_id FOR UPDATE
         )
         DELETE FROM dispatch_reservations r USING expired e
         WHERE r.worker_id = e.worker_id AND r.generation = e.generation",
    )
    .bind(request.worker_id)
    .bind(request.job_id.get())
    .execute(&mut **tx)
    .await?;
    Ok(sqlx::query_as::<_, WorkerReservation>(
        "INSERT INTO dispatch_reservations (worker_id, job_id, reserved, starts_at, expires_at)
         SELECT $1, $2, $3, $4, $5 WHERE $5 > clock_timestamp()
         ON CONFLICT DO NOTHING
         RETURNING worker_id, job_id, reserved, starts_at, expires_at, generation",
    )
    .bind(request.worker_id)
    .bind(request.job_id.get())
    .bind(Json(&request.reserved))
    .bind(request.starts_at)
    .bind(request.expires_at)
    .fetch_optional(&mut **tx)
    .await?)
}

/// Releases only the observed reservation, never its replacement.
///
/// # Errors
///
/// Returns a database error if the delete fails.
pub async fn release(
    tx: &mut PgTransaction<'_>,
    reservation: &WorkerReservation,
) -> Result<bool, BuildError> {
    let removed = sqlx::query(
        "DELETE FROM dispatch_reservations WHERE worker_id = $1 AND job_id = $2 AND generation = $3",
    )
    .bind(&reservation.worker_id)
    .bind(reservation.job_id.get())
    .bind(reservation.generation)
    .execute(&mut **tx)
    .await?;
    Ok(removed.rows_affected() != 0)
}

/// Lists active reservations for dispatch decisions, including future holds.
///
/// # Errors
///
/// Returns a database error if reservation state cannot be read.
pub async fn list_active(conn: &mut PgConnection) -> Result<Vec<WorkerReservation>, BuildError> {
    Ok(sqlx::query_as::<_, WorkerReservation>(
        "SELECT worker_id, job_id, reserved, starts_at, expires_at, generation
         FROM dispatch_reservations WHERE expires_at > statement_timestamp() ORDER BY worker_id",
    )
    .fetch_all(conn)
    .await?)
}

/// Removes a bounded batch of expired reservations, skipping busy rows.
///
/// # Errors
///
/// Returns a database error if the delete fails.
pub async fn cleanup_expired(tx: &mut PgTransaction<'_>, limit: u32) -> Result<u64, BuildError> {
    let removed = sqlx::query(
        "WITH expired AS MATERIALIZED (
             SELECT worker_id, generation FROM dispatch_reservations
             WHERE expires_at <= statement_timestamp()
             ORDER BY expires_at, worker_id LIMIT $1 FOR UPDATE SKIP LOCKED
         )
         DELETE FROM dispatch_reservations r USING expired e
         WHERE r.worker_id = e.worker_id AND r.generation = e.generation",
    )
    .bind(i64::from(limit))
    .execute(&mut **tx)
    .await?;
    Ok(removed.rows_affected())
}
