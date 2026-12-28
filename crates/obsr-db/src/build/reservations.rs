//! Dispatch reservations for jobs that must wait for worker capacity.

use obsr_model::types::{Arch, JobId, ResourceVector};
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
    /// Worker pool when the reservation was created.
    pub pool: String,
    /// Architecture of the reserved job, not of the worker host.
    #[sqlx(try_from = "String")]
    pub arch: Arch,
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
    /// Process incarnation advertised by the worker, if available.
    pub worker_incarnation: Option<&'a str>,
    /// Scheduled job to reserve for.
    pub job_id: JobId,
    /// CPU, memory and disk capacity to hold.
    pub reserved: ResourceVector,
    /// Expected start of the reserved build.
    pub starts_at: OffsetDateTime,
    /// Time this reservation expires if the job does not start.
    pub expires_at: OffsetDateTime,
}

/// Inserts a hold if its worker, package job, and pool/job architecture are free.
///
/// Locks the job, then the worker, then conflicting reservations in worker
/// order. Expired conflicts are removed. An ineligible job or worker, an
/// elapsed request, or an active conflict returns `None`.
///
/// Call at most once per transaction, without calling [`renew`] or [`release`]
/// in the same transaction, to preserve lock ordering.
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
    let arch = sqlx::query_scalar::<_, String>(
        "SELECT arch FROM build_jobs WHERE id = $1 AND kind = 'package' AND state = 'scheduled'
         AND cancel_requested_at IS NULL AND attempt < max_attempts
         FOR NO KEY UPDATE",
    )
    .bind(request.job_id.get())
    .fetch_optional(&mut **tx)
    .await?;
    let Some(arch) = arch else {
        return Ok(None);
    };
    let pool = sqlx::query_scalar::<_, String>(
        "WITH worker AS MATERIALIZED (
             SELECT pool, badhost_generation FROM workers
             WHERE worker_id = $1 AND $2 = ANY(build_arches)
                 AND ($3::text IS NULL OR incarnation = $3)
             FOR SHARE
         )
         SELECT worker.pool FROM worker CROSS JOIN build_jobs j
         WHERE j.id = $4 AND (badhost_deadline(j.badhosts, j.badhost_generations, $1,
             worker.badhost_generation) > clock_timestamp()) IS NOT TRUE",
    )
    .bind(request.worker_id)
    .bind(&arch)
    .bind(request.worker_incarnation)
    .bind(request.job_id.get())
    .fetch_optional(&mut **tx)
    .await?;
    let Some(pool) = pool else {
        return Ok(None);
    };
    // Check expiry after acquiring locks: a conflicting hold may have expired
    // while we waited for its row.
    let conflicts = sqlx::query_scalar::<_, String>(
        "SELECT worker_id FROM dispatch_reservations
         WHERE worker_id = $1 OR job_id = $2 OR (pool = $3 AND arch = $4)
         ORDER BY worker_id FOR UPDATE",
    )
    .bind(request.worker_id)
    .bind(request.job_id.get())
    .bind(&pool)
    .bind(&arch)
    .fetch_all(&mut **tx)
    .await?;
    if !conflicts.is_empty() {
        sqlx::query(
            "DELETE FROM dispatch_reservations
             WHERE worker_id = ANY($1) AND expires_at <= statement_timestamp()",
        )
        .bind(&conflicts)
        .execute(&mut **tx)
        .await?;
    }
    Ok(sqlx::query_as::<_, WorkerReservation>(
        "INSERT INTO dispatch_reservations (worker_id, job_id, pool, arch, reserved, starts_at, expires_at)
         SELECT $1, $2, $3, $4, $5, $6, $7 WHERE $7 > clock_timestamp()
         ON CONFLICT DO NOTHING
         RETURNING worker_id, job_id, pool, arch, reserved, starts_at, expires_at, generation",
    )
    .bind(request.worker_id)
    .bind(request.job_id.get())
    .bind(&pool)
    .bind(&arch)
    .bind(Json(&request.reserved))
    .bind(request.starts_at)
    .bind(request.expires_at)
    .fetch_optional(&mut **tx)
    .await?)
}

/// Extends an active hold for a still-scheduled job and returns its new token.
///
/// An expired hold or stale token returns `None`, as does a new expiration that
/// has already elapsed. Use only the returned token for subsequent changes.
///
/// # Errors
///
/// Returns an error for an invalid window or a database failure.
pub async fn renew(
    tx: &mut PgTransaction<'_>,
    reservation: &WorkerReservation,
    starts_at: OffsetDateTime,
    expires_at: OffsetDateTime,
) -> Result<Option<WorkerReservation>, BuildError> {
    if starts_at >= expires_at {
        return Err(BuildError::InvalidInput);
    }
    Ok(sqlx::query_as::<_, WorkerReservation>(
        "UPDATE dispatch_reservations r SET starts_at = $4, expires_at = $5, generation = DEFAULT
         FROM build_jobs j
         WHERE r.worker_id = $1 AND r.job_id = $2 AND r.generation = $3
           AND r.expires_at > clock_timestamp() AND $5 > clock_timestamp()
           AND j.id = r.job_id AND j.kind = 'package' AND j.state = 'scheduled'
           AND j.cancel_requested_at IS NULL
           AND (badhost_deadline(j.badhosts, j.badhost_generations, $1, coalesce(
               (SELECT badhost_generation FROM workers WHERE worker_id = $1), 0))
               > clock_timestamp()) IS NOT TRUE
         RETURNING r.worker_id, r.job_id, r.pool, r.arch, r.reserved,
                   r.starts_at, r.expires_at, r.generation",
    )
    .bind(&reservation.worker_id)
    .bind(reservation.job_id.get())
    .bind(reservation.generation)
    .bind(starts_at)
    .bind(expires_at)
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
        "SELECT worker_id, job_id, pool, arch, reserved, starts_at, expires_at, generation
         FROM dispatch_reservations WHERE expires_at > statement_timestamp() ORDER BY worker_id",
    )
    .fetch_all(conn)
    .await?)
}

/// Reads the worker's unexpired hold, including one that starts in the future.
///
/// # Errors
///
/// Returns a database error if reservation state cannot be read.
pub async fn active_for_worker(
    conn: &mut PgConnection,
    worker_id: &str,
) -> Result<Option<WorkerReservation>, BuildError> {
    Ok(sqlx::query_as::<_, WorkerReservation>(
        "SELECT worker_id, job_id, pool, arch, reserved, starts_at, expires_at, generation
         FROM dispatch_reservations WHERE worker_id = $1 AND expires_at > statement_timestamp()",
    )
    .bind(worker_id)
    .fetch_optional(conn)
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
