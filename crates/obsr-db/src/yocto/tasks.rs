//! Immutable composition contexts and the leased Planner/Fetch queue.

use std::{num::NonZeroU16, time::Duration};

use futures_util::{StreamExt as _, TryStreamExt as _};
use obsr_model::types::Sha256;
use serde::Deserialize as _;
use serde::de::value::{Error as DeserializeError, StrDeserializer};
use serde_json::Value;
use sqlx::{PgConnection, PgTransaction};
use time::OffsetDateTime;

use super::planning::TaskState;
use crate::build::Target;
use crate::wakeup::{self, Topic};

const PLANNER_HINT_PREFIX: &str = "yocto:";

/// Parses a planner dispatch hint into its architecture and repository ID.
#[must_use]
pub fn parse_planner_hint(hint: &str) -> Option<(&str, i64)> {
    let (arch, id) = hint.strip_prefix(PLANNER_HINT_PREFIX)?.split_once(':')?;
    if arch.is_empty() || id.starts_with('+') {
        return None;
    }
    let id = id.parse().ok()?;
    (id > 0).then_some((arch, id))
}

async fn notify_planner(
    tx: &mut PgTransaction<'_>,
    arch: &str,
    repository_id: i64,
) -> Result<(), sqlx::Error> {
    let hint = format!("{PLANNER_HINT_PREFIX}{arch}:{repository_id}");
    wakeup::notify(tx, Topic::Dispatch, &hint).await
}

/// An immutable input snapshot, addressed by its digest within a composition target.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Context {
    /// Database ID used to bind tasks and plans to the snapshot.
    pub id: i64,
    /// Composition target, not a layer repository.
    pub target: Target,
    /// Digest computed by the caller from the fixed inputs.
    pub digest: Sha256,
    /// Fixed inputs, including the configuration, commits, image, and resolved revisions.
    pub inputs: Value,
}

/// Kind of Planner work authorized by a lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskKind {
    /// Resolve moving revisions before planning.
    Resolve,
    /// Produce a graph for a fixed context.
    Plan,
    /// Populate the download cache for a fixed context.
    Fetch,
}

impl TaskKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Resolve => "resolve",
            Self::Plan => "plan",
            Self::Fetch => "fetch",
        }
    }
}

impl TryFrom<String> for TaskKind {
    type Error = TaskError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.as_str() {
            "resolve" => Ok(Self::Resolve),
            "plan" => Ok(Self::Plan),
            "fetch" => Ok(Self::Fetch),
            _ => Err(TaskError::InvalidStoredValue),
        }
    }
}

/// A lease identifies an exact task claim, not just its attempt number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskLease {
    /// Queue row ID.
    pub task_id: i64,
    /// One-based attempt within the task.
    pub attempt: i32,
    /// Monotonically allocated claim ID.
    pub lease_id: i64,
}

/// Work returned to a controller when it acquires a lease.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct LeasedTask {
    /// Fence required by every worker write.
    pub lease: TaskLease,
    /// Operation authorized by the claim.
    pub kind: TaskKind,
    /// Immutable input snapshot.
    pub context_id: i64,
    /// Target from the trusted database row.
    pub target: Target,
    /// Expiration measured using the database clock.
    pub lease_expires_at: OffsetDateTime,
}

/// Durable completion information; full plan graphs are never stored in this queue.
#[derive(Debug, Clone, Copy)]
pub enum Completion<'a> {
    /// Validated resolve or fetch output.
    Succeeded(&'a Value),
    /// Validated plan artifact reference and summary statistics.
    Planned {
        /// Digest of the artifact in cachestore.
        blob_sha256: &'a Sha256,
        /// Summary statistics as a JSON object.
        stats: &'a Value,
    },
    /// Sanitized terminal error; a failed plan can be installed as the current plan.
    Failed(&'a Value),
}

/// Failure to operate the Planner queue or its immutable inputs.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TaskError {
    /// No live composition repository with this architecture exists.
    #[error("configured Yocto composition target not found")]
    TargetNotFound,
    /// The supplied context ID does not exist.
    #[error("Yocto context not found")]
    ContextNotFound,
    /// The digest was already used at this target with different inputs.
    #[error("Yocto context digest already identifies different inputs")]
    ContextConflict,
    /// Context inputs and completion payloads must be objects.
    #[error("Yocto context inputs and task output must be JSON objects")]
    ExpectedObject,
    /// Plan tasks require a planning request; plan completion requires an artifact reference.
    #[error("operation does not apply to this Yocto task kind")]
    InvalidKind,
    /// A different resolve is already pending or running for the target.
    #[error("a Yocto resolve is already in flight for the target")]
    ResolveInFlight,
    /// Lease duration must fit in a positive number of PostgreSQL microseconds.
    #[error("invalid Yocto task lease duration")]
    InvalidDuration,
    /// The exact task claim is no longer running or already expired.
    #[error("Yocto task lease lost")]
    LeaseLost,
    /// An invariant of stored queue or context data was violated.
    #[error("invalid stored Yocto task or context value")]
    InvalidStoredValue,
    /// PostgreSQL rejected the operation.
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

/// Stores fixed inputs once, or returns the existing ID if the inputs match.
///
/// # Errors
///
/// Requires READ COMMITTED. Rejects non-object inputs, an unknown target, a
/// conflicting digest, and database errors.
pub async fn store_context(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    digest: &Sha256,
    inputs: &Value,
) -> Result<i64, TaskError> {
    require_object(inputs)?;
    super::plans::lock_target(tx, target).await?;
    require_live_target(tx, target).await?;
    sqlx::query(
        "INSERT INTO yocto_targets (repository_id, arch) VALUES ($1, $2)
         ON CONFLICT (repository_id, arch) DO NOTHING",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .execute(&mut **tx)
    .await?;
    let inserted = sqlx::query_scalar(
        "INSERT INTO yocto_contexts (repository_id, arch, digest, inputs)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (repository_id, arch, digest) DO NOTHING
         RETURNING id",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .bind(digest.as_str())
    .bind(inputs)
    .fetch_optional(&mut **tx)
    .await?;
    if let Some(id) = inserted {
        return Ok(id);
    }
    sqlx::query_scalar(
        "SELECT id FROM yocto_contexts
         WHERE repository_id = $1 AND arch = $2 AND digest = $3 AND inputs = $4",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .bind(digest.as_str())
    .bind(inputs)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(TaskError::ContextConflict)
}

/// Loads a fixed input snapshot by its database ID.
///
/// # Errors
///
/// Returns an error for database failures or malformed stored values.
pub async fn context(conn: &mut PgConnection, id: i64) -> Result<Option<Context>, TaskError> {
    let row: Option<(i64, String, String, Value)> = sqlx::query_as(
        "SELECT repository_id, arch, digest, inputs FROM yocto_contexts WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(conn)
    .await?;
    row.map(|(repository_id, arch, digest, inputs)| {
        Ok(Context {
            id,
            target: decode_target(repository_id, arch)?,
            digest: digest
                .try_into()
                .map_err(|_| TaskError::InvalidStoredValue)?,
            inputs,
        })
    })
    .transpose()
}

/// Enqueues resolve or fetch work for an immutable context.
///
/// # Errors
///
/// Prefer [`super::planning::reconcile`] for scheduler resolve work. An active
/// resolve for the same context is reused; a different one cannot be queued
/// concurrently. Plan work must use [`super::plans::start_plan`].
/// Rejects a missing context or a target no longer configured for Yocto.
pub async fn enqueue(
    tx: &mut PgTransaction<'_>,
    kind: TaskKind,
    context_id: i64,
    max_attempts: NonZeroU16,
) -> Result<i64, TaskError> {
    if kind == TaskKind::Plan {
        return Err(TaskError::InvalidKind);
    }
    let row: Option<(i64, String)> =
        sqlx::query_as("SELECT repository_id, arch FROM yocto_contexts WHERE id = $1")
            .bind(context_id)
            .fetch_optional(&mut **tx)
            .await?;
    let (repository_id, arch) = row.ok_or(TaskError::ContextNotFound)?;
    let target = decode_target(repository_id, arch)?;
    super::plans::lock_target(tx, &target).await?;
    require_live_target(tx, &target).await?;
    if kind == TaskKind::Resolve
        && let Some((id, existing)) = sqlx::query_as::<_, (i64, i64)>(
            "SELECT id, context_id FROM yocto_tasks
             WHERE repository_id = $1 AND arch = $2 AND kind = 'resolve'
               AND state IN ('pending', 'running')
             ORDER BY id DESC LIMIT 1",
        )
        .bind(target.repository_id)
        .bind(target.arch.as_str())
        .fetch_optional(&mut **tx)
        .await?
    {
        return if existing == context_id {
            Ok(id)
        } else {
            Err(TaskError::ResolveInFlight)
        };
    }
    Ok(sqlx::query_scalar(
        "INSERT INTO yocto_tasks (kind, context_id, repository_id, arch, max_attempts)
         VALUES ($1, $2, $3, $4, $5) RETURNING id",
    )
    .bind(kind.as_str())
    .bind(context_id)
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .bind(i32::from(max_attempts.get()))
    .fetch_one(&mut **tx)
    .await?)
}

/// Claims pending tasks of one kind, skipping rows locked by competing controllers.
///
/// # Errors
///
/// Returns an error for a zero or unrepresentable lease duration or database failure.
pub async fn claim(
    tx: &mut PgTransaction<'_>,
    kind: TaskKind,
    limit: u32,
    duration: Duration,
) -> Result<Vec<LeasedTask>, TaskError> {
    sqlx::query_as::<_, LeaseRow>(
        "WITH ready AS MATERIALIZED (
             SELECT id FROM yocto_tasks
             WHERE kind = $1 AND state = 'pending'
             ORDER BY id LIMIT $2 FOR UPDATE SKIP LOCKED
         ), claimed AS (
             UPDATE yocto_tasks t
             SET state = 'running', attempt = t.attempt + 1,
                 lease_id = nextval('yocto_task_lease_seq'),
                 lease_expires_at = clock_timestamp() + $3::bigint * interval '1 microsecond',
                 updated_at = clock_timestamp()
             FROM ready WHERE t.id = ready.id
             RETURNING t.id, t.attempt, t.lease_id, t.lease_expires_at,
                       t.kind, t.context_id, t.repository_id, t.arch
         )
         SELECT * FROM claimed ORDER BY id",
    )
    .bind(kind.as_str())
    .bind(i64::from(limit))
    .bind(lease_micros(duration)?)
    .fetch(&mut **tx)
    .map(|row| LeasedTask::try_from(row?))
    .try_collect()
    .await
}

/// Locks and verifies the exact live lease before an authorized side write.
///
/// # Errors
///
/// Returns [`TaskError::LeaseLost`] for a stale or expired lease. If other writes
/// precede [`complete`], the caller must roll them back if completion fails.
pub async fn lock_lease(
    tx: &mut PgTransaction<'_>,
    lease: TaskLease,
) -> Result<LeasedTask, TaskError> {
    let row = sqlx::query_as::<_, LeaseRow>(
        "WITH locked AS MATERIALIZED (
             SELECT id, attempt, lease_id, lease_expires_at, kind, context_id, repository_id, arch
             FROM yocto_tasks
             WHERE id = $1 AND attempt = $2 AND lease_id = $3 AND state = 'running'
             FOR UPDATE
         )
         SELECT * FROM locked WHERE lease_expires_at > clock_timestamp()",
    )
    .bind(lease.task_id)
    .bind(lease.attempt)
    .bind(lease.lease_id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(TaskError::LeaseLost)?;
    row.try_into()
}

/// Renews the exact claim using the database clock after locking.
///
/// # Errors
///
/// Rejects expired or superseded claims, invalid durations, and database failures.
pub async fn renew(
    tx: &mut PgTransaction<'_>,
    lease: TaskLease,
    duration: Duration,
) -> Result<OffsetDateTime, TaskError> {
    let micros = lease_micros(duration)?;
    let claim = lock_lease(tx, lease).await?;
    sqlx::query_scalar(
        "UPDATE yocto_tasks
         SET lease_expires_at = clock_timestamp() + $2::bigint * interval '1 microsecond',
             updated_at = clock_timestamp()
         WHERE id = $1 AND lease_expires_at > clock_timestamp()
         RETURNING lease_expires_at",
    )
    .bind(claim.lease.task_id)
    .bind(micros)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(TaskError::LeaseLost)
}

/// Writes a terminal output for the exact live claim and releases its lease.
///
/// Resolve and plan receipts wake the target's scheduler on commit.
///
/// # Errors
///
/// Rejects a stale or expired lease, mismatched task kind, non-object output,
/// or database failure.
pub async fn complete(
    tx: &mut PgTransaction<'_>,
    lease: TaskLease,
    completion: Completion<'_>,
) -> Result<(), TaskError> {
    let claim = lock_lease(tx, lease).await?;
    let artifact;
    let (state, output) = match completion {
        Completion::Planned { blob_sha256, stats } if claim.kind == TaskKind::Plan => {
            require_object(stats)?;
            artifact = serde_json::json!({ "blob_sha256": blob_sha256, "stats": stats });
            ("succeeded", &artifact)
        }
        Completion::Succeeded(output) if claim.kind != TaskKind::Plan => ("succeeded", output),
        Completion::Failed(output) => ("failed", output),
        Completion::Planned { .. } | Completion::Succeeded(_) => {
            return Err(TaskError::InvalidKind);
        }
    };
    require_object(output)?;
    let updated = sqlx::query(
        "UPDATE yocto_tasks
         SET state = $2, output = $3, lease_id = NULL, lease_expires_at = NULL,
             updated_at = clock_timestamp()
         WHERE id = $1 AND lease_expires_at > clock_timestamp()",
    )
    .bind(lease.task_id)
    .bind(state)
    .bind(output)
    .execute(&mut **tx)
    .await?;
    if updated.rows_affected() == 0 {
        return Err(TaskError::LeaseLost);
    }
    if matches!(claim.kind, TaskKind::Resolve | TaskKind::Plan) {
        notify_planner(tx, claim.target.arch.as_str(), claim.target.repository_id).await?;
    }
    Ok(())
}

/// Reads the output of a completed task, including sanitized errors.
///
/// # Errors
///
/// Returns a database error if PostgreSQL cannot read the output.
pub async fn output(conn: &mut PgConnection, task_id: i64) -> Result<Option<Value>, TaskError> {
    Ok(
        sqlx::query_scalar("SELECT output FROM yocto_tasks WHERE id = $1 AND output IS NOT NULL")
            .bind(task_id)
            .fetch_optional(conn)
            .await?,
    )
}

/// Reads the newest fetch for the target and context after an exclusive task ID.
///
/// # Errors
///
/// Returns a database or decoding error if the fetch state could not be read.
pub async fn latest_fetch(
    conn: &mut PgConnection,
    target: &Target,
    context_id: i64,
    after_task_id: i64,
) -> Result<Option<(i64, TaskState)>, TaskError> {
    let row: Option<(i64, String)> = sqlx::query_as(
        "SELECT id, state FROM yocto_tasks
         WHERE repository_id = $1 AND arch = $2 AND context_id = $3 AND kind = 'fetch'
           AND id > $4 ORDER BY id DESC LIMIT 1",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .bind(context_id)
    .bind(after_task_id)
    .fetch_optional(conn)
    .await?;
    row.map(|(id, state)| {
        let state = TaskState::deserialize(StrDeserializer::<DeserializeError>::new(&state))
            .map_err(|_| TaskError::InvalidStoredValue)?;
        Ok((id, state))
    })
    .transpose()
}

/// Reports whether another fetch for the plan's exact context and target
/// succeeded at or after the plan was installed.
///
/// Returns `false` for an unknown plan. This is an unlocked snapshot.
///
/// # Errors
///
/// Returns a database error if PostgreSQL cannot read the plan or fetch tasks.
pub async fn fetch_succeeded_since_plan(
    conn: &mut PgConnection,
    plan_id: i64,
    current_task_id: i64,
) -> Result<bool, TaskError> {
    Ok(sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (
             SELECT 1 FROM yocto_plans p
             JOIN yocto_tasks t
               ON t.repository_id = p.repository_id AND t.arch = p.arch
              AND t.context_id = p.context_id
             WHERE p.id = $1 AND t.kind = 'fetch' AND t.state = 'succeeded'
               AND t.id <> $2 AND t.updated_at >= p.created_at
         )",
    )
    .bind(plan_id)
    .bind(current_task_id)
    .fetch_one(conn)
    .await?)
}

/// Requeues expired claims or cancels exhausted tasks using the database clock.
///
/// Returns the number of claims reaped. A cancelled plan can be replaced by
/// a new task for the same still-unfulfilled request. Cancelled resolve and
/// plan tasks wake their target's scheduler on commit.
///
/// # Errors
///
/// Returns a database error if PostgreSQL cannot recover expired claims or queue a wakeup.
pub async fn reap_expired(tx: &mut PgTransaction<'_>, limit: u32) -> Result<u64, TaskError> {
    let reaped = sqlx::query_as::<_, (Option<i64>, Option<String>, i64)>(
        "WITH expired AS MATERIALIZED (
             SELECT id, attempt, lease_id FROM yocto_tasks
             WHERE state = 'running' AND lease_expires_at <= clock_timestamp()
             ORDER BY lease_expires_at, id LIMIT $1 FOR UPDATE SKIP LOCKED
         ), reaped AS (
             UPDATE yocto_tasks t
             SET state = CASE WHEN t.attempt < t.max_attempts THEN 'pending' ELSE 'cancelled' END,
                 lease_id = NULL, lease_expires_at = NULL, updated_at = clock_timestamp()
             FROM expired e
             WHERE t.id = e.id AND t.attempt = e.attempt AND t.lease_id = e.lease_id
               AND t.lease_expires_at <= clock_timestamp()
             RETURNING t.repository_id, t.arch,
                       t.state = 'cancelled' AND t.kind IN ('resolve', 'plan') AS dispatch
         )
         SELECT CASE WHEN dispatch THEN repository_id END AS notify_repository_id,
                CASE WHEN dispatch THEN arch END AS notify_arch, count(*)
         FROM reaped GROUP BY notify_repository_id, notify_arch",
    )
    .bind(i64::from(limit))
    .fetch_all(&mut **tx)
    .await?;
    let mut count = 0;
    for (repository_id, arch, affected) in reaped {
        count += affected as u64;
        if let (Some(repository_id), Some(arch)) = (repository_id, arch) {
            notify_planner(tx, &arch, repository_id).await?;
        }
    }
    Ok(count)
}

pub(super) async fn require_live_target(
    conn: &mut PgConnection,
    target: &Target,
) -> Result<(), TaskError> {
    let live: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM repository_architectures ra
             JOIN repositories r ON r.id = ra.repository_id
             JOIN projects p ON p.id = r.project_id AND p.deleted_at IS NULL
             JOIN yocto_projects yp ON yp.project_id = p.id AND yp.role = 'composition'
             WHERE ra.repository_id = $1 AND ra.arch = $2
         )",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .fetch_one(conn)
    .await?;
    if !live {
        return Err(TaskError::TargetNotFound);
    }
    Ok(())
}

fn require_object(value: &Value) -> Result<(), TaskError> {
    if !value.is_object() {
        return Err(TaskError::ExpectedObject);
    }
    Ok(())
}

fn lease_micros(duration: Duration) -> Result<i64, TaskError> {
    i64::try_from(duration.as_micros())
        .ok()
        .filter(|&micros| micros > 0)
        .ok_or(TaskError::InvalidDuration)
}

fn decode_target(repository_id: i64, arch: String) -> Result<Target, TaskError> {
    Ok(Target {
        repository_id,
        arch: arch.try_into().map_err(|_| TaskError::InvalidStoredValue)?,
    })
}

#[derive(sqlx::FromRow)]
struct LeaseRow {
    id: i64,
    attempt: i32,
    lease_id: i64,
    lease_expires_at: OffsetDateTime,
    kind: String,
    context_id: i64,
    repository_id: i64,
    arch: String,
}

impl TryFrom<LeaseRow> for LeasedTask {
    type Error = TaskError;

    fn try_from(row: LeaseRow) -> Result<Self, Self::Error> {
        Ok(Self {
            lease: TaskLease {
                task_id: row.id,
                attempt: row.attempt,
                lease_id: row.lease_id,
            },
            kind: row.kind.try_into()?,
            context_id: row.context_id,
            target: decode_target(row.repository_id, row.arch)?,
            lease_expires_at: row.lease_expires_at,
        })
    }
}
