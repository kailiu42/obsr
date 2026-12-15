//! Frozen service inputs and durable results. Mutations join the caller's
//! read-committed transaction; roll it back on any error. Lock order is
//! project, package, run, task. Never perform network I/O while holding them.

mod settlement;
mod state;

pub use settlement::{Failure, Outcome, Receipt, finish, reap_expired};
pub use state::RunState;

use obsr_config::sections::SourceServiceLimits;
use obsr_model::events::{EventPayload, SourceServiceChangedV1};
use obsr_model::service::{ServiceMark, ServicePlan, ServiceRunId, ServiceSelection};
use obsr_model::types::{Login, Md5, NameError, PackageName, ProjectName, Rev, Sha256, SrcMd5};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgTransaction};
use time::OffsetDateTime;

use super::revisions::SourceError;
use crate::events::{self, NewEvent};
use crate::lease::Attempt;
use crate::tasks;
use crate::transitions::StateMachine;

/// Claim and renew via `PgTaskQueue`; acknowledge only through [`finish`].
pub const QUEUE: &str = tasks::SOURCE_SERVICE_QUEUE;

/// Project definition selected during inheritance resolution, in execution order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectVersion {
    pub project_id: i64,
    pub rev: Rev,
}

/// Validated effective plan for a committed package revision, before filtering modes.
#[derive(Clone, Copy)]
pub struct NewRun<'a> {
    pub package_id: i64,
    pub revision_id: i64,
    pub mark: &'a ServiceMark,
    pub plan: &'a ServicePlan,
    pub projects: &'a [ProjectVersion],
    pub actor: &'a Login,
}

/// Audit snapshot. Only active states depend on the queue row. On success the
/// result tree key is `mark`, even when a newer revision has already landed.
#[derive(PartialEq, Eq)]
#[non_exhaustive]
pub struct ServiceRun {
    pub id: ServiceRunId,
    pub package_id: i64,
    pub revision_id: i64,
    pub rev: Rev,
    pub srcmd5: SrcMd5,
    pub mark: ServiceMark,
    pub plan: ServicePlan,
    pub projects: Vec<ProjectVersion>,
    pub plan_digest: Sha256,
    pub actor: Login,
    pub task_id: Option<i64>,
    pub state: RunState,
    pub error: Option<String>,
    pub finished_at: Option<OffsetDateTime>,
}

impl std::fmt::Debug for ServiceRun {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServiceRun")
            .field("id", &self.id)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

/// Revision numbers and marks are scoped to stable package IDs, not reusable names.
#[derive(Debug, Clone, Copy)]
pub enum RunSelector<'a> {
    Id(ServiceRunId),
    Revision(i64, Rev),
    Mark(i64, &'a ServiceMark),
}

/// Errors deliberately exclude parameter values and runner output.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ServiceError {
    #[error("source service target not found or deleted")]
    NotFound,
    #[error("inconsistent service input or receipt")]
    Conflict,
    #[error("service attempt no longer owns the lease")]
    LeaseLost,
    #[error("invalid service record")]
    Invalid,
    #[error("invalid stored name")]
    Name(#[from] NameError),
    #[error(transparent)]
    Source(#[from] SourceError),
    #[error("service queue operation failed")]
    Task(#[from] tasks::TaskError),
    #[error("service database operation failed")]
    Database(#[from] sqlx::Error),
}

fn run_id(id: i64) -> Result<ServiceRunId, ServiceError> {
    ServiceRunId::new(id).map_err(|_| ServiceError::Invalid)
}

fn revision(rev: i64) -> Result<Rev, ServiceError> {
    Ok(Rev::new(rev.try_into().map_err(|_| ServiceError::Invalid)?))
}

/// Read a frozen run, including history after task retention or soft deletion.
/// Callers must authorize access to the original package incarnation.
///
/// # Errors
/// Fails on invalid stored data or a database error.
pub async fn get(
    conn: &mut PgConnection,
    selector: RunSelector<'_>,
) -> Result<Option<ServiceRun>, ServiceError> {
    let (id, package, rev, mark) = match selector {
        RunSelector::Id(id) => (Some(id.get()), None, None, None),
        RunSelector::Revision(package, rev) => (
            None,
            Some(package),
            Some(i64::try_from(rev.get()).map_err(|_| ServiceError::Invalid)?),
            None,
        ),
        RunSelector::Mark(package, mark) => (None, Some(package), None, Some(mark.0.as_str())),
    };
    let row = sqlx::query!(
        r#"SELECT s.id, s.package_id, s.revision_id, r.rev, r.srcmd5, s.mark,
            s.plan, s.project_versions, s.plan_digest, s.actor, s.task_id, s.error, s.finished_at,
            CASE WHEN s.result IS NOT NULL THEN 'succeeded' WHEN s.error IS NOT NULL THEN 'failed'
                 ELSE t.state END AS "state!"
        FROM source_service_runs s JOIN source_revisions r ON r.id=s.revision_id
        LEFT JOIN tasks t ON t.id=s.task_id
        WHERE s.id=$1 OR (s.package_id=$2 AND (s.revision_id=(
            SELECT id FROM source_revisions WHERE package_id=$2 AND rev=$3
        ) OR s.mark=$4))"#,
        id,
        package,
        rev,
        mark
    )
    .fetch_optional(conn)
    .await?;
    row.map(|r| {
        Ok(ServiceRun {
            id: run_id(r.id)?,
            package_id: r.package_id,
            revision_id: r.revision_id,
            rev: revision(r.rev)?,
            srcmd5: SrcMd5::try_from(r.srcmd5)?,
            mark: ServiceMark(Md5::try_from(r.mark)?),
            plan: serde_json::from_value(r.plan).map_err(|_| ServiceError::Invalid)?,
            projects: serde_json::from_value(r.project_versions)
                .map_err(|_| ServiceError::Invalid)?,
            plan_digest: Sha256::try_from(r.plan_digest)?,
            actor: Login::try_from(r.actor)?,
            task_id: r.task_id,
            state: RunState::from_db_str(&r.state).ok_or(ServiceError::Invalid)?,
            error: r.error,
            finished_at: r.finished_at,
        })
    })
    .transpose()
}

/// Identity of a claimed task. Derive `owner` from the authenticated caller,
/// never from the transfer request body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttemptIdentity<'a> {
    pub run_id: ServiceRunId,
    pub task_id: i64,
    pub attempt: Attempt,
    pub owner: &'a str,
}

/// Live storage route and frozen input to match against the requested transfer.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct CheckedAttempt {
    pub project_id: i64,
    pub project: ProjectName,
    pub package_id: i64,
    pub package: PackageName,
    pub src_shard_id: i64,
    pub revision_id: i64,
    pub rev: Rev,
    pub srcmd5: SrcMd5,
    pub mark: ServiceMark,
    pub plan_digest: Sha256,
}

/// Check a transfer against a fresh READ COMMITTED snapshot without renewing
/// the lease. A newer HEAD does not invalidate the run's frozen revision.
///
/// Release the connection before streaming. This is a point-in-time check,
/// not a prerequisite for replaying a receipt: [`finish`] fences independently.
///
/// # Errors
/// Returns [`ServiceError::LeaseLost`] for any unmatched identity, inactive
/// lease or deleted target. Database and decoding errors propagate separately.
pub async fn check_attempt(
    conn: &mut PgConnection,
    identity: AttemptIdentity<'_>,
) -> Result<CheckedAttempt, ServiceError> {
    let row = sqlx::query!(
        "SELECT p.id AS project_id, p.name AS project, p.src_shard_id,
                s.package_id, k.name AS package, s.revision_id, r.rev, r.srcmd5,
                s.mark, s.plan_digest
         FROM source_service_runs s
         JOIN source_revisions r ON r.package_id = s.package_id AND r.id = s.revision_id
         JOIN packages k ON k.id = s.package_id
         JOIN projects p ON p.id = k.project_id
         JOIN tasks t ON t.id = s.task_id
         WHERE s.id = $1 AND s.finished_at IS NULL
           AND k.deleted_at IS NULL AND p.deleted_at IS NULL
           AND t.id = $2 AND t.queue = $3 AND t.kind = $3
           AND t.payload = jsonb_build_object('run_id', s.id)
           AND t.state = 'running' AND t.attempt = $4 AND t.lease_owner = $5
           AND t.lease_expires_at > clock_timestamp()",
        identity.run_id.get(),
        identity.task_id,
        QUEUE,
        identity.attempt.number(),
        identity.owner,
    )
    .fetch_optional(conn)
    .await?
    .ok_or(ServiceError::LeaseLost)?;
    Ok(CheckedAttempt {
        project_id: row.project_id,
        project: ProjectName::try_from(row.project)?,
        package_id: row.package_id,
        package: PackageName::try_from(row.package)?,
        src_shard_id: row.src_shard_id,
        revision_id: row.revision_id,
        rev: revision(row.rev)?,
        srcmd5: SrcMd5::try_from(row.srcmd5)?,
        mark: ServiceMark(Md5::try_from(row.mark)?),
        plan_digest: Sha256::try_from(row.plan_digest)?,
    })
}

struct Target {
    project: String,
    package: String,
    deleted: bool,
}

impl Target {
    async fn lock(conn: &mut PgConnection, package: i64) -> Result<Self, ServiceError> {
        sqlx::query_as!(Self,r#"WITH parent AS MATERIALIZED (
            SELECT p.id,p.name,p.deleted_at FROM projects p JOIN packages k ON k.project_id=p.id
            WHERE k.id=$1 FOR SHARE OF p
        ) SELECT p.name AS "project!", k.name AS package,
            (p.deleted_at IS NOT NULL OR k.deleted_at IS NOT NULL) AS "deleted!"
            FROM parent p JOIN packages k ON k.project_id=p.id WHERE k.id=$1 FOR NO KEY UPDATE OF k"#,package)
            .fetch_optional(conn).await?.ok_or(ServiceError::NotFound)
    }

    async fn notify(
        self,
        conn: &mut PgConnection,
        rev: i64,
        id: ServiceRunId,
        mark: ServiceMark,
    ) -> Result<(), ServiceError> {
        let event = SourceServiceChangedV1::new(
            ProjectName::try_from(self.project)?,
            PackageName::try_from(self.package)?,
            revision(rev)?,
            id,
            mark,
        );
        let payload = serde_json::to_value(event).map_err(|_| ServiceError::Invalid)?;
        events::append(
            conn,
            &NewEvent {
                kind: SourceServiceChangedV1::TYPE,
                version: i16::try_from(SourceServiceChangedV1::VERSION)
                    .map_err(|_| ServiceError::Invalid)?,
                payload: &payload,
            },
        )
        .await?;
        Ok(())
    }
}

/// Enqueue once per revision in the same transaction as its original tree.
/// The producer resolves inheritance and applies deployment policy before calling.
///
/// # Errors
/// Rejects non-live targets, missing `/SERVICE`, invalid project versions,
/// empty or oversized server selections and conflicting repeats.
pub async fn enqueue(
    tx: &mut PgTransaction<'_>,
    input: NewRun<'_>,
) -> Result<ServiceRunId, ServiceError> {
    let max_steps = usize::from(SourceServiceLimits::default().max_steps);
    if !(1..=max_steps).contains(&input.plan.selected(ServiceSelection::Server).count())
        || input.projects.len() > 64
    {
        return Err(ServiceError::Invalid);
    }
    let plan = serde_json::to_value(input.plan).map_err(|_| ServiceError::Invalid)?;
    let projects = serde_json::to_value(input.projects).map_err(|_| ServiceError::Invalid)?;
    let target = Target::lock(tx, input.package_id).await?;
    if target.deleted {
        return Err(ServiceError::NotFound);
    }
    let mark = input.mark.0.as_str();
    let rev = sqlx::query_scalar!(
        "SELECT r.rev FROM source_revisions r JOIN source_tree_entries e
        ON e.package_id=r.package_id AND e.srcmd5=r.srcmd5
        WHERE r.package_id=$1 AND r.id=$2 AND e.name='/SERVICE' AND e.md5=$3",
        input.package_id,
        input.revision_id,
        mark
    )
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(ServiceError::Conflict)?;
    // Serialize on the package before checking both keys, not on a pending task.
    if let Some(row)=sqlx::query!(r#"SELECT id, (revision_id=$2 AND mark=$3 AND plan=$4 AND project_versions=$5 AND actor=$6) AS "same!"
        FROM source_service_runs WHERE package_id=$1 AND (revision_id=$2 OR mark=$3)"#,
        input.package_id,input.revision_id,mark,&plan,&projects,input.actor.as_str()).fetch_optional(&mut **tx).await? {
        return if row.same {run_id(row.id)} else {Err(ServiceError::Conflict)};
    }
    if !input.projects.is_empty() {
        let valid = sqlx::query_scalar!(
            r#"SELECT count(DISTINCT d.project_id)=jsonb_array_length($1) AS "valid!"
          FROM jsonb_to_recordset($1) AS v(project_id bigint, rev bigint)
          JOIN project_service_revisions d USING (project_id,rev) WHERE d.content IS NOT NULL"#,
            &projects
        )
        .fetch_one(&mut **tx)
        .await?;
        if !valid {
            return Err(ServiceError::Invalid);
        }
    }
    let id = run_id(
        sqlx::query_scalar!(
            r#"SELECT nextval(pg_get_serial_sequence('source_service_runs','id')) AS "id!""#
        )
        .fetch_one(&mut **tx)
        .await?,
    )?;
    let task = tasks::enqueue_service(tx, &serde_json::json!({"run_id":id})).await?;
    sqlx::query!("INSERT INTO source_service_runs (id,package_id,revision_id,mark,plan,project_versions,plan_digest,actor,task_id)
       VALUES ($1,$2,$3,$4,$5,$6,encode(sha256(convert_to(jsonb_build_array($5::jsonb,$6::jsonb)::text,'UTF8')),'hex'),$7,$8)",
       id.get(),input.package_id,input.revision_id,mark,&plan,&projects,input.actor.as_str(),task).execute(&mut **tx).await?;
    target.notify(tx, rev, id, input.mark.clone()).await?;
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frozen_revision_does_not_wrap_invalid_database_values() -> Result<(), ServiceError> {
        assert!(matches!(revision(-1), Err(ServiceError::Invalid)));
        assert_eq!(revision(i64::MAX)?.get(), i64::MAX.unsigned_abs());
        Ok(())
    }
}
