use obsr_model::service::{ServiceMark, ServiceRunId};
use obsr_model::types::{Md5, Sha256, SrcMd5};
use sqlx::{Acquire as _, PgPool, PgTransaction};

use super::{QUEUE, RunState, ServiceError, Target, run_id};
use crate::lease::Attempt;
use crate::source::revisions::{PgSources, PseudoEntry, SourceRepository, TreeEntry};
use crate::transitions::StateMachine;

/// Fence supplied by the authenticated runner. `owner` must come from the
/// authenticated identity, not a field controlled by the submitting service.
#[derive(Clone, Copy, Debug)]
pub struct Receipt<'a> {
    pub run_id: ServiceRunId,
    pub mark: &'a ServiceMark,
    pub plan_digest: &'a Sha256,
    pub task_id: i64,
    pub attempt: Attempt,
    pub owner: &'a str,
}

/// Closed set of public failure codes. Never store service stderr or parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Infrastructure,
    InvalidInput,
    Policy,
    Verification,
    Limit,
}

impl Failure {
    fn code(self) -> &'static str {
        match self {
            Self::Infrastructure => "infrastructure",
            Self::InvalidInput => "invalid_input",
            Self::Policy => "policy",
            Self::Verification => "verification",
            Self::Limit => "limit",
        }
    }
}

/// Fully validated local manifest or sanitized failure. Upload before settling.
#[derive(Clone, Copy, Debug)]
pub enum Outcome<'a> {
    Success(&'a [TreeEntry]),
    Failure(Failure),
}

/// A worker may replay its last identical acknowledgement. A reaper may only
/// consume the expired attempt it observed, never an intervening claim.
enum Action<'a> {
    Finish(Receipt<'a>, Outcome<'a>),
    Expire,
}

struct AttemptKey {
    package_id: i64,
    run_id: i64,
    task_id: i64,
    attempt: i32,
}

/// Settle a claimed run and publish its result atomically with the task and outbox.
///
/// # Errors
/// Rejects stale leases, changed receipts and inconsistent manifests. Roll back
/// the caller transaction on error, including any related source writes.
pub async fn finish(
    tx: &mut PgTransaction<'_>,
    receipt: Receipt<'_>,
    outcome: Outcome<'_>,
) -> Result<RunState, ServiceError> {
    let package_id = sqlx::query_scalar!(
        "SELECT package_id FROM source_service_runs WHERE id=$1",
        receipt.run_id.get()
    )
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(ServiceError::NotFound)?;
    let key = AttemptKey {
        package_id,
        run_id: receipt.run_id.get(),
        task_id: receipt.task_id,
        attempt: receipt.attempt.number(),
    };
    // A tree collision can be a domain error, not a SQL error. Roll the CAS
    // back even if the caller handles that error and commits unrelated work.
    let mut savepoint = tx.begin().await?;
    let state = settle(&mut savepoint, key, Action::Finish(receipt, outcome))
        .await?
        .ok_or(ServiceError::LeaseLost)?;
    savepoint.commit().await?;
    Ok(state)
}

/// Periodic recovery for this queue only. Each candidate gets an independent
/// short transaction so a batch never holds locks across package boundaries.
/// Returns the number actually retried or failed, excluding lost races.
///
/// # Errors
/// Returns storage failures. Previously committed candidates remain settled.
pub async fn reap_expired(pool: &PgPool, limit: u32) -> Result<u32, ServiceError> {
    let candidates = sqlx::query_as!(
        AttemptKey,
        "SELECT s.package_id,s.id AS run_id,t.id AS task_id,t.attempt
        FROM tasks t JOIN source_service_runs s ON s.task_id=t.id
        WHERE t.queue=$1 AND t.state='running' AND t.lease_expires_at<=now()
        ORDER BY t.lease_expires_at,t.id LIMIT $2",
        QUEUE,
        i64::from(limit.min(1024))
    )
    .fetch_all(pool)
    .await?;
    let mut count = 0;
    for key in candidates {
        let mut tx = pool.begin().await?;
        if settle(&mut tx, key, Action::Expire).await?.is_some() {
            count += 1;
        }
        tx.commit().await?;
    }
    Ok(count)
}

async fn settle(
    tx: &mut PgTransaction<'_>,
    key: AttemptKey,
    action: Action<'_>,
) -> Result<Option<RunState>, ServiceError> {
    let target = Target::lock(tx, key.package_id).await?;
    let run = sqlx::query!(
        "SELECT s.task_id,s.mark,s.plan_digest,s.receipt,s.finished_at,s.error,r.rev,r.srcmd5
        FROM source_service_runs s JOIN source_revisions r ON r.id=s.revision_id
        WHERE s.id=$1 AND s.package_id=$2 FOR NO KEY UPDATE OF s",
        key.run_id,
        key.package_id
    )
    .fetch_one(&mut **tx)
    .await?;
    let (owner, error, retry, entries) = match action {
        Action::Finish(receipt, outcome) => {
            if target.deleted {
                return Err(ServiceError::NotFound);
            }
            if receipt.mark.0.as_str() != run.mark
                || receipt.plan_digest.as_str() != run.plan_digest
            {
                return Err(ServiceError::Conflict);
            }
            match outcome {
                Outcome::Success(tree) => {
                    if !tree.iter().any(|entry|matches!(entry,TreeEntry::Pseudo{kind:PseudoEntry::LService,md5} if md5.as_str()==run.srcmd5))
                    || tree.iter().any(|entry| matches!(entry, TreeEntry::Pseudo{kind:PseudoEntry::Service,..})) {
                        return Err(ServiceError::Conflict);
                    }
                    (Some(receipt.owner), None, false, Some(tree))
                }
                Outcome::Failure(reason) => (
                    Some(receipt.owner),
                    Some(reason.code()),
                    reason == Failure::Infrastructure,
                    None,
                ),
            }
        }
        Action::Expire if target.deleted => (None, Some("deleted"), false, None),
        Action::Expire => (None, Some("lease_expired"), true, None),
    };
    // The immutable run binds mark and plan. For success, compare the complete
    // manifest against the stored tree as well; the mark is not a content hash.
    let fingerprint = if let Some(owner) = owner {
        Some(sqlx::query_scalar!(r#"SELECT sha256(convert_to(jsonb_build_array($1::bigint,$2::int,$3::text,$4::text)::text,'UTF8')) AS "digest!""#,
            key.task_id,key.attempt,owner,error).fetch_one(&mut **tx).await?)
    } else {
        None
    };
    let replay = fingerprint.is_some() && fingerprint == run.receipt;
    let mark = ServiceMark(Md5::try_from(run.mark)?);
    if run.finished_at.is_some() {
        if !replay {
            return Ok(None);
        }
        if let Some(tree) = entries {
            PgSources
                .put_tree(tx, key.package_id, &SrcMd5::from(mark.0), tree)
                .await?;
        }
        return Ok(Some(if run.error.is_some() {
            RunState::Failed
        } else {
            RunState::Succeeded
        }));
    }
    if run.task_id != Some(key.task_id) {
        return Ok(None);
    }
    let Some(task) = sqlx::query!(
        "SELECT state,max_attempts FROM tasks WHERE id=$1 AND queue=$2 AND attempt=$3 FOR UPDATE",
        key.task_id,
        QUEUE,
        key.attempt
    )
    .fetch_optional(&mut **tx)
    .await?
    else {
        return Ok(None);
    };
    if replay && task.state == RunState::Pending.as_str() {
        return Ok(Some(RunState::Pending));
    }
    let from = RunState::from_db_str(&task.state).ok_or(ServiceError::Invalid)?;
    let next = if error.is_some() {
        RunState::after_failure(retry.then_some(task.max_attempts - key.attempt))
    } else {
        RunState::Succeeded
    };
    if !RunState::allows(from, next) {
        return Ok(None);
    }
    // Separate statement after *all* lock waits. `now()` is the start of the
    // transaction and could still authorize an already expired worker.
    let Some(row)=sqlx::query!("WITH stamp AS MATERIALIZED (SELECT clock_timestamp() AS at)
        UPDATE tasks t SET state=$4, last_error=$5, updated_at=stamp.at,
            finished_at=CASE WHEN $4='pending' THEN NULL ELSE stamp.at END,
            run_at=CASE WHEN $4='pending' THEN stamp.at + make_interval(secs => 5 * power(2,t.attempt-1) * (0.5+random()/2)) ELSE run_at END,
            lease_expires_at=NULL,lease_owner=NULL
        FROM stamp WHERE t.id=$1 AND t.attempt=$2 AND t.state=$3
            AND (($6::text IS NULL AND t.lease_expires_at<=stamp.at)
                OR (t.lease_owner=$6 AND t.lease_expires_at>stamp.at))
        RETURNING t.finished_at",key.task_id,key.attempt,from.as_str(),next.as_str(),error,owner)
        .fetch_optional(&mut **tx).await? else {return Ok(None);};
    if let Some(tree) = entries {
        PgSources
            .put_tree(tx, key.package_id, &SrcMd5::from(mark.0.clone()), tree)
            .await?;
    }
    sqlx::query!("UPDATE source_service_runs SET receipt=$2,finished_at=$3,
        result=CASE WHEN $4 THEN mark END,error=$5 WHERE id=$1 AND task_id=$6 AND finished_at IS NULL RETURNING id",
        key.run_id,fingerprint.as_deref(),row.finished_at,next==RunState::Succeeded,error.filter(|_|next==RunState::Failed),key.task_id)
        .fetch_one(&mut **tx).await?;
    if next != RunState::Pending {
        target
            .notify(tx, run.rev, run_id(key.run_id)?, mark)
            .await?;
    }
    Ok(Some(next))
}
