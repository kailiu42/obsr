//! Durable scheduler coordination for composition planning. Planner leases stay in [`tasks`].

use std::num::NonZeroU16;

use obsr_model::types::Sha256;
use serde::Deserialize;
use serde_json::Value;
use sqlx::{Acquire, PgConnection, PgTransaction, types::Json};

use super::{
    plans::{self, PlanError, PlanningState},
    tasks::{self, TaskKind},
};
use crate::{
    build::{SchedulerEpoch, Target},
    pool,
};

/// Caller-owned, trusted inputs assembled and validated outside the database transaction.
#[derive(Debug, Clone, Copy)]
pub struct Input<'a> {
    /// Digest of the canonical inputs.
    pub digest: &'a Sha256,
    /// Original input object, not the runner's report.
    pub inputs: &'a Value,
}

/// A resolve receipt's identity, without lease credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[non_exhaustive]
pub struct ResolveAttempt {
    /// Queue row ID.
    pub task_id: i64,
    /// Attempt within the queue row, zero until first claimed.
    pub attempt: i32,
}

/// One scheduler transition after reading the target snapshot.
#[derive(Debug, Clone, Copy)]
pub enum InputAction<'a> {
    /// Record fixed inputs that don't require resolve.
    Fixed(Input<'a>),
    /// Record unresolved inputs, or resume the same inputs without polling again.
    Resolve(Input<'a>),
    /// Poll the registered unresolved inputs after consuming the previous receipt.
    Poll,
    /// Accept a matching successful resolve with the resulting trusted fixed inputs.
    Resolved {
        /// Receipt validated outside the transaction against its original inputs.
        receipt: ResolveAttempt,
        /// Fixed inputs with the verified revisions.
        input: Input<'a>,
    },
    /// Consume a matching failed resolve; do not install a plan from it.
    ResolveFailed(ResolveAttempt),
    /// Retry starting work for the already registered inputs; does not poll.
    ///
    /// Re-evaluate source inputs before resuming when an external request may have
    /// changed them. Register those inputs first if they are different.
    Resume,
}

/// Result of a scheduler reconciliation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reconcile {
    /// Snapshot or resolve receipt is stale. Re-read before choosing more work.
    Stale,
    /// Intent was reconciled, but no new work was started.
    Unchanged,
    /// New resolve task ID.
    ResolveQueued(i64),
    /// New plan task ID.
    PlanStarted(i64),
}

/// Opaque compare-and-set token for a single target read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    target: Target,
    cursor_version: i64,
    state: PlanningState,
    active_resolve_id: Option<i64>,
    latest_plan_task_id: Option<i64>,
}

/// The identity of an immutable input snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[non_exhaustive]
pub struct InputId {
    /// Immutable context ID.
    pub id: i64,
    /// Input digest.
    pub digest: Sha256,
}

/// The last fixed input selected for planning, including pre-cursor tasks.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[non_exhaustive]
pub struct EffectiveInput {
    /// Immutable fixed context identity.
    #[serde(flatten)]
    pub input: InputId,
    /// Request generation that selected this input.
    pub generation: i64,
    /// Settlement watermark at plan start, if this request has started.
    pub settled_at: Option<i64>,
}

/// The original trusted context stored with a queue task.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[non_exhaustive]
pub struct TaskInput {
    /// Immutable context ID.
    pub context_id: i64,
    /// Original input digest.
    pub digest: Sha256,
    /// Original context object.
    pub inputs: Value,
}

/// Durable queue state, without lease state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskState {
    /// Waiting for a claim.
    Pending,
    /// Claimed by a runner.
    Running,
    /// Successful runner receipt.
    Succeeded,
    /// Terminal runner failure.
    Failed,
    /// Retries exhausted or task cancelled.
    Cancelled,
}

/// Resolve work recovered by composition target.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[non_exhaustive]
pub struct ResolveTask {
    /// Queue task and attempt.
    #[serde(flatten)]
    pub receipt: ResolveAttempt,
    /// Trusted input of this task.
    #[serde(flatten)]
    pub input: TaskInput,
    /// Latest queue state.
    pub state: TaskState,
    /// Runner output; validate against `input` before accepting it.
    pub output: Option<Value>,
    /// Terminal receipt time, in whole Unix seconds, for scheduling polls.
    pub completed_unix_seconds: Option<i64>,
}

/// A completed plan's output, before installation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanReceipt {
    /// Artifact digest to fetch and validate.
    Artifact(Sha256),
    /// Sanitized failure object, including the runner's failure classification.
    Failed(Value),
}

/// A completed plan task that can be consumed by the scheduler.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CompletedPlan {
    /// Queue task to ingest or reject.
    pub task_id: i64,
    /// Attempt that wrote the receipt.
    pub attempt: i32,
    /// Original fixed plan context.
    pub input: TaskInput,
    /// Requested generation captured when planning started.
    pub generation: i64,
    /// Settlement watermark captured when planning started.
    pub settled_at: i64,
    /// Terminal status, artifact reference or failure classification.
    pub receipt: PlanReceipt,
}

/// The installed plan, which may represent failure.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[non_exhaustive]
pub struct InstalledPlan {
    /// Installed plan ID.
    pub id: i64,
    /// Plan queue row that produced it.
    pub task_id: i64,
    /// Installed request generation.
    pub generation: i64,
    /// Settlement watermark at plan start.
    pub settled_at: i64,
    /// Digest of the original fixed inputs.
    pub context_digest: Sha256,
    /// Verified artifact, absent for a failed plan.
    pub blob_sha256: Option<Sha256>,
    /// Failure classification, absent for a successful plan.
    pub failure: Option<Value>,
}

/// One statement's consistent view of scheduling inputs and terminal receipts.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Snapshot {
    /// Compare-and-set token for [`reconcile`].
    pub version: Version,
    /// Requested generation, settlement watermark and installed plan pointer.
    pub state: PlanningState,
    /// Latest desired source inputs. Absent on targets not yet registered here.
    pub desired: Option<InputId>,
    /// The last fixed planning input and request watermarks.
    pub effective: Option<EffectiveInput>,
    /// Current installed plan for this target.
    pub current_plan: Option<InstalledPlan>,
    /// Newest terminal plan task not yet superseded by an installed plan.
    pub ready_plan: Option<CompletedPlan>,
    /// Whether the latest plan task is pending or running.
    pub plan_active: bool,
    /// Pending or running resolve, potentially for superseded inputs.
    pub active_resolve: Option<ResolveTask>,
    /// The current unconsumed receipt, or the most recent completed resolve.
    pub completed_resolve: Option<ResolveTask>,
    /// Whether the completed resolve belongs to the latest input round and is unconsumed.
    pub resolve_consumable: bool,
}

/// Reads the durable scheduler state by repository and architecture.
///
/// # Errors
///
/// Returns an error on database failure or malformed stored data.
pub async fn snapshot(
    conn: &mut PgConnection,
    target: &Target,
) -> Result<Option<Snapshot>, PlanError> {
    load(conn, target, true)
        .await?
        .map(|row| row.decode(target))
        .transpose()
}

/// Updates a target's planning intent and starts at most one task.
///
/// Pass the version from [`snapshot`], or `None` if no target row existed.
/// Run I/O and validation before this call. Within the caller's transaction,
/// the function fences the epoch, locks the target and rechecks the snapshot.
/// The caller can project PRPA changes before committing the same transaction.
///
/// # Errors
///
/// Requires READ COMMITTED, a live composition target, its current scheduler
/// epoch, and valid immutable context data.
pub async fn reconcile(
    tx: &mut PgTransaction<'_>,
    epoch: &SchedulerEpoch,
    target: &Target,
    observed: Option<Version>,
    action: InputAction<'_>,
    max_attempts: NonZeroU16,
) -> Result<Reconcile, PlanError> {
    let mut savepoint = tx.begin().await?;
    let result = reconcile_locked(
        &mut savepoint,
        epoch,
        target,
        observed,
        action,
        max_attempts,
    )
    .await;
    pool::finish(savepoint, result).await
}

async fn reconcile_locked(
    tx: &mut PgTransaction<'_>,
    epoch: &SchedulerEpoch,
    target: &Target,
    observed: Option<Version>,
    action: InputAction<'_>,
    max_attempts: NonZeroU16,
) -> Result<Reconcile, PlanError> {
    plans::fence_target(tx, epoch, target).await?;
    plans::lock_target(tx, target).await?;
    tasks::require_live_target(tx, target).await?;
    let row = load(tx, target, false).await?;
    let fresh = match (row.as_ref(), observed) {
        (None, None) => true,
        (Some(row), Some(version)) => {
            &version.target == target
                && version.cursor_version == row.cursor_version()
                && version.state == row.state
                && version.active_resolve_id == row.active_resolve_id
                && version.latest_plan_task_id == row.latest_plan_task_id
        }
        _ => false,
    };
    if !fresh {
        return Ok(Reconcile::Stale);
    }
    let old = row.as_ref().and_then(|row| row.cursor.as_deref());
    let mut cursor = old.copied().unwrap_or_default();
    match action {
        InputAction::Fixed(input) | InputAction::Resolve(input) => {
            let resolve = matches!(action, InputAction::Resolve(_));
            let id = tasks::store_context(tx, target, input.digest, input.inputs).await?;
            if id != cursor.desired_context_id || resolve != cursor.desired_resolve {
                cursor.desired_context_id = id;
                cursor.desired_resolve = resolve;
                cursor.input_round += 1;
                if resolve {
                    plans::request(tx, target).await?;
                }
            }
        }
        InputAction::Resolved { receipt, .. } | InputAction::ResolveFailed(receipt) => {
            if !cursor.accepts(receipt.task_id) {
                return Ok(Reconcile::Stale);
            }
            let state = if matches!(action, InputAction::Resolved { .. }) {
                "succeeded"
            } else {
                "failed"
            };
            if !sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (SELECT 1 FROM yocto_tasks
                 WHERE id = $1 AND kind = 'resolve' AND attempt = $2 AND state = $3)",
            )
            .bind(receipt.task_id)
            .bind(receipt.attempt)
            .bind(state)
            .fetch_one(&mut **tx)
            .await?
            {
                return Ok(Reconcile::Stale);
            }
            cursor.resolve_consumed = true;
        }
        InputAction::Poll | InputAction::Resume => {}
    }
    if cursor.input_round == 0 {
        return Ok(Reconcile::Unchanged);
    }
    let next = match action {
        InputAction::Resolved { input, .. } => {
            let id = tasks::store_context(tx, target, input.digest, input.inputs).await?;
            start_fixed(
                tx,
                epoch,
                target,
                row.as_ref(),
                &mut cursor,
                id,
                max_attempts,
            )
            .await?
        }
        InputAction::ResolveFailed(_) => Reconcile::Unchanged,
        InputAction::Poll if !cursor.desired_resolve => Reconcile::Unchanged,
        _ if !cursor.desired_resolve => {
            let id = cursor.desired_context_id;
            start_fixed(
                tx,
                epoch,
                target,
                row.as_ref(),
                &mut cursor,
                id,
                max_attempts,
            )
            .await?
        }
        _ => {
            let active = row.as_ref().and_then(|r| r.active_resolve_id).is_some();
            let current_round = cursor.resolve_round == Some(cursor.input_round);
            let poll = matches!(action, InputAction::Poll);
            let can_queue = !active
                && (!current_round
                    || if cursor.resolve_consumed {
                        poll
                    } else {
                        resolve_cancelled(tx, cursor.resolve_task_id).await?
                    });
            if can_queue {
                let id = tasks::enqueue(
                    tx,
                    TaskKind::Resolve,
                    cursor.desired_context_id,
                    max_attempts,
                )
                .await?;
                cursor.resolve_task_id = Some(id);
                cursor.resolve_context_id = Some(cursor.desired_context_id);
                cursor.resolve_round = Some(cursor.input_round);
                cursor.resolve_consumed = false;
                Reconcile::ResolveQueued(id)
            } else if current_round
                && cursor.resolve_consumed
                && cursor.effective_round == Some(cursor.input_round)
                && let Some(id) = cursor.effective_context_id
            {
                start_fixed(
                    tx,
                    epoch,
                    target,
                    row.as_ref(),
                    &mut cursor,
                    id,
                    max_attempts,
                )
                .await?
            } else {
                Reconcile::Unchanged
            }
        }
    };
    if old != Some(&cursor) {
        cursor.save(tx, target).await?;
    }
    Ok(next)
}

async fn start_fixed(
    tx: &mut PgTransaction<'_>,
    epoch: &SchedulerEpoch,
    target: &Target,
    row: Option<&SnapshotRow>,
    cursor: &mut Cursor,
    context_id: i64,
    max_attempts: NonZeroU16,
) -> Result<Reconcile, PlanError> {
    let requested = row.map_or(0, |r| r.state.requested_generation);
    let previous = row.and_then(|r| r.effective.as_deref());
    let generation = if requested == 0
        || previous.is_some_and(|p| p.input.id != context_id && p.generation >= requested)
    {
        plans::request(tx, target).await?
    } else {
        requested
    };
    cursor.effective_context_id = Some(context_id);
    cursor.effective_generation = Some(generation);
    cursor.effective_round = Some(cursor.input_round);
    let started =
        plans::start_plan(tx, epoch, target, generation, context_id, max_attempts).await?;
    Ok(started.map_or(Reconcile::Unchanged, Reconcile::PlanStarted))
}

async fn resolve_cancelled(conn: &mut PgConnection, id: Option<i64>) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM yocto_tasks WHERE id = $1 AND state = 'cancelled')",
    )
    .bind(id)
    .fetch_one(conn)
    .await
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize)]
struct Cursor {
    version: i64,
    desired_context_id: i64,
    desired_resolve: bool,
    input_round: i64,
    effective_context_id: Option<i64>,
    effective_generation: Option<i64>,
    effective_round: Option<i64>,
    resolve_task_id: Option<i64>,
    resolve_context_id: Option<i64>,
    resolve_round: Option<i64>,
    resolve_consumed: bool,
}

impl Cursor {
    fn accepts(&self, id: i64) -> bool {
        self.desired_resolve
            && self.resolve_task_id == Some(id)
            && self.resolve_round == Some(self.input_round)
            && !self.resolve_consumed
    }

    async fn save(&self, conn: &mut PgConnection, target: &Target) -> Result<(), sqlx::Error> {
        sqlx::query(
            "INSERT INTO yocto_planning_cursors (
                 repository_id, arch, version, desired_context_id, desired_resolve, input_round,
                 effective_context_id, effective_generation, effective_round,
                 resolve_task_id, resolve_context_id, resolve_round, resolve_consumed
             ) VALUES ($1, $2, 1, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
             ON CONFLICT (repository_id, arch) DO UPDATE
             SET version = yocto_planning_cursors.version + 1,
                 desired_context_id = EXCLUDED.desired_context_id,
                 desired_resolve = EXCLUDED.desired_resolve, input_round = EXCLUDED.input_round,
                 effective_context_id = EXCLUDED.effective_context_id,
                 effective_generation = EXCLUDED.effective_generation,
                 effective_round = EXCLUDED.effective_round,
                 resolve_task_id = EXCLUDED.resolve_task_id,
                 resolve_context_id = EXCLUDED.resolve_context_id,
                 resolve_round = EXCLUDED.resolve_round, resolve_consumed = EXCLUDED.resolve_consumed",
        )
        .bind(target.repository_id)
        .bind(target.arch.as_str())
        .bind(self.desired_context_id)
        .bind(self.desired_resolve)
        .bind(self.input_round)
        .bind(self.effective_context_id)
        .bind(self.effective_generation)
        .bind(self.effective_round)
        .bind(self.resolve_task_id)
        .bind(self.resolve_context_id)
        .bind(self.resolve_round)
        .bind(self.resolve_consumed)
        .execute(conn)
        .await?;
        Ok(())
    }
}

#[derive(sqlx::FromRow)]
struct SnapshotRow {
    #[sqlx(flatten)]
    state: PlanningState,
    cursor: Option<Json<Cursor>>,
    desired: Option<Json<InputId>>,
    effective: Option<Json<EffectiveInput>>,
    current_plan: Option<Json<InstalledPlan>>,
    ready_plan: Option<Json<PlanRow>>,
    plan_active: bool,
    active_resolve_id: Option<i64>,
    latest_plan_task_id: Option<i64>,
    active_resolve: Option<Json<ResolveTask>>,
    completed_resolve: Option<Json<ResolveTask>>,
}

impl SnapshotRow {
    fn cursor_version(&self) -> i64 {
        self.cursor.as_ref().map_or(0, |c| c.version)
    }

    fn decode(self, target: &Target) -> Result<Snapshot, PlanError> {
        let resolve_consumable = self.completed_resolve.as_ref().is_some_and(|task| {
            matches!(task.state, TaskState::Succeeded | TaskState::Failed)
                && self
                    .cursor
                    .as_ref()
                    .is_some_and(|cursor| cursor.accepts(task.receipt.task_id))
        });
        Ok(Snapshot {
            version: Version {
                target: target.clone(),
                cursor_version: self.cursor_version(),
                state: self.state,
                active_resolve_id: self.active_resolve_id,
                latest_plan_task_id: self.latest_plan_task_id,
            },
            state: self.state,
            desired: self.desired.map(|v| v.0),
            effective: self.effective.map(|v| v.0),
            current_plan: self.current_plan.map(|v| v.0),
            ready_plan: self.ready_plan.map(|v| v.0.decode()).transpose()?,
            plan_active: self.plan_active,
            active_resolve: self.active_resolve.map(|v| v.0),
            completed_resolve: self.completed_resolve.map(|v| v.0),
            resolve_consumable,
        })
    }
}

#[derive(Deserialize)]
struct PlanRow {
    task_id: i64,
    attempt: i32,
    generation: i64,
    settled_at: i64,
    #[serde(flatten)]
    input: TaskInput,
    state: TaskState,
    output: Value,
}

impl PlanRow {
    fn decode(self) -> Result<CompletedPlan, PlanError> {
        let receipt = match self.state {
            TaskState::Succeeded => PlanReceipt::Artifact(
                self.output["blob_sha256"]
                    .as_str()
                    .ok_or(PlanError::InvalidStoredValue)?
                    .parse()
                    .map_err(|_| PlanError::InvalidStoredValue)?,
            ),
            TaskState::Failed => PlanReceipt::Failed(self.output),
            _ => return Err(PlanError::InvalidStoredValue),
        };
        Ok(CompletedPlan {
            task_id: self.task_id,
            attempt: self.attempt,
            input: self.input,
            generation: self.generation,
            settled_at: self.settled_at,
            receipt,
        })
    }
}

async fn load(
    conn: &mut PgConnection,
    target: &Target,
    include_receipts: bool,
) -> Result<Option<SnapshotRow>, sqlx::Error> {
    sqlx::query_as(include_str!("planning/snapshot.sql"))
        .bind(target.repository_id)
        .bind(target.arch.as_str())
        .bind(include_receipts)
        .fetch_optional(conn)
        .await
}
