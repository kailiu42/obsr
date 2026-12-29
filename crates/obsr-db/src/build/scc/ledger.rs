//! Durable logical slots and run transitions. Attempt retries stay in `build_jobs`.

mod effective;
mod frozen;
mod inputs;
mod settlement;

pub(in crate::build) use effective::record_effective_inputs;
pub use effective::{EffectiveInputOutcome, EffectiveInputs, latest_effective_inputs};
pub use frozen::{FrozenMember, frozen_members};
pub use inputs::{
    JobInputs, Suppression, actual_inputs, collect_actual_inputs, create_with_stable_inputs,
    inputs_for_lease, inputs_for_worker_download, record_actual_inputs, record_suppression,
    suppressed,
};
pub use settlement::{
    Completion, CompletionStatus, package_job_visibility, retire_terminal, settle,
};
pub(in crate::build) use settlement::{apply_outcome, audit_late_completion, import_slot};

use obsr_model::events::{EventPayload, SccRunStoppedV1};
use obsr_model::scc::{
    ArtifactRef, EffectivePolicy, Generation, OnLimit, PolicyMode, PolicyRevision, RunState,
    ViewRevision,
};
use obsr_model::types::{JobId, MultibuildName};
use serde_json::Value;
use sqlx::{Acquire, PgConnection, PgTransaction, types::Json};

use super::super::jobs::{NewBuildJob, PgBuildJobs};
use super::super::{SchedulerEpoch, Target};
use super::promotion::{self, PromotionInstall};
use super::{SccError, active_project, lock_target, policy, views};
use crate::events::{self, NewEvent};
use crate::transitions::StateMachine;

/// Optimistic token returned by every run read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunVersion {
    /// Durable component run identity.
    pub id: i64,
    /// Immutable external-input generation.
    pub generation: Generation,
    /// Increments whenever solver inputs or run state change.
    pub revision: i64,
}

/// Persisted solver inputs for one run.
#[derive(Debug, Clone)]
pub struct Run {
    /// Identity and optimistic revision.
    pub version: RunVersion,
    /// Caller-defined component identity.
    pub component: String,
    /// Fingerprint of the concrete graph, not a generation key.
    pub graph_hash: String,
    /// Current one-based wave.
    pub wave: i16,
    /// Durable state.
    pub state: RunState,
    /// Policy revision captured when the generation was allocated.
    pub policy_revision: PolicyRevision,
    /// Last effective policy change, used to reject an away-and-back configuration.
    pub effective_policy_revision: PolicyRevision,
    /// Effective policy captured when the generation was allocated.
    pub policy: EffectivePolicy,
    /// Stable view seen by the last accepted plan for this run.
    pub base_view: Option<ViewRevision>,
    /// Private repository view for subsequent jobs in this run.
    pub candidate_view: Option<ViewRevision>,
    /// Optional structured diagnostic, not the underlying artifact data.
    pub diagnostic: Option<Value>,
}

#[derive(sqlx::FromRow)]
struct RunRow {
    id: i64,
    generation: i64,
    revision: i64,
    component: String,
    graph_hash: String,
    wave: i16,
    state: String,
    policy_revision: i64,
    effective_policy_revision: i64,
    policy: Json<EffectivePolicy>,
    base_view: Option<i64>,
    candidate_view: Option<i64>,
    diagnostic: Option<Value>,
}

impl TryFrom<RunRow> for Run {
    type Error = SccError;

    fn try_from(row: RunRow) -> Result<Self, Self::Error> {
        let state = RunState::from_db_str(&row.state).ok_or(SccError::InvalidInput)?;
        Ok(Self {
            version: RunVersion {
                id: row.id,
                generation: Generation(row.generation),
                revision: row.revision,
            },
            component: row.component,
            graph_hash: row.graph_hash,
            wave: row.wave,
            state,
            policy_revision: PolicyRevision(row.policy_revision),
            effective_policy_revision: PolicyRevision(row.effective_policy_revision),
            policy: row.policy.0,
            base_view: row.base_view.map(ViewRevision),
            candidate_view: row.candidate_view.map(ViewRevision),
            diagnostic: row.diagnostic,
        })
    }
}

/// Recover an active target's runs after a scheduler restart.
///
/// # Errors
///
/// Returns a database or persisted data error.
pub async fn active_runs(
    connection: &mut PgConnection,
    target: &Target,
) -> Result<Vec<Run>, SccError> {
    sqlx::query_as::<_, RunRow>(
        "SELECT r.id, r.generation, r.revision, r.component, r.graph_hash, r.wave, r.state,
                g.policy_revision, g.effective_policy_revision, g.policy, r.base_view,
                r.candidate_view, r.diagnostic
         FROM scc_run r JOIN scc_generation g ON g.id = r.generation
         WHERE r.repository_id = $1 AND r.arch = $2 AND r.state = 'running' ORDER BY r.id",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .fetch_all(connection)
    .await?
    .into_iter()
    .map(Run::try_from)
    .collect()
}

/// Fences runs made obsolete by an effective policy change, including a return to legacy.
///
/// Call when reconciling project policy change events. A delayed replay cannot
/// stop a run on the current policy, and explicit-only edits do not cancel work.
/// Removes obsolete current freezes and releases their held view references,
/// without changing terminal diagnostics or the stable pointer. Returns the
/// number of running runs superseded, not the number of freezes removed.
///
/// # Errors
///
/// Rejects an inactive target, stale scheduler leadership, or a database failure.
pub async fn invalidate_policy(
    tx: &mut PgTransaction<'_>,
    epoch: &SchedulerEpoch,
    target: &Target,
) -> Result<u64, SccError> {
    lock_target(tx, epoch, target).await?;
    let project = active_project(tx, target).await?;
    let current = policy::lock_policy(tx, project).await?;
    frozen::invalidate(tx, target, current.effective_revision).await
}

/// Read the durable state or diagnostic of a specific run within its target.
///
/// # Errors
///
/// Returns a database or persisted data error.
pub async fn read_run(
    connection: &mut PgConnection,
    target: &Target,
    id: i64,
) -> Result<Option<Run>, SccError> {
    sqlx::query_as::<_, RunRow>(
        "SELECT r.id, r.generation, r.revision, r.component, r.graph_hash, r.wave, r.state,
                g.policy_revision, g.effective_policy_revision, g.policy, r.base_view,
                r.candidate_view, r.diagnostic
         FROM scc_run r JOIN scc_generation g ON g.id = r.generation
         WHERE r.repository_id = $1 AND r.arch = $2 AND r.id = $3",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .bind(id)
    .fetch_optional(connection)
    .await?
    .map(Run::try_from)
    .transpose()
}

/// Recovers a run's current concrete membership in deterministic order.
///
/// # Errors
///
/// Returns a database error if the membership cannot be read.
pub async fn run_members(
    connection: &mut PgConnection,
    target: &Target,
    run_id: i64,
) -> Result<Vec<String>, SccError> {
    Ok(sqlx::query_scalar(
        "SELECT member FROM scc_member WHERE run_id = $1 AND repository_id = $2 AND arch = $3
         ORDER BY member",
    )
    .bind(run_id)
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .fetch_all(connection)
    .await?)
}

/// Component topology and candidate to install from a solver plan.
#[derive(Debug, Clone, Copy)]
pub struct Component<'a> {
    /// Nonempty component identity.
    pub key: &'a str,
    /// Fingerprint of its actual graph, including multibuild members.
    pub graph_hash: &'a str,
    /// Concrete members; one member cannot belong to multiple components.
    pub members: &'a [MultibuildName],
    /// Optional new candidate, already durable in storage.
    pub candidate: Option<ViewRevision>,
}

/// Solver's compare-and-swap preconditions.
#[derive(Debug, Clone, Copy)]
pub struct Guard {
    /// Run revision against which the action was decided.
    pub run: RunVersion,
    /// Stable pointer read by the solver.
    pub stable: Option<ViewRevision>,
}

/// External change that may allocate a new budget.
#[derive(Debug, Clone, Copy)]
pub struct Start<'a> {
    /// Stable identities of genuine external changes for this target (not topology hashes).
    pub events: &'a [&'a str],
    /// Policy revision read by the solver.
    pub policy_revision: PolicyRevision,
    /// Stable view read by the solver.
    pub stable: Option<ViewRevision>,
    /// Affected active runs to fence; unrelated components keep running.
    pub replaces: &'a [RunVersion],
    /// Components affected by the unseen external inputs, not by replayed events.
    pub components: &'a [Component<'a>],
}

/// Result of handling an external change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Started {
    /// An external batch allocated a generation and new run tokens.
    New(Generation, Vec<RunVersion>),
    /// Every event was previously recorded. No run state changed.
    Duplicate,
}

/// Deduplicates genuine external work before creating a new generation.
///
/// A new generation starts from the stable view and thaws only the concrete
/// members installed by this accepted event batch.
///
/// # Errors
///
/// Rejects stale scheduler, policy or stable view, invalid topology and database failures.
pub async fn start(
    tx: &mut PgTransaction<'_>,
    epoch: &SchedulerEpoch,
    target: &Target,
    plan: Start<'_>,
) -> Result<Started, SccError> {
    let mut tx = tx.begin().await?;
    lock_target(&mut tx, epoch, target).await?;
    if plan.events.is_empty() || plan.events.iter().any(|key| key.is_empty()) {
        return Err(SccError::InvalidInput);
    }
    let unseen: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT input.key FROM unnest($3::text[]) AS input(key)
         WHERE NOT EXISTS (SELECT 1 FROM scc_external_event x
             WHERE x.repository_id = $1 AND x.arch = $2 AND x.event_key = input.key)",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .bind(plan.events)
    .fetch_all(&mut *tx)
    .await?;
    if unseen.is_empty() {
        tx.commit().await?;
        return Ok(Started::Duplicate);
    }
    check_stable(&mut tx, target, plan.stable).await?;
    let project = active_project(&mut tx, target).await?;
    let policy = policy::lock_policy(&mut tx, project).await?;
    if policy.revision != plan.policy_revision {
        return Err(SccError::Conflict);
    }
    if policy.effective.mode == PolicyMode::Legacy
        || plan
            .components
            .iter()
            .any(|component| component.candidate.is_some())
    {
        return Err(SccError::InvalidInput);
    }
    let generation = Generation(
        sqlx::query_scalar(
            "INSERT INTO scc_generation (repository_id, arch, policy_revision,
                 effective_policy_revision, policy, wave_limit)
             VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
        )
        .bind(target.repository_id)
        .bind(target.arch.as_str())
        .bind(policy.revision.0)
        .bind(policy.effective_revision.0)
        .bind(Json(&policy.effective))
        .bind(i16::from(policy.effective.max_waves.get()))
        .fetch_one(&mut *tx)
        .await?,
    );
    sqlx::query(
        "INSERT INTO scc_external_event (repository_id, arch, event_key, generation)
         SELECT $1, $2, unnest($3::text[]), $4",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .bind(&unseen)
    .bind(generation.0)
    .execute(&mut *tx)
    .await?;
    for version in plan.replaces {
        let run = checked_run(&mut tx, target, *version).await?;
        finish_row(&mut tx, &run, RunState::Superseded, None).await?;
    }
    let runs = install(
        &mut tx,
        target,
        generation,
        1,
        plan.stable,
        plan.components,
        &[],
    )
    .await?;
    frozen::thaw_generation(&mut tx, target, generation).await?;
    tx.commit().await?;
    Ok(Started::New(generation, runs))
}

/// Reassigns topology without allocating new slots or forgetting an existing member.
///
/// Split and merge only runs in the same generation. The caller prepares each
/// successor's private overlay; receipts authorize only their original concrete
/// member in the successor that owns that overlay. Use `Stop::GraphChanged`
/// when topology cannot safely be attributed to the generation.
///
/// # Errors
///
/// Rejects stale revision or view, frozen/lost/duplicate members and invalid candidates.
pub async fn reconcile(
    tx: &mut PgTransaction<'_>,
    epoch: &SchedulerEpoch,
    target: &Target,
    stable: Option<ViewRevision>,
    replaced: &[RunVersion],
    components: &[Component<'_>],
) -> Result<Vec<RunVersion>, SccError> {
    let mut tx = tx.begin().await?;
    lock_target(&mut tx, epoch, target).await?;
    check_stable(&mut tx, target, stable).await?;
    let generation = replaced.first().ok_or(SccError::InvalidInput)?.generation;
    let mut wave = 1;
    let owners: Vec<_> = replaced.iter().map(|run| run.id).collect();
    let has_candidate = components
        .iter()
        .any(|component| component.candidate.is_some());
    for version in replaced {
        let run = checked_run(&mut tx, target, *version).await?;
        if run.version.generation != generation {
            return Err(SccError::InvalidInput);
        }
        if run.policy.mode != PolicyMode::Bounded && has_candidate {
            return Err(SccError::InvalidInput);
        }
        check_policy(&mut tx, target, &run).await?;
        wave = wave.max(run.wave);
        finish_row(&mut tx, &run, RunState::Superseded, None).await?;
    }
    let mut new_members: Vec<_> = components
        .iter()
        .flat_map(|component| component.members.iter().map(MultibuildName::as_str))
        .collect();
    new_members.sort_unstable();
    frozen::reject_reconcile(&mut tx, target, generation, &new_members).await?;
    let old_members: Vec<(String, i64)> = sqlx::query_as(
        "DELETE FROM scc_member
         WHERE repository_id = $1 AND arch = $2 AND generation = $3 AND run_id = ANY($4)
         RETURNING member, run_id",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .bind(generation.0)
    .bind(&owners)
    .fetch_all(&mut *tx)
    .await?;
    if old_members
        .iter()
        .any(|(member, _)| new_members.binary_search(&member.as_str()).is_err())
    {
        return Err(SccError::InvalidInput);
    }
    let runs = install(
        &mut tx, target, generation, wave, stable, components, &owners,
    )
    .await?;
    promotion::carry_members(&mut tx, target, generation, &old_members).await?;
    tx.commit().await?;
    Ok(runs)
}

async fn install(
    tx: &mut PgConnection,
    target: &Target,
    generation: Generation,
    wave: i16,
    stable: Option<ViewRevision>,
    components: &[Component<'_>],
    reassigned: &[i64],
) -> Result<Vec<RunVersion>, SccError> {
    if components.is_empty() {
        return Err(SccError::InvalidInput);
    }
    let mut runs = Vec::with_capacity(components.len());
    for component in components {
        if component.key.is_empty()
            || component.graph_hash.is_empty()
            || component.members.is_empty()
        {
            return Err(SccError::InvalidInput);
        }
        if let Some(candidate) = component.candidate {
            views::ensure_candidate(tx, target, stable, candidate).await?;
        }
        let names: Vec<_> = component
            .members
            .iter()
            .map(MultibuildName::as_str)
            .collect();
        let overlaps: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT FROM scc_member m JOIN scc_run r ON r.id = m.run_id
                 WHERE m.repository_id = $1 AND m.arch = $2 AND m.member = ANY($3)
                 AND r.state = 'running')",
        )
        .bind(target.repository_id)
        .bind(target.arch.as_str())
        .bind(&names)
        .fetch_one(&mut *tx)
        .await?;
        if overlaps {
            return Err(SccError::Conflict);
        }
        let id = sqlx::query_scalar(
            "INSERT INTO scc_run (repository_id, arch, generation, component, graph_hash,
                 wave, base_view, candidate_view) VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id",
        )
        .bind(target.repository_id)
        .bind(target.arch.as_str())
        .bind(generation.0)
        .bind(component.key)
        .bind(component.graph_hash)
        .bind(wave)
        .bind(stable.map(|view| view.0))
        .bind(component.candidate.map(|view| view.0))
        .fetch_one(&mut *tx)
        .await
        .map_err(write_error)?;
        sqlx::query(
            "INSERT INTO scc_member (repository_id, arch, generation, member, run_id)
             SELECT $1, $2, $3, unnest($4::text[]), $5",
        )
        .bind(target.repository_id)
        .bind(target.arch.as_str())
        .bind(generation.0)
        .bind(&names)
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(write_error)?;
        let version = RunVersion {
            id,
            generation,
            revision: 0,
        };
        if let Some(candidate) = component.candidate {
            attach_candidate(tx, target, version, candidate, reassigned).await?;
        }
        runs.push(version);
    }
    Ok(runs)
}

/// A proposed logical job with its real immutable input snapshot.
#[derive(Debug, Clone, Copy)]
pub struct Dispatch<'a> {
    /// The existing package job contract.
    pub job: NewBuildJob<'a>,
    /// Stable source package ID selected by source resolution.
    pub producer_id: i64,
    /// Exact consumption snapshot, not the comparison vector.
    pub actual: &'a ArtifactRef,
    /// View used for this target, if one exists.
    pub input_view: Option<ViewRevision>,
}

/// Outcome of an idempotent logical dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dispatched {
    /// Created the job and its unique slot together.
    New(JobId, RunVersion),
    /// This member and wave were already charged; reuse the existing job identity.
    Existing(JobId),
}

/// Creates one logical job in a bounded run and reserves its slot atomically.
///
/// # Errors
///
/// Rejects stale inputs, non-members, observe mode and job/database failures.
pub async fn dispatch(
    tx: &mut PgTransaction<'_>,
    epoch: &SchedulerEpoch,
    guard: Guard,
    dispatch: Dispatch<'_>,
) -> Result<Dispatched, SccError> {
    let target = dispatch.job.target;
    let mut tx = tx.begin().await?;
    lock_target(&mut tx, epoch, target).await?;
    let run = checked_run(&mut tx, target, guard.run).await?;
    check_stable(&mut tx, target, guard.stable).await?;
    check_policy(&mut tx, target, &run).await?;
    if run.policy.mode != PolicyMode::Bounded
        || dispatch.input_view != run.candidate_view.or(guard.stable)
    {
        return Err(SccError::InvalidInput);
    }
    if run.candidate_view.is_some() && run.base_view != guard.stable {
        return Err(SccError::Conflict);
    }
    let member = dispatch.job.package_name.as_str();
    let Some((existing,)) = sqlx::query_as::<_, (Option<i64>,)>(
        "SELECT s.job_id FROM scc_member m
         LEFT JOIN scc_slot s ON (s.repository_id, s.arch, s.generation, s.member, s.wave)
           = (m.repository_id, m.arch, m.generation, m.member, $3)
         WHERE m.run_id = $1 AND m.member = $2",
    )
    .bind(run.version.id)
    .bind(member)
    .bind(run.wave)
    .fetch_optional(&mut *tx)
    .await?
    else {
        return Err(SccError::InvalidInput);
    };
    if let Some(id) = existing {
        tx.commit().await?;
        return Ok(Dispatched::Existing(JobId::new(id)));
    }
    let job = PgBuildJobs
        .create_with_producer(&mut tx, epoch, dispatch.job, dispatch.producer_id)
        .await?;
    record_actual_inputs(&mut tx, job, dispatch.actual).await?;
    sqlx::query(
        "WITH bounded AS (
             UPDATE build_jobs SET scc_generation = $3 WHERE id = $6 RETURNING id
         )
         INSERT INTO scc_slot (repository_id, arch, generation, member, wave, job_id, input_view)
         SELECT $1, $2, $3, $4, $5, id, $7 FROM bounded",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .bind(run.version.generation.0)
    .bind(member)
    .bind(run.wave)
    .bind(job.get())
    .bind(dispatch.input_view.map(|view| view.0))
    .execute(&mut *tx)
    .await?;
    let version = bump(&mut tx, run.version).await?;
    tx.commit().await?;
    Ok(Dispatched::New(job, version))
}

/// One logical job charged to a generation's wave budget.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct SpentSlot {
    /// Concrete multibuild member.
    pub member: String,
    /// One-based wave of the original dispatch.
    pub wave: i16,
    /// Original job identity even after ordinary job retention.
    pub job_id: i64,
    /// Logical outcome, absent while the job is still in flight.
    pub outcome: Option<String>,
}

/// Reads durable members and spent waves independently of physical attempts.
///
/// # Errors
///
/// Returns a database error if the ledger cannot be loaded.
pub async fn spent_slots(
    connection: &mut PgConnection,
    target: &Target,
    generation: Generation,
) -> Result<Vec<SpentSlot>, SccError> {
    Ok(sqlx::query_as(
        "SELECT member, wave, job_id, outcome FROM scc_slot
         WHERE repository_id = $1 AND arch = $2 AND generation = $3 ORDER BY member, wave",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .bind(generation.0)
    .fetch_all(connection)
    .await?)
}

/// Advances one bounded wave after settlement and a fresh solver decision.
///
/// # Errors
///
/// Rejects stale state, exhausted budgets, and pending or failed jobs.
pub async fn advance(
    tx: &mut PgTransaction<'_>,
    epoch: &SchedulerEpoch,
    target: &Target,
    guard: Guard,
) -> Result<RunVersion, SccError> {
    lock_target(tx, epoch, target).await?;
    let run = guarded_run(tx, target, guard).await?;
    if run.policy.mode != PolicyMode::Bounded
        || run.wave >= i16::from(run.policy.max_waves.get())
        || unsettled_or_failed(tx, run.version.id).await?
        || !completed_in_wave(tx, run.version.id, run.wave).await?
    {
        return Err(SccError::InvalidInput);
    }
    let revision = sqlx::query_scalar(
        "UPDATE scc_run SET wave = wave + 1, revision = revision + 1
         WHERE id = $1 RETURNING revision",
    )
    .bind(run.version.id)
    .fetch_one(&mut **tx)
    .await?;
    Ok(RunVersion {
        revision,
        ..run.version
    })
}

/// Terminal decision which never exposes the candidate externally.
#[derive(Debug, Clone, Copy)]
pub enum Stop {
    /// Select `held` or `discarded` from the persisted policy.
    Limit,
    /// Cannot safely attribute the current graph to this generation.
    GraphChanged,
    /// A job failed or no viable retry remains.
    Failed,
}

/// Freezes a generation's component, releasing private references unless held.
///
/// # Errors
///
/// Rejects stale state, premature exhaustion or database failures.
pub async fn stop(
    tx: &mut PgTransaction<'_>,
    epoch: &SchedulerEpoch,
    target: &Target,
    guard: Guard,
    stop: Stop,
    diagnostic: &Value,
) -> Result<RunState, SccError> {
    let mut tx = tx.begin().await?;
    lock_target(&mut tx, epoch, target).await?;
    let run = guarded_run(&mut tx, target, guard).await?;
    let state = match stop {
        Stop::GraphChanged => RunState::GraphChanged,
        Stop::Failed => RunState::Failed,
        Stop::Limit => {
            if run.policy.mode != PolicyMode::Bounded
                || run.wave != i16::from(run.policy.max_waves.get())
                || unsettled_or_failed(&mut tx, run.version.id).await?
            {
                return Err(SccError::InvalidInput);
            }
            match run.policy.on_limit {
                OnLimit::Held => RunState::Held,
                OnLimit::Discard => RunState::Discarded,
            }
        }
    };
    finish_row(&mut tx, &run, state, Some(diagnostic)).await?;
    frozen::record(&mut tx, &run, state, diagnostic).await?;
    if matches!(state, RunState::Held | RunState::Discarded) {
        let payload = serde_json::to_value(SccRunStoppedV1::new(
            target.repository_id,
            target.arch.clone(),
            run.version.generation,
            run.version.id,
            run.wave,
            state,
        ))?;
        events::append(
            &mut tx,
            &NewEvent {
                kind: SccRunStoppedV1::TYPE,
                version: i16::try_from(SccRunStoppedV1::VERSION)
                    .map_err(|_| SccError::InvalidInput)?,
                payload: &payload,
            },
        )
        .await?;
    }
    tx.commit().await?;
    Ok(state)
}

/// Records the end of an observe-only run without changing repository visibility.
///
/// # Errors
///
/// Rejects stale solver decisions or a run not in observe mode.
pub async fn finish_observation(
    tx: &mut PgTransaction<'_>,
    epoch: &SchedulerEpoch,
    target: &Target,
    guard: Guard,
    diagnostic: &Value,
) -> Result<(), SccError> {
    lock_target(tx, epoch, target).await?;
    let run = guarded_run(tx, target, guard).await?;
    if run.policy.mode != PolicyMode::Observe {
        return Err(SccError::InvalidInput);
    }
    finish_row(tx, &run, RunState::Observed, Some(diagnostic)).await
}

/// Completes a fixed point and CAS-publishes its view in the same transaction.
///
/// After a pointer conflict, solve and merge against the new stable manifest.
/// Attach the new merged candidate with [`reconcile`] before retrying.
/// Supply every member's latest private artifact-producing attempt in `installs`,
/// even when its replacement index is empty. For unchanged or never-built
/// members without a receipt, supply no entry. The caller must hold the target
/// writer lock while installing the indexes and updating success metadata in
/// this transaction. On any error, roll back the outer transaction as well.
/// `repository_finished` is supplied only when the ordinary repository-completion
/// criteria also hold. Observe runs never call this interface.
///
/// # Errors
///
/// Rejects stale runs or views, pending, failed or unproven jobs, mismatched
/// installation rows and database failures.
pub async fn promote(
    tx: &mut PgTransaction<'_>,
    epoch: &SchedulerEpoch,
    target: &Target,
    guard: Guard,
    merged: ViewRevision,
    installs: &[PromotionInstall<'_>],
    repository_finished: Option<NewEvent<'_>>,
) -> Result<(), SccError> {
    let mut tx = tx.begin().await?;
    lock_target(&mut tx, epoch, target).await?;
    let run = guarded_run(&mut tx, target, guard).await?;
    if run.policy.mode != PolicyMode::Bounded
        || run.candidate_view != Some(merged)
        || run.base_view != guard.stable
        || unsettled_or_failed(&mut tx, run.version.id).await?
    {
        return Err(SccError::InvalidInput);
    }
    promotion::verify_installs(&mut tx, target, run.version, installs).await?;
    views::promote_locked(&mut tx, target, guard.stable, merged).await?;
    finish_row(&mut tx, &run, RunState::Stable, None).await?;
    if let Some(event) = repository_finished {
        events::append(&mut tx, &event).await?;
    }
    tx.commit().await?;
    Ok(())
}

async fn checked_run(
    connection: &mut PgConnection,
    target: &Target,
    expected: RunVersion,
) -> Result<Run, SccError> {
    let run = read_run(connection, target, expected.id)
        .await?
        .filter(|run| run.state == RunState::Running)
        .ok_or(SccError::Stale)?;
    if run.version != expected {
        return Err(SccError::Conflict);
    }
    Ok(run)
}

async fn guarded_run(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    guard: Guard,
) -> Result<Run, SccError> {
    let run = checked_run(tx, target, guard.run).await?;
    check_stable(tx, target, guard.stable).await?;
    check_policy(tx, target, &run).await?;
    Ok(run)
}

async fn check_stable(
    connection: &mut PgConnection,
    target: &Target,
    stable: Option<ViewRevision>,
) -> Result<(), SccError> {
    if views::stable_revision(connection, target).await? != stable {
        return Err(SccError::Conflict);
    }
    Ok(())
}

async fn check_policy(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    run: &Run,
) -> Result<(), SccError> {
    let project = active_project(tx, target).await?;
    if policy::lock_policy(tx, project).await?.effective_revision != run.effective_policy_revision {
        return Err(SccError::Stale);
    }
    Ok(())
}

async fn attach_candidate(
    connection: &mut PgConnection,
    target: &Target,
    run: RunVersion,
    candidate: ViewRevision,
    previous_owners: &[i64],
) -> Result<(), SccError> {
    let assigned = sqlx::query(
        "INSERT INTO scc_candidate_owner (repository_id, arch, revision, generation, run_id)
         VALUES ($1,$2,$3,$4,$5)
         ON CONFLICT (repository_id, arch, revision) DO UPDATE SET run_id = EXCLUDED.run_id
         WHERE scc_candidate_owner.generation = EXCLUDED.generation
           AND (scc_candidate_owner.run_id = EXCLUDED.run_id
               OR scc_candidate_owner.run_id = ANY($6))",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .bind(candidate.0)
    .bind(run.generation.0)
    .bind(run.id)
    .bind(previous_owners)
    .execute(connection)
    .await?
    .rows_affected();
    if assigned == 0 {
        return Err(SccError::Conflict);
    }
    Ok(())
}

async fn unsettled_or_failed(connection: &mut PgConnection, run: i64) -> Result<bool, SccError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM scc_member m
         JOIN scc_slot s USING (repository_id, arch, generation, member)
         WHERE m.run_id = $1 AND s.outcome IS DISTINCT FROM 'succeeded')",
    )
    .bind(run)
    .fetch_one(connection)
    .await?)
}

async fn completed_in_wave(
    connection: &mut PgConnection,
    run: i64,
    wave: i16,
) -> Result<bool, SccError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM scc_member m
         JOIN scc_slot s USING (repository_id, arch, generation, member)
         WHERE m.run_id = $1 AND s.wave = $2 AND s.outcome = 'succeeded')",
    )
    .bind(run)
    .bind(wave)
    .fetch_one(connection)
    .await?)
}

async fn bump(connection: &mut PgConnection, version: RunVersion) -> Result<RunVersion, SccError> {
    let revision = sqlx::query_scalar(
        "UPDATE scc_run SET revision = revision + 1 WHERE id = $1 RETURNING revision",
    )
    .bind(version.id)
    .fetch_one(connection)
    .await?;
    Ok(RunVersion {
        revision,
        ..version
    })
}

async fn finish_row(
    connection: &mut PgConnection,
    run: &Run,
    state: RunState,
    diagnostic: Option<&Value>,
) -> Result<(), SccError> {
    if !RunState::allows(run.state, state) {
        return Err(SccError::InvalidInput);
    }
    sqlx::query(
        "UPDATE scc_run SET state = $2, revision = revision + 1, diagnostic = $3,
          finished_at = now(), base_view = CASE WHEN $2 = 'held' THEN base_view END,
          candidate_view = CASE WHEN $2 = 'held' THEN candidate_view END WHERE id = $1",
    )
    .bind(run.version.id)
    .bind(state.as_str())
    .bind(diagnostic)
    .execute(connection)
    .await?;
    Ok(())
}

fn write_error(error: sqlx::Error) -> SccError {
    if error
        .as_database_error()
        .is_some_and(sqlx::error::DatabaseError::is_unique_violation)
    {
        SccError::Conflict
    } else {
        error.into()
    }
}
