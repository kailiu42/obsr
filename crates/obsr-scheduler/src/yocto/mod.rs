//! Composition planning, wave scheduling, and recovery.

mod context;
mod dispatch;
mod ingest;
mod publication;
pub(crate) mod settle;

use std::collections::BTreeMap;
use std::fmt;
use std::num::NonZeroU16;
use std::time::Duration;

use anyhow::Result;
use obsr_db::build::SchedulerEpoch;
use obsr_db::build::jobs::{BuildJobState, PgBuildJobs, yocto_control_jobs};
use obsr_db::build::prpa_state::{
    PackStatusSnapshot, PackageStatus, PgPrpaState, PrpaStateRepository, PrpaStateUpdate,
};
use obsr_db::build::scheduling::SchedulingTarget;
use obsr_db::yocto::results::YoctoResultState;
use obsr_db::yocto::{
    planning::{self, Input, InputAction, PlanReceipt, Reconcile, Snapshot, TaskState},
    plans::{self, PlanError, PlanIndex},
    projects, results,
};
use obsr_model::scm::CommitSha;
use obsr_model::types::{
    JobId, MultibuildName, PackageCode, ProjectName, Prp, RepoStateCode, Sha256,
};
use obsr_model::yocto::{YoctoResolveOutput, YoctoRole, YoctoSkipReason};
use obsr_storage_client::{ServiceToken, StorageClient, worker::CacheClient};
use obsr_yocto::context::ContextInputs;
use obsr_yocto::impact::History;
use obsr_yocto::plan::{TargetResolution, ValidatedPlan};
use obsr_yocto::result::{Activity, classify};
use obsr_yocto::wave::PreciseLimits;
use serde::Deserialize as _;
use serde_json::{Value, json};
use sqlx::{PgPool, PgTransaction};
use time::OffsetDateTime;

const ATTEMPTS: NonZeroU16 = NonZeroU16::new(3).expect("planner retry budget is nonzero");

/// Trusted image identity and the matching immutable source tree bundled in it.
#[derive(Debug)]
pub struct ExecutorImage {
    /// SHA-256 part of the pinned OCI manifest digest.
    pub digest: Sha256,
    /// Source project that holds the tree bundled in this image.
    pub core_project: ProjectName,
    /// Immutable full-tree snapshot (including `meta`).
    pub core_snapshot_id: i64,
    /// Commit embedded in the executor image.
    pub core_commit: CommitSha,
}

/// Executor pins for the supported BitBake releases.
#[derive(Debug)]
pub struct ExecutorImages {
    /// Executor for Yocto 4.0.
    pub kirkstone: ExecutorImage,
    /// Executor for Yocto 5.0.
    pub scarthgap: ExecutorImage,
}

/// Scheduler-only composition settings.
pub struct YoctoOptions {
    /// Internal plan and attribution object client.
    pub cache: CacheClient,
    /// Service credential for internal reads.
    pub credential: ServiceToken,
    /// Approved image and bundled source pins.
    pub images: ExecutorImages,
    /// Default polling interval; zero disables refresh after the initial resolve.
    pub autorev_interval: Duration,
    /// Optional per-repository polling interval.
    pub autorev_overrides: BTreeMap<Prp, Duration>,
    /// Repositories that opt in to precise waves.
    pub precise_overrides: BTreeMap<Prp, PreciseLimits>,
    /// Maximum automatic batch rounds per dispatch cycle.
    pub max_batch_rounds: u32,
    /// Maximum concurrent download lookups against cachestore.
    pub download_probe_concurrency: usize,
    /// Retry budget for the single fetch task per plan.
    pub fetch_attempts: u32,
}

impl fmt::Debug for YoctoOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("YoctoOptions")
            .field("autorev_interval", &self.autorev_interval)
            .finish_non_exhaustive()
    }
}

pub(crate) enum Check {
    Traditional,
    SourceOnly,
    Composition {
        update: Option<PrpaStateUpdate>,
        next: Recheck,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Recheck {
    Recover,
    PollAfter(Duration),
    Idle,
}

fn recover() -> Check {
    Check::Composition {
        update: None,
        next: Recheck::Recover,
    }
}

pub(crate) async fn check(
    pool: &PgPool,
    storage: &StorageClient,
    options: Option<&YoctoOptions>,
    epoch: &SchedulerEpoch,
    target: &SchedulingTarget,
) -> Result<Check> {
    let mut read = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *read)
        .await?;
    let Some(project) = projects::by_project(&mut read, target.project_id).await? else {
        return Ok(Check::Traditional);
    };
    if project.role != YoctoRole::Composition {
        return Ok(Check::SourceOnly);
    }
    let Some(options) = options else {
        read.rollback().await?;
        return project_failure(pool, epoch, target, "Yocto planning is not configured").await;
    };
    let Some(domain) = project.domain_id else {
        read.rollback().await?;
        return project_failure(pool, epoch, target, "Yocto trust domain is not configured").await;
    };
    // Project events and the normal sweep reload the declared repository paths.
    // Context loading verifies the durable identities of their live referents.
    let input = context::load(&mut read, target, domain, &options.images).await?;
    let observed = planning::snapshot(&mut read, &target.target).await?;
    let busy = observed.is_some() && results::unsettled_job(&mut read, &target.target).await?;
    let now = crate::clock(&mut read).await?;
    read.commit().await?;
    let mut input = match input {
        Ok(input) => input,
        Err(details) => return project_failure(pool, epoch, target, details).await,
    };
    let desired_digest = input.digest()?;
    // Reconcile newer input before considering previous resolve or plan receipts.
    let view = match observed {
        Some(view)
            if view
                .desired
                .as_ref()
                .is_some_and(|desired| desired.digest == desired_digest) =>
        {
            view
        }
        observed => {
            let value = serde_json::to_value(&input)?;
            return reconcile(
                pool,
                epoch,
                target,
                observed,
                InputAction::Resolve(Input {
                    digest: &desired_digest,
                    inputs: &value,
                }),
                None,
                None,
            )
            .await;
        }
    };
    let dispatch = dispatch::Dispatch {
        pool,
        options,
        epoch,
        target,
    };
    if !busy && let Some(ready) = &view.ready_plan {
        // A changed domain must never allow an older-domain result to become visible.
        let old = ContextInputs::deserialize(&ready.input.inputs)
            .map_err(|_| anyhow::anyhow!("invalid immutable Yocto plan context"))?;
        if old.domain_id != domain {
            return reject(
                pool,
                epoch,
                target,
                ready,
                "Yocto plan trust domain changed",
            )
            .await;
        }
        return match &ready.receipt {
            PlanReceipt::Failed(failure) => {
                let state = planner_failure(failure);
                let mut tx = pool.begin().await?;
                plans::ingest(&mut tx, epoch, &target.target, ready.task_id, None).await?;
                publish(tx, epoch, target, Some(state), Recheck::Recover).await
            }
            PlanReceipt::Artifact(blob) => {
                let plan = match ingest::prepare(options, storage, pool, &view, ready).await? {
                    Ok(plan) => plan,
                    Err(details) => return reject(pool, epoch, target, ready, details).await,
                };
                let mut tx = pool.begin().await?;
                if !projects::by_project(&mut tx, target.project_id)
                    .await?
                    .is_some_and(|project| project.domain_id == Some(domain))
                {
                    return Ok(Check::Composition {
                        update: None,
                        next: Recheck::Recover,
                    });
                }
                let installed = install(tx, epoch, target, ready.task_id, blob, &plan).await?;
                let mut conn = pool.acquire().await?;
                let latest = planning::snapshot(&mut conn, &target.target).await?;
                drop(conn);
                let Some(latest) = latest.filter(|latest| {
                    latest
                        .current_plan
                        .as_ref()
                        .is_some_and(|current| current.task_id == ready.task_id)
                }) else {
                    return Ok(installed);
                };
                let dispatched = dispatch
                    .run(
                        &latest,
                        old,
                        &plan,
                        Recheck::Recover,
                        dispatch::probe_downloads,
                    )
                    .await?;
                match dispatched {
                    Check::Composition { update: None, .. } => Ok(installed),
                    _ => Ok(dispatched),
                }
            }
        };
    }

    if !busy
        && view.resolve_consumable
        && let Some(receipt) = &view.completed_resolve
        && receipt.input.digest == desired_digest
    {
        let id = receipt.receipt;
        if receipt.state == TaskState::Failed {
            let state = receipt
                .output
                .as_ref()
                .map_or_else(|| broken("Yocto resolve failed"), planner_failure);
            return reconcile(
                pool,
                epoch,
                target,
                Some(view),
                InputAction::ResolveFailed(id),
                Some(state),
                None,
            )
            .await;
        }
        let Some(resolved) = receipt.output.as_ref().and_then(resolve_output) else {
            return project_failure(pool, epoch, target, "Invalid Yocto resolve output").await;
        };
        input.revisions = resolved.revisions;
        let digest = input.digest()?;
        let value = serde_json::to_value(&input)?;
        return reconcile(
            pool,
            epoch,
            target,
            Some(view),
            InputAction::Resolved {
                receipt: id,
                input: Input {
                    digest: &digest,
                    inputs: &value,
                },
            },
            None,
            None,
        )
        .await;
    }

    let interval = options
        .autorev_overrides
        .get(&Prp::new(target.project.clone(), target.repository.clone()))
        .copied()
        .unwrap_or(options.autorev_interval);
    let remaining = view
        .completed_resolve
        .as_ref()
        .filter(|receipt| {
            !interval.is_zero()
                && receipt.input.digest == desired_digest
                && (receipt.state == TaskState::Failed
                    || receipt
                        .output
                        .as_ref()
                        .and_then(resolve_output)
                        .is_some_and(|resolved| !resolved.revisions.is_empty()))
        })
        .and_then(|receipt| receipt.completed_unix_seconds)
        .map(|completed| poll_remaining(completed, now, interval));
    let (action, future_poll) = match remaining {
        Some(remaining) if remaining.is_zero() => (InputAction::Poll, None),
        remaining => (InputAction::Resume, remaining),
    };
    if busy {
        // A new unresolved context can still queue resolve above. Periodic
        // AUTOREV refresh can also queue resolve, but consuming it (or resuming
        // fixed inputs) might start a plan before the running wave settles.
        if matches!(action, InputAction::Poll)
            && view.active_resolve.is_none()
            && !view.resolve_consumable
        {
            return reconcile(pool, epoch, target, Some(view), action, None, None).await;
        }
        return project_active_job(pool, epoch, target).await;
    }
    if matches!(action, InputAction::Resume)
        && let Some(dispatched) = dispatch
            .resume(
                storage,
                &view,
                domain,
                future_poll.map_or(Recheck::Idle, Recheck::PollAfter),
            )
            .await?
    {
        return Ok(dispatched);
    }
    reconcile(pool, epoch, target, Some(view), action, None, future_poll).await
}

async fn project_active_job(
    pool: &PgPool,
    epoch: &SchedulerEpoch,
    target: &SchedulingTarget,
) -> Result<Check> {
    let mut tx = pool.begin().await?;
    let Some(mut state) = PgPrpaState
        .load(&mut tx, &target.target)
        .await?
        .map(|row| row.content)
    else {
        return Ok(recover());
    };
    let lastcheck = state.lastcheck.as_ref();
    let wave_jobs = lastcheck.and_then(|value| value["yocto_job_ids"].as_array());
    let batch_job = lastcheck.and_then(|value| value["yocto_job_id"].as_i64());
    let jobs = if wave_jobs.is_some() || batch_job.is_some() {
        let mut jobs = Vec::new();
        for id in wave_jobs
            .into_iter()
            .flatten()
            .filter_map(Value::as_i64)
            .chain(batch_job)
        {
            if let Some(job) = PgBuildJobs.yocto_job(&mut tx, JobId::new(id)).await? {
                jobs.push((job.job.id, job.state));
            }
        }
        jobs
    } else {
        yocto_control_jobs(&mut tx, &target.target, None, i64::MAX)
            .await?
            .into_iter()
            .map(|job| (job.job.id, job.state))
            .collect::<Vec<_>>()
    };
    let mut changed = false;
    for (job, job_state) in jobs {
        let code = match job_state {
            BuildJobState::Scheduled | BuildJobState::Dispatched => PackageCode::Scheduled,
            BuildJobState::Building => PackageCode::Building,
            BuildJobState::Signing | BuildJobState::Finished => PackageCode::Finished,
            _ => continue,
        };
        for unit in results::job_units(&mut tx, job).await? {
            if let Some(status) = state.packstatus.packages.get_mut(&unit.unit)
                && (status.code != code || status.details.is_some())
            {
                status.code = code.clone();
                status.details = None;
                changed = true;
            }
        }
    }
    publish(
        tx,
        epoch,
        target,
        changed.then_some(state),
        Recheck::Recover,
    )
    .await
}

fn poll_remaining(completed: i64, now: OffsetDateTime, interval: Duration) -> Duration {
    let seconds = now.unix_timestamp();
    let difference = Duration::from_secs(seconds.abs_diff(completed));
    let fraction = Duration::from_nanos(u64::from(now.nanosecond()));
    if seconds < completed {
        interval.saturating_add(difference - fraction)
    } else {
        interval.saturating_sub(difference.saturating_add(fraction))
    }
}

fn resolve_output(output: &Value) -> Option<YoctoResolveOutput> {
    let raw = output.get("revisions")?.as_object()?;
    if raw.len() > 16_384
        || raw.keys().any(|pn| {
            !pn.bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+'))
                || pn.len() > 255
                || !pn
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'+' | b'-'))
        })
    {
        return None;
    }
    YoctoResolveOutput::deserialize(output).ok()
}

async fn reconcile(
    pool: &PgPool,
    epoch: &SchedulerEpoch,
    target: &SchedulingTarget,
    observed: Option<Snapshot>,
    action: InputAction<'_>,
    state: Option<PrpaStateUpdate>,
    future_poll: Option<Duration>,
) -> Result<Check> {
    let active = observed
        .as_ref()
        .is_some_and(|view| view.active_resolve.is_some() || view.plan_active);
    let mut tx = pool.begin().await?;
    let result = planning::reconcile(
        &mut tx,
        epoch,
        &target.target,
        observed.map(|view| view.version),
        action,
        ATTEMPTS,
    )
    .await?;
    let (state, next) = match result {
        Reconcile::Stale => (None, Recheck::Recover),
        Reconcile::Unchanged => {
            let next = if active
                || matches!(
                    action,
                    InputAction::ResolveFailed(_) | InputAction::Resolved { .. }
                ) {
                Recheck::Recover
            } else {
                future_poll.map_or(Recheck::Idle, Recheck::PollAfter)
            };
            (state, next)
        }
        Reconcile::ResolveQueued(_) | Reconcile::PlanStarted(_) => {
            let mut update = PgPrpaState
                .load(&mut tx, &target.target)
                .await?
                .map_or_else(
                    || projection(RepoStateCode::Scheduling, None, BTreeMap::new()),
                    |row| row.content,
                );
            let state =
                if !matches!(action, InputAction::Poll) || update.state == RepoStateCode::Broken {
                    update.state = RepoStateCode::Scheduling;
                    update.details = None;
                    update.dirty = false;
                    Some(update)
                } else {
                    None
                };
            (state, Recheck::Recover)
        }
    };
    publish(tx, epoch, target, state, next).await
}

async fn reject(
    pool: &PgPool,
    epoch: &SchedulerEpoch,
    target: &SchedulingTarget,
    ready: &planning::CompletedPlan,
    details: &'static str,
) -> Result<Check> {
    let mut tx = pool.begin().await?;
    let artifact = match &ready.receipt {
        PlanReceipt::Artifact(blob) => {
            plans::reject_invalid(
                &mut tx,
                epoch,
                &target.target,
                ready.task_id,
                blob,
                &json!({"kind": "invalid_plan", "details": details}),
            )
            .await
        }
        PlanReceipt::Failed(_) => {
            plans::ingest(&mut tx, epoch, &target.target, ready.task_id, None).await
        }
    };
    match artifact {
        Ok(_) => publish(tx, epoch, target, Some(broken(details)), Recheck::Recover).await,
        Err(PlanError::Superseded) => Ok(Check::Composition {
            update: None,
            next: Recheck::Recover,
        }),
        Err(error) => Err(error.into()),
    }
}

async fn install(
    mut tx: PgTransaction<'_>,
    epoch: &SchedulerEpoch,
    target: &SchedulingTarget,
    task_id: i64,
    blob: &Sha256,
    plan: &ValidatedPlan,
) -> Result<Check> {
    let plan_id = plans::ingest(
        &mut tx,
        epoch,
        &target.target,
        task_id,
        Some(PlanIndex {
            blob_sha256: blob,
            units: &plan.output().units,
        }),
    )
    .await?;
    let history = history(results::unit_results(&mut tx, &target.target).await?);
    publish(
        tx,
        epoch,
        target,
        Some(plan_state(plan, plan_id, &history, &BTreeMap::new())),
        Recheck::Recover,
    )
    .await
}

async fn project_failure(
    pool: &PgPool,
    epoch: &SchedulerEpoch,
    target: &SchedulingTarget,
    details: &'static str,
) -> Result<Check> {
    publish(
        pool.begin().await?,
        epoch,
        target,
        Some(broken(details)),
        Recheck::Idle,
    )
    .await
}

async fn publish(
    mut tx: PgTransaction<'_>,
    epoch: &SchedulerEpoch,
    target: &SchedulingTarget,
    update: Option<PrpaStateUpdate>,
    next: Recheck,
) -> Result<Check> {
    if let Some(state) = &update {
        PgPrpaState
            .store_if_changed(&mut tx, epoch, &target.target, state)
            .await?;
    }
    tx.commit().await?;
    Ok(Check::Composition { update, next })
}

fn projection(
    state: RepoStateCode,
    details: Option<&'static str>,
    packages: BTreeMap<MultibuildName, PackageStatus>,
) -> PrpaStateUpdate {
    PrpaStateUpdate {
        state,
        details: details.map(str::to_owned),
        dirty: false,
        packstatus: PackStatusSnapshot {
            format: 1,
            packages,
        },
        lastcheck: None,
    }
}

fn broken(details: &'static str) -> PrpaStateUpdate {
    projection(RepoStateCode::Broken, Some(details), BTreeMap::new())
}

fn planner_failure(output: &Value) -> PrpaStateUpdate {
    if matches!(
        output.get("code").and_then(Value::as_str),
        Some("missing_provider" | "missing_target")
    ) {
        projection(
            RepoStateCode::from("unresolvable"),
            Some("BitBake could not resolve a target"),
            BTreeMap::new(),
        )
    } else {
        broken("BitBake planning failed")
    }
}

fn package_status(reason: Option<&YoctoSkipReason>) -> PackageStatus {
    let (code, details) = match reason {
        Some(YoctoSkipReason::MissingProvider { .. } | YoctoSkipReason::MissingTarget) => (
            PackageCode::Unresolvable,
            Some("BitBake could not resolve a target"),
        ),
        Some(YoctoSkipReason::Excluded { .. }) => {
            (PackageCode::Excluded, Some("Excluded by BitBake"))
        }
        None => (PackageCode::Unknown, None),
    };
    PackageStatus {
        code,
        details: details.map(str::to_owned),
    }
}

fn history(rows: Vec<results::YoctoStoredUnit>) -> BTreeMap<MultibuildName, History> {
    rows.into_iter()
        .map(|row| {
            let actual = row.result.actual_signature;
            let state = row.result.state;
            let (actual_success, failed) = match state {
                YoctoResultState::Succeeded | YoctoResultState::Finished => (actual, None),
                YoctoResultState::Failed => (None, actual.or(Some(row.expected_signature))),
                YoctoResultState::Blocked => (None, None),
            };
            (
                row.result.unit,
                History {
                    actual_success,
                    last_success: row.last_success_signature,
                    failed,
                },
            )
        })
        .collect()
}

fn plan_state(
    plan: &ValidatedPlan,
    plan_id: i64,
    history: &BTreeMap<MultibuildName, History>,
    activity: &BTreeMap<MultibuildName, Activity<'_>>,
) -> PrpaStateUpdate {
    let mut packages: BTreeMap<_, _> = classify(plan, history, activity)
        .into_iter()
        .map(|(name, status)| {
            let projected = match plan.unit(&name).and_then(|unit| unit.skip_reason.as_ref()) {
                Some(reason) => package_status(Some(reason)),
                None => PackageStatus {
                    code: PackageCode::from(status.code.as_str()),
                    details: status.details,
                },
            };
            (name, projected)
        })
        .collect();
    let mut unresolvable = false;
    for (target, resolution) in plan.targets() {
        if let TargetResolution::Skipped(reason) = resolution {
            let status = package_status(Some(reason));
            unresolvable |= status.code == PackageCode::Unresolvable;
            if let Ok(name) = target.parse() {
                packages.entry(name).or_insert(status);
            }
        }
    }
    let mut projection = projection(
        if unresolvable {
            RepoStateCode::from("unresolvable")
        } else {
            RepoStateCode::Finished
        },
        unresolvable.then_some("BitBake could not resolve a target"),
        packages,
    );
    refresh_plan_state(&mut projection);
    projection.lastcheck = Some(json!({"yocto_plan_id": plan_id}));
    projection
}

fn refresh_plan_state(update: &mut PrpaStateUpdate) {
    if update.state != RepoStateCode::from("unresolvable") {
        update.state = if update.packstatus.packages.values().any(|status| {
            matches!(
                status.code,
                PackageCode::Scheduled | PackageCode::Building | PackageCode::Blocked
            )
        }) {
            RepoStateCode::Scheduling
        } else {
            RepoStateCode::Finished
        };
    }
}

#[cfg(test)]
mod tests;
