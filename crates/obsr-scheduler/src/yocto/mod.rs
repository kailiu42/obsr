//! Composition-only planning. Dispatch and artifact publication are separate.

mod context;
mod ingest;

use std::collections::BTreeMap;
use std::fmt;
use std::num::NonZeroU16;
use std::time::Duration;

use anyhow::Result;
use obsr_db::build::SchedulerEpoch;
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
use obsr_model::types::{MultibuildName, PackageCode, ProjectName, Prp, RepoStateCode, Sha256};
use obsr_model::yocto::{YoctoResolveOutput, YoctoRole, YoctoSkipReason};
use obsr_storage_client::{ServiceToken, StorageClient, worker::CacheClient};
use obsr_yocto::context::ContextInputs;
use obsr_yocto::impact::History;
use obsr_yocto::plan::{TargetResolution, ValidatedPlan};
use obsr_yocto::result::classify;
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
    if let Some(ready) = &view.ready_plan {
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
                install(tx, epoch, target, ready.task_id, blob, &plan).await
            }
        };
    }

    if view.resolve_consumable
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
    reconcile(pool, epoch, target, Some(view), action, None, future_poll).await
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
    let history = results::unit_results(&mut tx, &target.target).await?;
    publish(
        tx,
        epoch,
        target,
        Some(plan_state(plan, plan_id, history)),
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

fn plan_state(
    plan: &ValidatedPlan,
    plan_id: i64,
    history: Vec<results::YoctoStoredUnit>,
) -> PrpaStateUpdate {
    let history = history
        .into_iter()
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
        .collect();
    let mut packages: BTreeMap<_, _> = classify(plan, &history, &BTreeMap::new())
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
    let state = if unresolvable {
        RepoStateCode::from("unresolvable")
    } else if packages
        .values()
        .any(|status| matches!(status.code, PackageCode::Scheduled | PackageCode::Blocked))
    {
        RepoStateCode::Scheduling
    } else {
        RepoStateCode::Finished
    };
    let mut projection = projection(
        state,
        unresolvable.then_some("BitBake could not resolve a target"),
        packages,
    );
    projection.lastcheck = Some(json!({"yocto_plan_id": plan_id}));
    projection
}

#[cfg(test)]
mod tests;
