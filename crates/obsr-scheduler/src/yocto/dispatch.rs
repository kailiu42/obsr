//! Turn a current, settled plan into an atomic wave of frozen builds.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU16;

use anyhow::{Context as _, Result};
use futures_util::{StreamExt as _, TryStreamExt as _, stream};
use obsr_db::build::scheduling::SchedulingTarget;
use obsr_db::build::{SchedulerEpoch, Target, prpa_state::PrpaStateUpdate};
use obsr_db::yocto::{
    check_rules::{self, CheckRules, CheckRulesError},
    domains,
    planning::{self, InputAction, InstalledPlan, Reconcile, Snapshot, TaskState},
    plans, projects, rebuilds,
    results::{self, YoctoWaveJob},
    tasks::{self, TaskKind},
    views::{self, PlanWave, WaveFilter},
};
use obsr_model::types::{
    FlagKind, FlagState, MultibuildName, PackageCode, PackageName, Prp, RepoStateCode, Sha256,
};
use obsr_model::yocto::{
    LayerPath, YoctoExecution, YoctoInputKind, YoctoInputRef, YoctoJobMode, YoctoJobSpec,
    YoctoLayerRef, YoctoModeReason, YoctoPackageKind, YoctoPlanUnit, YoctoSchemaVersion,
    YoctoSnapshotRef,
};
use obsr_proto::yocto::{
    YoctoTaskError, grant_budget, task_budget, validate_check_disabled_units_in_closure,
};
use obsr_storage_client::{
    StorageClient,
    cache::{CacheClass, CacheKey},
};
use obsr_yocto::{
    context::ContextInputs,
    impact::{self, Impact, UnitImpact},
    plan::{TargetResolution, ValidatedPlan},
    result::Activity,
    wave::{self, Baseline, Decision, Phase},
};
use serde::Deserialize as _;
use sqlx::{PgConnection, PgPool, PgTransaction};

use super::{
    ATTEMPTS, Check, Recheck, YoctoOptions, ingest, plan_state, publication, publish, recover,
};
use crate::core::flags;

pub(super) struct Dispatch<'a> {
    pub pool: &'a PgPool,
    pub options: &'a YoctoOptions,
    pub epoch: &'a SchedulerEpoch,
    pub target: &'a SchedulingTarget,
}

impl Dispatch<'_> {
    pub(super) async fn resume(
        &self,
        storage: &StorageClient,
        view: &Snapshot,
        domain: i64,
        next: Recheck,
    ) -> Result<Option<Check>> {
        let Some((installed, context_id, blob)) = current(view) else {
            return Ok(None);
        };
        let mut conn = self.pool.acquire().await?;
        if fetch_pending(latest_fetch(&mut conn, &self.target.target, installed, context_id).await?)
        {
            return Ok(Some(recover()));
        }
        let context = tasks::context(&mut conn, context_id)
            .await?
            .context("installed Yocto plan context is missing")?;
        drop(conn);
        let input = ContextInputs::deserialize(&context.inputs)
            .map_err(|_| anyhow::anyhow!("invalid immutable Yocto plan context"))?;
        if input.domain_id != domain {
            return Ok(None);
        }
        let plan = ingest::installed(
            self.options,
            storage,
            self.pool,
            installed,
            &context,
            blob,
            &input,
        )
        .await?;
        self.run(view, input, &plan, next, probe_downloads)
            .await
            .map(Some)
    }

    pub(super) async fn run(
        &self,
        view: &Snapshot,
        input: ContextInputs,
        plan: &ValidatedPlan,
        next: Recheck,
        probe: impl for<'a> AsyncFnOnce(
            &'a YoctoOptions,
            &'a [i64],
            BTreeSet<&'a LayerPath>,
        ) -> Result<Downloads>,
    ) -> Result<Check> {
        let Some((installed, context_id, _)) = current(view) else {
            return Ok(recover());
        };
        let target = &self.target.target;
        let mut conn = self.pool.acquire().await?;
        if results::unsettled_job(&mut conn, target).await? {
            return Ok(recover());
        }
        let fetch = latest_fetch(&mut conn, target, installed, context_id).await?;
        if fetch_pending(fetch) {
            return Ok(recover());
        }
        let rows = results::unit_results(&mut conn, target).await?;
        let preceding = views::plan_waves(
            &mut conn,
            self.target.project_id,
            target,
            &WaveFilter {
                after: None,
                limit: 1,
            },
        )
        .await?
        .pop();
        if let Some(previous) = &preceding
            && let Some(elapsed) = previous.elapsed
        {
            tracing::debug!(
                plan_id = previous.cursor.plan_id,
                mode = ?previous.mode,
                reason = ?previous.mode_reason,
                ?elapsed,
                "Yocto wave settled"
            );
        }
        // This plan covers every request in the snapshot. If another request has
        // arrived since the snapshot, the fenced reconciliation below will retry.
        let rebuilds = rebuilds::pending_rebuilds(&mut conn, target)
            .await?
            .into_iter()
            .map(|(unit, _)| unit)
            .collect();
        let dispatch_history = plans::dispatch_history(&mut conn, target, context_id).await?;
        let limits = self
            .options
            .precise_overrides
            .get(&Prp::new(
                self.target.project.clone(),
                self.target.repository.clone(),
            ))
            .copied()
            .filter(|limits| limits.max_waves != 0);
        let last_success = if limits.is_some() {
            match dispatch_history.last_success_context_id {
                Some(id) if id == context_id => None,
                Some(id) => tasks::context(&mut conn, id)
                    .await?
                    .map(|row| ContextInputs::deserialize(&row.inputs))
                    .transpose()
                    .map_err(|_| anyhow::anyhow!("invalid successful Yocto plan context"))?,
                None => None,
            }
        } else {
            None
        };
        let baseline = if dispatch_history.last_success_context_id == Some(context_id) {
            Baseline::Compatible
        } else {
            Baseline::compare(&input, last_success.as_ref())
        };
        let last_units: Vec<_> = preceding
            .as_ref()
            .filter(|wave| wave.mode == Some(YoctoJobMode::Precise))
            .into_iter()
            .flat_map(|wave| rows.iter().filter(|row| row.plan_id == wave.cursor.plan_id))
            .map(|row| row.result.unit.clone())
            .collect();
        let history = super::history(rows);
        let impact = impact::analyze(plan, &history, &rebuilds);
        let phase = dispatch_phase(
            &dispatch_history,
            preceding.as_ref(),
            limits.is_some(),
            || {
                last_units.iter().any(|name| {
                    impact
                        .state(name)
                        .is_some_and(|state| state != UnitImpact::Changed)
                })
            },
        );
        let decision = wave::decide(
            &impact,
            limits,
            baseline,
            phase,
            self.options.max_batch_rounds,
        );
        let selected = select_jobs(plan, &impact, &input.targets, decision);
        let chain = if matches!(selected, Selection::Jobs(_)) {
            domain_chain(&mut conn, input.domain_id).await?
        } else {
            Vec::new()
        };
        drop(conn);

        let mut activity = BTreeMap::new();
        let mut failure = None;
        let write = match selected {
            Selection::Converged => Write::Projection,
            Selection::Exhausted => {
                failure = Some("batch did not converge");
                Write::Projection
            }
            Selection::Jobs(jobs) => {
                let execution = execution(input, installed.context_digest.clone(), chain);
                if grant_budget(&execution).is_err() {
                    failure = Some("exceeds capability limits");
                    Write::Projection
                } else {
                    let paths = jobs
                        .iter()
                        .flat_map(|job| job.downloads.values().copied())
                        .collect();
                    let downloads = probe(self.options, &execution.domain_chain, paths).await?;
                    if fetch.is_none() && !downloads.missing.is_empty() {
                        activity = waiting_for_fetch(plan, &jobs, &downloads.missing);
                        Write::Fetch(execution.domain_chain)
                    } else {
                        let jobs = job_specs(installed.id, execution, jobs, downloads.inputs)?;
                        let checks = WaveChecks::new(plan, &jobs);
                        activity.extend(jobs.iter().flat_map(|job| {
                            job.units
                                .iter()
                                .cloned()
                                .map(|unit| (unit, Activity::Queued))
                        }));
                        Write::Enqueue {
                            jobs,
                            checks,
                            observation: Observation {
                                roots: impact.roots().len(),
                                remaining: impact.changed().len() - impact.changed_targets().len(),
                                root_threshold: limits.map(|limits| limits.max_roots),
                                remaining_threshold: limits.map(|limits| limits.max_remaining),
                                phase,
                            },
                        }
                    }
                }
            }
        };
        let mut state = plan_state(plan, installed.id, &history, &activity);
        if let Some(details) = failure {
            reject(&mut state, impact.changed(), details);
        }
        self.apply(
            view,
            installed,
            context_id,
            DispatchWrite {
                state,
                write,
                next,
                plan,
                changed: impact.changed(),
            },
        )
        .await
    }

    async fn apply(
        &self,
        view: &Snapshot,
        installed: &InstalledPlan,
        context_id: i64,
        update: DispatchWrite<'_>,
    ) -> Result<Check> {
        let DispatchWrite {
            mut state,
            write,
            next,
            plan,
            changed,
        } = update;
        let target = &self.target.target;
        let mut tx = self.pool.begin().await?;
        // Resume is a compare-and-set on the full planning snapshot and takes
        // the target lock. A current plan has already fulfilled this request,
        // so this transition cannot start another task.
        if planning::reconcile(
            &mut tx,
            self.epoch,
            target,
            Some(view.version.clone()),
            InputAction::Resume,
            ATTEMPTS,
        )
        .await?
            != Reconcile::Unchanged
            || results::unsettled_job(&mut tx, target).await?
        {
            return Ok(recover());
        }
        let chain = match &write {
            Write::Projection => None,
            Write::Fetch(chain) => Some(chain),
            Write::Enqueue { jobs, .. } => jobs
                .first()
                .and_then(|job| job.spec.execution.as_ref())
                .map(|execution| &execution.domain_chain),
        };
        if let Some(chain) = chain {
            // Do not commit probes from an obsolete trust domain or lineage.
            let domain = chain[0];
            if !projects::by_project(&mut tx, self.target.project_id)
                .await?
                .is_some_and(|project| project.domain_id == Some(domain))
                || &domain_chain(&mut tx, domain).await? != chain
            {
                return Ok(recover());
            }
        }
        let mut write = write;
        if let Write::Enqueue { jobs, checks, .. } = &mut write {
            let validation = match checks.as_ref() {
                Ok(checks) => checks.freeze(&mut tx, self.target, jobs).await,
                Err(details) => Err(FreezeError::Rejected(details)),
            };
            match validation {
                Ok(()) => {}
                Err(FreezeError::Rejected(details)) => {
                    reject(&mut state, changed, details);
                    write = Write::Projection;
                }
                Err(FreezeError::Rules(error)) => return Err(error.into()),
            }
        }
        let mut observation = None;
        let next = match write {
            Write::Projection => {
                if fetch_pending(latest_fetch(&mut tx, target, installed, context_id).await?) {
                    return Ok(recover());
                }
                // There is no more executable work, even if some units remain
                // blocked by terminal failures or skipped prerequisites.
                if state.state != RepoStateCode::from("unresolvable") {
                    state.state = RepoStateCode::Finished;
                }
                publication::checkpoint(
                    &mut tx,
                    self.target,
                    installed,
                    context_id,
                    plan,
                    &mut state,
                )
                .await?;
                next
            }
            Write::Fetch(_) => {
                if latest_fetch(&mut tx, target, installed, context_id)
                    .await?
                    .is_some()
                {
                    return Ok(recover());
                }
                let attempts = u16::try_from(self.options.fetch_attempts)
                    .ok()
                    .and_then(NonZeroU16::new)
                    .context("Yocto fetch attempts must fit a positive u16")?;
                tasks::enqueue(&mut tx, TaskKind::Fetch, context_id, attempts).await?;
                Recheck::Recover
            }
            Write::Enqueue {
                jobs,
                observation: selected,
                ..
            } => {
                let first = jobs.first().context("empty Yocto wave")?;
                let mode = first.spec.mode;
                let reason = first.spec.mode_reason;
                let ids = match mode {
                    YoctoJobMode::Batch => {
                        let name = format!("_yocto_build-{}", installed.id);
                        results::enqueue_wave(
                            &mut tx,
                            self.epoch,
                            target,
                            &first.spec,
                            &[wave_job(&name, first)],
                        )
                        .await?
                    }
                    YoctoJobMode::Precise => {
                        let names: Vec<_> = (0..jobs.len())
                            .map(|index| format!("_yocto_build-{}-{index}", installed.id))
                            .collect();
                        let wave: Vec<_> = names
                            .iter()
                            .zip(&jobs)
                            .map(|(name, job)| (wave_job(name, job), &job.spec))
                            .collect();
                        results::enqueue_precise_wave(&mut tx, self.epoch, target, &wave).await?
                    }
                };
                state.lastcheck = Some(match mode {
                    YoctoJobMode::Batch => serde_json::json!({
                        "yocto_plan_id": installed.id,
                        "yocto_job_id": ids[0].get(),
                    }),
                    YoctoJobMode::Precise => serde_json::json!({
                        "yocto_plan_id": installed.id,
                        "yocto_job_ids": ids,
                    }),
                });
                observation = Some((selected, mode, reason, jobs.len()));
                Recheck::Recover
            }
        };
        let check = publish(tx, self.epoch, self.target, Some(state), next).await?;
        if let Some((selected, mode, reason, jobs)) = observation {
            let precise_reason = match (mode, selected.phase) {
                (YoctoJobMode::Precise, Phase::Initial) => Some("initial_ready_roots"),
                (YoctoJobMode::Precise, _) => Some("replanned_ready_frontier"),
                _ => None,
            };
            tracing::info!(
                plan_id = installed.id,
                ?mode,
                ?reason,
                ?precise_reason,
                roots = selected.roots,
                remaining = selected.remaining,
                root_threshold = ?selected.root_threshold,
                remaining_threshold = ?selected.remaining_threshold,
                phase = ?selected.phase,
                jobs,
                "Yocto wave enqueued"
            );
        }
        Ok(check)
    }
}

struct DispatchWrite<'a> {
    state: PrpaStateUpdate,
    write: Write<'a>,
    next: Recheck,
    plan: &'a ValidatedPlan,
    changed: &'a [&'a MultibuildName],
}

enum Write<'a> {
    Projection,
    Fetch(Vec<i64>),
    Enqueue {
        jobs: Vec<FrozenJob>,
        checks: std::result::Result<WaveChecks<'a>, &'static str>,
        observation: Observation,
    },
}

fn reject(state: &mut PrpaStateUpdate, changed: &[&MultibuildName], details: &str) {
    for &name in changed {
        if let Some(status) = state.packstatus.packages.get_mut(name) {
            status.code = PackageCode::Failed;
            status.details = Some(details.to_owned());
        }
    }
}

struct Observation {
    roots: usize,
    remaining: usize,
    root_threshold: Option<usize>,
    remaining_threshold: Option<usize>,
    phase: Phase,
}

fn dispatch_phase(
    history: &plans::DispatchHistory,
    preceding: Option<&PlanWave>,
    enabled: bool,
    progressed: impl FnOnce() -> bool,
) -> Phase {
    let rounds = history.rounds.unwrap_or(history.observed_rounds);
    if rounds.batch_rounds > 0 || history.rounds.is_none() {
        return Phase::Batch {
            // Unknown pre-upgrade history cannot enable precise mode. Count
            // only known batch dispatches against a bounded post-upgrade budget.
            rounds: bounded_count(rounds.batch_rounds),
            reason: preceding
                .filter(|_| rounds.batch_rounds > 0)
                .and_then(|wave| wave.mode_reason)
                .unwrap_or(if enabled {
                    YoctoModeReason::PreciseNotConverged
                } else {
                    YoctoModeReason::PreciseDisabled
                }),
        };
    }
    if rounds.precise_waves > 0 {
        Phase::Precise {
            waves: bounded_count(rounds.precise_waves),
            progressed: progressed(),
        }
    } else {
        Phase::Initial
    }
}

fn bounded_count(count: i64) -> u32 {
    u32::try_from(count).unwrap_or(u32::MAX)
}

enum Selection<'a> {
    Converged,
    Exhausted,
    Jobs(Vec<SelectedJob<'a>>),
}

struct SelectedJob<'a> {
    units: Vec<MultibuildName>,
    /// Use original configured targets for a batch.
    targets: Option<Vec<String>>,
    batch_reason: Option<YoctoModeReason>,
    downloads: BTreeMap<&'a str, &'a LayerPath>,
    forced_pns: Vec<String>,
}

struct FrozenJob {
    units: Vec<MultibuildName>,
    spec: YoctoJobSpec,
}

fn wave_job<'a>(name: &'a str, job: &'a FrozenJob) -> YoctoWaveJob<'a> {
    YoctoWaveJob {
        job_name: name,
        units: &job.units,
        dispatch_score: 0.0,
    }
}

fn select_jobs<'a>(
    plan: &'a ValidatedPlan,
    impact: &Impact<'a>,
    targets: &[String],
    decision: Decision<'a>,
) -> Selection<'a> {
    let batch_reason = match decision {
        Decision::Converged => return Selection::Converged,
        Decision::BatchExhausted => return Selection::Exhausted,
        Decision::Batch(reason) => reason,
        Decision::Precise(_) if impact.changed().iter().any(|unit| impact.is_forced(unit)) => {
            // A unit's signature covers its tasks across all configured targets.
            // The plan does not prove which tasks a singleton invocation covers.
            // Keep the full target list before enqueue consumes the rebuild:
            // a partial execution could otherwise be masked by the old success.
            tracing::debug!("explicit Yocto rebuild requires the full configured target closure");
            YoctoModeReason::PreciseNotConverged
        }
        Decision::Precise(units) => {
            let mut configured = BTreeMap::<_, Vec<_>>::new();
            for target in targets {
                if let Some(TargetResolution::Unit(unit)) = plan.targets().get(target) {
                    configured.entry(unit).or_default().push(target.clone());
                }
            }
            let uninative: BTreeMap<_, _> = plan
                .topological()
                .flat_map(|unit| unit.downloads.iter().map(|download| &download.filename))
                .filter(|path| path.as_str().starts_with("uninative/"))
                .map(|path| (path.as_str(), path))
                .collect();
            let jobs = units
                .into_iter()
                .map(|name| {
                    let unit = plan.unit(name)?;
                    let targets = configured
                        .remove(name)
                        .or_else(|| native_target(unit).map(|target| vec![target.to_owned()]))?;
                    let mut downloads = uninative.clone();
                    let mut seen = BTreeSet::new();
                    let mut todo = vec![unit];
                    while let Some(member) = todo.pop() {
                        if seen.insert(&member.unit) {
                            downloads.extend(required_downloads(member, false));
                            todo.extend(
                                member.dependencies.iter().filter_map(|dep| plan.unit(dep)),
                            );
                        }
                    }
                    Some(SelectedJob {
                        units: vec![name.clone()],
                        targets: Some(targets),
                        batch_reason: None,
                        downloads,
                        forced_pns: Vec::new(),
                    })
                })
                .collect::<Option<Vec<_>>>();
            if let Some(jobs) = jobs {
                return Selection::Jobs(jobs);
            }
            YoctoModeReason::PreciseNotConverged
        }
    };
    let downloads = plan
        .topological()
        .flat_map(|unit| required_downloads(unit, impact.is_forced(&unit.unit)))
        .collect();
    let forced_pns = impact
        .changed()
        .iter()
        .filter(|unit| impact.is_forced(unit))
        .filter_map(|unit| plan.unit(unit))
        .map(|unit| unit.pn.as_str())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(str::to_owned)
        .collect();
    Selection::Jobs(vec![SelectedJob {
        units: impact.changed().iter().map(|&unit| unit.clone()).collect(),
        targets: None,
        batch_reason: Some(batch_reason),
        downloads,
        forced_pns,
    }])
}

fn native_target(unit: &YoctoPlanUnit) -> Option<&str> {
    // PN is BitBake's actual selector for a recipe, including native,
    // nativesdk and multilib variants. It omits the multiconfig prefix and
    // SDK task; require a configured binding rather than guessing either.
    let flavor = unit
        .unit
        .as_str()
        .split_once(':')
        .map_or("", |(_, flavor)| flavor);
    (unit.kind != YoctoPackageKind::Sdk && !flavor.starts_with("mc-") && !flavor.contains("-mc-"))
        .then_some(unit.pn.as_str())
}

fn required_downloads(
    unit: &YoctoPlanUnit,
    forced: bool,
) -> impl Iterator<Item = (&str, &LayerPath)> {
    unit.downloads.iter().filter_map(move |download| {
        let path = &download.filename;
        (forced || !unit.missing_sstate.is_empty() || path.as_str().starts_with("uninative/"))
            .then_some((path.as_str(), path))
    })
}

fn job_specs(
    plan_id: i64,
    mut execution: YoctoExecution,
    mut selected: Vec<SelectedJob<'_>>,
    mut inputs: Vec<YoctoInputRef>,
) -> Result<Vec<FrozenJob>> {
    let last = selected.pop().context("empty Yocto wave")?;
    let mut jobs = Vec::with_capacity(selected.len() + 1);
    let mut add = |mut execution: YoctoExecution, job: SelectedJob<'_>, inputs| {
        let mode = if let Some(targets) = job.targets {
            execution.targets = targets;
            YoctoJobMode::Precise
        } else {
            YoctoJobMode::Batch
        };
        let spec = YoctoJobSpec {
            version: YoctoSchemaVersion::V1,
            plan_id,
            mode,
            mode_reason: job.batch_reason,
            execution: Some(execution),
            inputs,
            ignore_sstate: job.forced_pns,
            check_disabled_units: Vec::new(),
        };
        jobs.push(FrozenJob {
            spec,
            units: job.units,
        });
    };
    if last.targets.is_some() {
        execution.targets.clear();
    }
    for job in selected {
        let job_inputs = inputs
            .iter()
            .filter(|input| job.downloads.contains_key(input.path.as_str()))
            .cloned()
            .collect();
        add(execution.clone(), job, job_inputs);
    }
    if last.targets.is_some() {
        inputs.retain(|input| last.downloads.contains_key(input.path.as_str()));
    }
    add(execution, last, inputs);
    Ok(jobs)
}

#[derive(Debug)]
enum FreezeError {
    Rejected(&'static str),
    Rules(CheckRulesError),
}

const INVALID_CLOSURE: &str = "invalid Yocto execution closure";
const INVALID_SPEC: &str = "invalid Yocto job specification";

struct WaveChecks<'a> {
    closures: Vec<BTreeSet<&'a MultibuildName>>,
    packages: Vec<PackageName>,
}

impl<'a> WaveChecks<'a> {
    fn new(plan: &'a ValidatedPlan, jobs: &[FrozenJob]) -> std::result::Result<Self, &'static str> {
        let closures: Vec<_> = jobs
            .iter()
            .map(|job| job_closure(plan, job))
            .collect::<std::result::Result<_, _>>()?;
        let packages = logical_mothers(plan, &closures)?;
        Ok(Self { closures, packages })
    }

    async fn freeze(
        &self,
        tx: &mut PgTransaction<'_>,
        target: &SchedulingTarget,
        jobs: &mut [FrozenJob],
    ) -> std::result::Result<(), FreezeError> {
        // Read the project and all relevant package rules together for the entire wave.
        let rules = check_rules::snapshot(tx, target.project_id, &self.packages)
            .await
            .map_err(|error| match error {
                CheckRulesError::Metadata(_) | CheckRulesError::InvalidPackageName(_) => {
                    FreezeError::Rejected("invalid Yocto check rules")
                }
                error => FreezeError::Rules(error),
            })?;
        if !rules.unmatched.is_empty() {
            return Err(FreezeError::Rejected("unmatched Yocto package check rules"));
        }
        for (job, closure) in jobs.iter_mut().zip(&self.closures) {
            job.spec.check_disabled_units = check_exclusions(target, &rules, closure);
            validate_frozen_job(job, closure)?;
        }
        Ok(())
    }
}

fn job_closure<'a>(
    plan: &'a ValidatedPlan,
    job: &FrozenJob,
) -> std::result::Result<BTreeSet<&'a MultibuildName>, &'static str> {
    let execution = job.spec.execution.as_ref().ok_or(INVALID_SPEC)?;
    let precise = if job.spec.mode == YoctoJobMode::Precise {
        let [unit] = job.units.as_slice() else {
            return Err(INVALID_CLOSURE);
        };
        Some(plan.unit(unit).ok_or(INVALID_CLOSURE)?)
    } else {
        None
    };
    let mut roots = Vec::new();
    for target in &execution.targets {
        let root = match plan.targets().get(target) {
            Some(TargetResolution::Unit(unit)) => unit,
            Some(TargetResolution::Skipped(_)) if precise.is_none() => continue,
            None => match precise {
                Some(unit) if native_target(unit) == Some(target.as_str()) => &unit.unit,
                _ => return Err(INVALID_CLOSURE),
            },
            _ => return Err(INVALID_CLOSURE),
        };
        if precise.is_some_and(|unit| unit.unit != *root) {
            return Err(INVALID_CLOSURE);
        }
        roots.push(root);
    }
    execution_closure(roots, |name| plan.unit(name))
}

fn execution_closure<'a>(
    mut pending: Vec<&'a MultibuildName>,
    unit: impl Fn(&MultibuildName) -> Option<&'a YoctoPlanUnit>,
) -> std::result::Result<BTreeSet<&'a MultibuildName>, &'static str> {
    let mut closure = BTreeSet::new();
    while let Some(name) = pending.pop() {
        if closure.insert(name) {
            // Cache availability and the job's result members do not narrow the
            // graph BitBake can execute.
            pending.extend(&unit(name).ok_or(INVALID_CLOSURE)?.dependencies);
        }
    }
    Ok(closure)
}

fn logical_mother(unit: &MultibuildName) -> &str {
    let name = unit.as_str();
    name.split_once(':').map_or(name, |(mother, _)| mother)
}

fn logical_mothers(
    plan: &ValidatedPlan,
    closures: &[BTreeSet<&MultibuildName>],
) -> std::result::Result<Vec<PackageName>, &'static str> {
    let wanted: BTreeSet<_> = closures
        .iter()
        .flatten()
        .map(|name| logical_mother(name))
        .collect();
    let mut recipes = BTreeMap::new();
    // Consider even sibling variants outside this wave: the logical mother
    // must identify the same recipe throughout the plan, not merely the job.
    for unit in &plan.output().units {
        let mother = logical_mother(&unit.unit);
        if wanted.contains(mother) {
            let recipe = (&unit.layer, &unit.recipe_path);
            if *recipes.entry(mother).or_insert(recipe) != recipe {
                return Err("ambiguous Yocto logical package mother");
            }
        }
    }
    recipes
        .into_keys()
        .map(|mother| mother.parse().map_err(|_| INVALID_CLOSURE))
        .collect()
}

fn check_exclusions(
    target: &SchedulingTarget,
    rules: &CheckRules,
    closure: &BTreeSet<&MultibuildName>,
) -> Vec<MultibuildName> {
    let enabled = |rules, default| {
        flags::enabled(
            rules,
            FlagKind::Check,
            &target.repository,
            &target.target.arch,
            default,
        )
    };
    let inherited = enabled(rules.project.as_slice(), FlagState::Enable);
    closure
        .iter()
        .copied()
        .filter(|name| {
            !rules
                .packages
                .get(logical_mother(name))
                .map_or(inherited, |rules| enabled(rules, flags::state(inherited)))
        })
        .cloned()
        .collect()
}

fn validate_frozen_job(
    job: &FrozenJob,
    closure: &BTreeSet<&MultibuildName>,
) -> std::result::Result<(), FreezeError> {
    job.spec
        .validate()
        .map_err(|_| FreezeError::Rejected(INVALID_SPEC))?;
    validate_check_disabled_units_in_closure(&job.spec, |unit| closure.contains(unit))
        .map_err(|_| FreezeError::Rejected(INVALID_CLOSURE))?;
    task_budget(&job.spec, &job.units).map_err(|error| match error {
        YoctoTaskError::TooLarge(_) => FreezeError::Rejected("exceeds worker message limit"),
        _ => FreezeError::Rejected(INVALID_SPEC),
    })
}

fn waiting_for_fetch(
    plan: &ValidatedPlan,
    jobs: &[SelectedJob<'_>],
    missing: &BTreeSet<String>,
) -> BTreeMap<MultibuildName, Activity<'static>> {
    if let [batch] = jobs
        && batch.targets.is_none()
    {
        let members = missing
            .iter()
            .any(|path| path.starts_with("uninative/"))
            .then(|| batch.units.iter().collect::<BTreeSet<_>>());
        return plan
            .topological()
            .filter(|unit| {
                members
                    .as_ref()
                    .is_some_and(|units| units.contains(&unit.unit))
                    || unit
                        .downloads
                        .iter()
                        .any(|download| missing.contains(download.filename.as_str()))
            })
            .map(|unit| (unit.unit.clone(), Activity::Fetching))
            .collect();
    }
    jobs.iter()
        .filter(|job| job.downloads.keys().any(|&path| missing.contains(path)))
        .flat_map(|job| {
            job.units
                .iter()
                .cloned()
                .map(|unit| (unit, Activity::Fetching))
        })
        .collect()
}

fn current(view: &Snapshot) -> Option<(&InstalledPlan, i64, &Sha256)> {
    let current = view.current_plan.as_ref()?;
    let effective = view.effective.as_ref()?;
    let blob = current.blob_sha256.as_ref()?;
    (current.generation == view.state.requested_generation
        && current.settled_at == view.state.settle_seq
        && current.context_digest == effective.input.digest
        && view.active_resolve.is_none()
        && !view.resolve_consumable
        && view.ready_plan.is_none()
        && !view.plan_active)
        .then_some((current, effective.input.id, blob))
}

async fn latest_fetch(
    conn: &mut PgConnection,
    target: &Target,
    plan: &InstalledPlan,
    context_id: i64,
) -> Result<Option<TaskState>> {
    Ok(tasks::latest_fetch(conn, target, context_id, plan.task_id)
        .await?
        .map(|(_, state)| state))
}

fn fetch_pending(state: Option<TaskState>) -> bool {
    matches!(state, Some(TaskState::Pending | TaskState::Running))
}

async fn domain_chain(conn: &mut PgConnection, domain: i64) -> Result<Vec<i64>> {
    Ok(std::iter::once(domain)
        .chain(
            domains::ancestors(conn, domain)
                .await?
                .into_iter()
                .map(|parent| parent.id),
        )
        .collect())
}

fn execution(
    input: ContextInputs,
    context_digest: Sha256,
    domain_chain: Vec<i64>,
) -> YoctoExecution {
    YoctoExecution {
        release: input.release,
        executor_image: input.executor_image,
        context_digest,
        bitbake: YoctoSnapshotRef {
            project: input.bitbake.project,
            snapshot_id: input.bitbake.snapshot_id,
            commit: input.bitbake.commit,
        },
        core_project: input.core_project,
        layers: input
            .layers
            .into_iter()
            .map(|layer| YoctoLayerRef {
                project: layer.project,
                snapshot_id: layer.snapshot_id,
                commit: layer.commit,
                subdir: layer.subdir,
                mount: layer.mount,
            })
            .collect(),
        machine: input.machine,
        distro: input.distro,
        local_conf: input.local_conf,
        targets: input.targets,
        revisions: input.revisions,
        domain_chain,
    }
}

#[derive(Default)]
pub(super) struct Downloads {
    pub inputs: Vec<YoctoInputRef>,
    pub missing: BTreeSet<String>,
}

pub(super) async fn probe_downloads(
    options: &YoctoOptions,
    domains: &[i64],
    paths: BTreeSet<&LayerPath>,
) -> Result<Downloads> {
    let mut found = stream::iter(paths)
        .map(|path| async move {
            for &domain in domains {
                let Ok(key) = CacheKey::new(domain, CacheClass::Download, path.as_str()) else {
                    // BitBake can name reserved mirror entries. They cannot be
                    // cached in any domain; keep the miss for native do_fetch.
                    break;
                };
                if let Some(metadata) = options
                    .cache
                    .head_internal(&key, &options.credential)
                    .await?
                {
                    return Ok((
                        path,
                        Some(YoctoInputRef {
                            domain,
                            kind: YoctoInputKind::Download,
                            path: path.to_string(),
                            sha256: metadata.sha256,
                        }),
                    ));
                }
            }
            Ok::<_, anyhow::Error>((path, None))
        })
        .buffered(options.download_probe_concurrency);
    let mut downloads = Downloads::default();
    while let Some((path, hit)) = found.try_next().await? {
        if let Some(hit) = hit {
            downloads.inputs.push(hit);
        } else {
            downloads.missing.insert(path.to_string());
        }
    }
    Ok(downloads)
}

#[cfg(test)]
mod tests {
    use obsr_yocto::impact::History;
    use obsr_yocto::plan::{LayerSnapshot, PlanContext, parse_plan};
    use serde_json::json;

    use super::*;

    #[test]
    fn closure_deduplicates_dependencies_and_rejects_ambiguous_logical_mothers() -> Result<()> {
        let context = PlanContext {
            targets: ["virtual/app".into(), "other".into()].into(),
            target_overrides: BTreeMap::from([("virtual/app".into(), "app".parse()?)]),
            layers: BTreeMap::from([(
                "Core".parse()?,
                LayerSnapshot {
                    commit: "a".repeat(40).parse()?,
                    regular_files: [
                        "app.bb",
                        "provider.bb",
                        "alternate.bb",
                        "common.bb",
                        "other.bb",
                    ]
                    .into_iter()
                    .map(str::parse)
                    .collect::<std::result::Result<_, _>>()?,
                },
            )]),
            ..PlanContext::default()
        };
        let units = [
            (
                "app",
                "image",
                "app.bb",
                &["common:native", "provider:native"][..],
            ),
            (
                "provider:native",
                "provider-native",
                "provider.bb",
                &["common:native"],
            ),
            ("provider:lib32", "lib32-alternate", "alternate.bb", &[]),
            ("common:native", "common-native", "common.bb", &[]),
            ("common", "common", "common.bb", &[]),
            ("other", "other", "other.bb", &["common", "provider:lib32"]),
        ]
        .map(|(unit, pn, recipe_path, dependencies)| {
            json!({
                "unit": unit, "pn": pn, "kind": "recipe", "layer": "Core",
                "recipe_path": recipe_path, "signature": "b".repeat(64), "dependencies": dependencies,
            })
        });
        let report = serde_json::to_vec(&json!({"schema_version": 1, "units": units}))?;
        let plan = parse_plan(&report, &context)?;
        let TargetResolution::Unit(root) = &plan.targets()["virtual/app"] else {
            anyhow::bail!("virtual target should resolve to its provider");
        };
        let Ok(closure) = execution_closure(vec![root], |name| plan.unit(name)) else {
            anyhow::bail!("valid dependency graph should resolve");
        };
        assert_eq!(
            closure.iter().map(|unit| unit.as_str()).collect::<Vec<_>>(),
            ["app", "common:native", "provider:native"]
        );
        assert!(matches!(
            logical_mothers(&plan, &[closure]),
            Err("ambiguous Yocto logical package mother")
        ));
        let common = plan
            .unit(&"common:native".parse()?)
            .context("common native variant")?;
        let Ok(mothers) = logical_mothers(&plan, &[BTreeSet::from([&common.unit])]) else {
            anyhow::bail!("valid graph names should map to logical mothers");
        };
        assert_eq!(
            mothers.iter().map(PackageName::as_str).collect::<Vec<_>>(),
            ["common"]
        );
        assert!(matches!(
            execution_closure(vec![root], |name| plan
                .unit(name)
                .filter(|unit| unit.unit.as_str() != "common:native")),
            Err(INVALID_CLOSURE)
        ));
        Ok(())
    }

    #[test]
    fn precise_execution_preserves_configured_tasks_and_multiconfig() -> Result<()> {
        let targets = ["image:do_populate_sdk", "mc:board:image:do_build"].map(str::to_owned);
        let sdk: MultibuildName = "image:sdk".parse()?;
        let board: MultibuildName = "image:mc-board".parse()?;
        let context = PlanContext {
            targets: targets.iter().cloned().collect(),
            target_overrides: BTreeMap::from([
                (targets[0].clone(), sdk.clone()),
                (targets[1].clone(), board.clone()),
            ]),
            layers: BTreeMap::from([(
                "Core".parse()?,
                LayerSnapshot {
                    commit: "a".repeat(40).parse()?,
                    regular_files: ["image.bb".parse()?].into(),
                },
            )]),
            ..PlanContext::default()
        };
        let units = [(&sdk, "sdk"), (&board, "image")].map(|(unit, kind)| {
            json!({
                "unit": unit, "pn": "image", "kind": kind, "layer": "Core",
                "recipe_path": "image.bb", "signature": "b".repeat(64),
            })
        });
        let report = serde_json::to_vec(&json!({"schema_version": 1, "units": units}))?;
        let plan = parse_plan(&report, &context)?;
        let impact = impact::analyze(&plan, &BTreeMap::new(), &BTreeSet::new());
        let selected = select_jobs(
            &plan,
            &impact,
            &targets,
            Decision::Precise(vec![&sdk, &board]),
        );
        let Selection::Jobs(jobs) = selected else {
            anyhow::bail!("changed configured targets should be executable");
        };
        assert_eq!(jobs.len(), 2);
        for (job, target) in jobs.iter().zip(targets) {
            assert_eq!(job.targets.as_deref(), Some([target].as_slice()));
        }
        Ok(())
    }

    #[test]
    fn explicit_rebuild_preserves_all_targets_that_contribute_to_its_signature() -> Result<()> {
        let targets = ["libfoo:do_fetch", "app:do_compile"].map(str::to_owned);
        let libfoo: MultibuildName = "libfoo".parse()?;
        let signature: Sha256 = "b".repeat(64).parse()?;
        let context = PlanContext {
            targets: targets.iter().cloned().collect(),
            layers: BTreeMap::from([(
                "Core".parse()?,
                LayerSnapshot {
                    commit: "a".repeat(40).parse()?,
                    regular_files: ["libfoo.bb".parse()?, "app.bb".parse()?].into(),
                },
            )]),
            ..PlanContext::default()
        };
        // app:do_compile also reaches libfoo:do_populate_sysroot.
        let units = json!([
            {
                "unit": "libfoo", "pn": "libfoo", "kind": "recipe", "layer": "Core",
                "recipe_path": "libfoo.bb", "signature": signature,
            },
            {
                "unit": "app", "pn": "app", "kind": "recipe", "layer": "Core",
                "recipe_path": "app.bb", "signature": signature, "dependencies": ["libfoo"],
            },
        ]);
        let report = serde_json::to_vec(&json!({"schema_version": 1, "units": units}))?;
        let plan = parse_plan(&report, &context)?;
        let history = plan
            .topological()
            .map(|unit| {
                (
                    unit.unit.clone(),
                    History {
                        last_success: Some(signature.clone()),
                        ..History::default()
                    },
                )
            })
            .collect();
        let impact = impact::analyze(&plan, &history, &BTreeSet::from([libfoo.clone()]));
        let decision = wave::decide(
            &impact,
            Some(wave::PreciseLimits::default()),
            Baseline::Compatible,
            Phase::Initial,
            3,
        );
        let Selection::Jobs(jobs) = select_jobs(&plan, &impact, &targets, decision) else {
            anyhow::bail!("same-signature explicit rebuild must enqueue");
        };
        let [job] = jobs.as_slice() else {
            anyhow::bail!("explicit rebuild should produce a single batch job");
        };
        assert_eq!(job.units, [libfoo]);
        assert_eq!(job.targets.as_deref().unwrap_or(&targets), targets);
        assert_eq!(job.forced_pns, ["libfoo"]);
        Ok(())
    }
}
