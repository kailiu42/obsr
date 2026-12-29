//! Isolated SCC planning. Only the selected member's build request and immutable
//! inputs cross into the ordinary queue transaction; private solves are never
//! used to publish a repository or evaluate packages outside their run.

mod observe;
mod progress;

use super::*;
use crate::{
    core::{
        JobRequest,
        rebuild::{ChangeKind, PackageChange, RebuildReason},
        scc as wave,
    },
    expand::expand_candidate,
    jobs::BoundedJob,
    solv::CandidateOverlay,
};
use obsr_buildrecipe::prjconf::RepositoryFormat;
use obsr_db::build::scc::{
    SccError,
    ledger::{self, Guard, Run, RunVersion, SpentSlot},
    policy::{self as settings, PolicyRecord},
    roots::{self, PreparePinId},
};
use obsr_db::transitions::StateMachine;
use obsr_model::scc::{Equivalence, PolicyMode, RunState, ViewRevision};
use obsr_storage_client::{ClientError, PreparedInputs, ShardId, scc as wire};
use progress::{Progress, Stalled};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::PgTransaction;

#[derive(Default)]
pub(super) struct Plan {
    checkpoint: Option<Checkpoint>,
    jobs: BTreeMap<MultibuildName, PlannedJob>,
    runs: BTreeMap<i64, RunVersion>,
    stable: Option<ViewRevision>,
    activate: Option<Activation>,
    followups: Vec<Followup>,
    managed: BTreeSet<MultibuildName>,
    retained: BTreeSet<JobId>,
    retired: BTreeSet<JobId>,
    recheck: bool,
    held: usize,
    started: usize,
    stopped: Vec<(RunState, u16)>,
    stalled: Vec<Stalled>,
    pub(super) scc_stall_due: Option<Duration>,
}

struct PlannedJob {
    evaluation: Option<(BuildInfo, Compared)>,
    inputs: PreparedInputs,
    run: i64,
    view: Option<ViewRevision>,
}

#[derive(Default, Deserialize, Serialize)]
struct Checkpoint {
    policy: i64,
    #[serde(default)]
    mode: PolicyMode,
    external: BTreeMap<MultibuildName, External>,
    #[serde(default)]
    repositories: BTreeMap<i64, u64>,
    #[serde(default)]
    outputs: BTreeMap<MultibuildName, RecentOutputs>,
    #[serde(default)]
    pending: BTreeMap<MultibuildName, Causes>,
    #[serde(default)]
    shadow: observe::Shadow,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    progress: BTreeMap<i64, Progress>,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum CauseKind {
    Source,
    External,
    Operator,
}

type Causes = BTreeMap<CauseKind, String>;

#[derive(Deserialize, Serialize)]
struct RecentOutputs {
    generation: i64,
    last: OutputSample,
    preceding: Option<OutputSample>,
}

#[derive(Deserialize, Serialize)]
struct OutputSample {
    job: i64,
    inputs: String,
    output: String,
}

fn output_change(previous: &RecentOutputs, current: &OutputSample) -> &'static str {
    if previous.last.output == current.output {
        "unchanged"
    } else if previous.last.inputs == current.inputs {
        "same_inputs_different_output"
    } else if previous
        .preceding
        .as_ref()
        .is_some_and(|sample| sample.output == current.output)
    {
        "alternating_outputs"
    } else {
        "feedback"
    }
}

#[derive(Deserialize, Serialize)]
struct External {
    source: String,
    operation: Option<i64>,
    supplied: String,
    upstream: BTreeSet<i64>,
    unresolved: bool,
}

struct Activation {
    policy: PolicyRecord,
    causes: Vec<String>,
    components: Vec<Component>,
    replaced: Vec<RunVersion>,
}

#[derive(Clone)]
struct Component {
    members: Vec<MultibuildName>,
    graph_hash: String,
    key: String,
}

struct Active {
    run: Run,
    members: Vec<MultibuildName>,
    slots: Vec<SpentSlot>,
}

enum Followup {
    Advance(Guard),
    Stop(Guard, ledger::Stop, Value),
    Rebase(RunVersion),
    Reconcile(Vec<RunVersion>, Vec<Component>),
    Promote(Guard),
}

fn epoch_wire(epoch: &SchedulerEpoch) -> wire::SchedulerEpoch {
    wire::SchedulerEpoch {
        arch: epoch.arch.clone(),
        epoch: epoch.epoch,
    }
}

fn run_wire(run: RunVersion) -> wire::RunVersion {
    wire::RunVersion {
        id: run.id,
        generation: run.generation,
        revision: run.revision,
    }
}

fn guard_wire(guard: Guard) -> wire::Guard {
    wire::Guard {
        run: run_wire(guard.run),
        stable: guard.stable,
    }
}

fn db_error(err: SccError) -> anyhow::Error {
    match err {
        SccError::Conflict | SccError::Stale => CheckConflict::new(ConflictCause::Snapshot).into(),
        err => err.into(),
    }
}

fn storage_error(err: ClientError) -> anyhow::Error {
    match &err {
        ClientError::Http(error)
            if error.body().is_some_and(|body| {
                matches!(body.error.as_str(), "scc_conflict" | "scc_stale")
            }) =>
        {
            CheckConflict::new(ConflictCause::Snapshot).into()
        }
        _ => err.into(),
    }
}

fn digest(value: &impl Serialize) -> Result<String> {
    let bytes = serde_json::to_vec(value)?;
    Ok(String::from_utf8(
        crate::sha256_hex(Sha256::digest(bytes).into()).into(),
    )?)
}

fn topology(expanded: &Expanded, members: Vec<MultibuildName>) -> Result<Component> {
    let key = digest(&members)?;
    let sources: BTreeSet<_> = members
        .iter()
        .map(|name| expanded.source_names.get(name).unwrap_or(name))
        .collect();
    let mut edges = BTreeSet::new();
    for name in &members {
        if let Some(info) = build_info(expanded, name) {
            for dep in &info.build_dependencies {
                if dep.notmeta != Some(true)
                    && let Some(source) = dep.package.as_ref()
                    && (sources.contains(source) || members.binary_search(source).is_ok())
                {
                    edges.insert((name, source));
                }
            }
        }
        for unresolved in expanded.unresolved.get(name).into_iter().flatten() {
            if sources.contains(unresolved) || members.binary_search(unresolved).is_ok() {
                edges.insert((name, unresolved));
            }
        }
    }
    let graph_hash = digest(&(&key, edges))?;
    Ok(Component {
        members,
        graph_hash,
        key,
    })
}

fn components(input: &Evaluation<'_, '_>) -> Result<Vec<Component>> {
    let prepared = input.prepared;
    let target = input.target;
    if input.expanded.format != RepositoryFormat::Rpm {
        return Ok(Vec::new());
    }
    input
        .expanded
        .sccs
        .iter()
        .filter(|members| {
            members.len() > 1
                && members.iter().all(|name| {
                    prepared.packages.get(name).is_some_and(|package| {
                        package.recipe.as_ref().is_some_and(|recipe| {
                            crate::sources::recipe_format(recipe.kind)
                                == Some(RepositoryFormat::Rpm)
                        }) && !input.imports.contains_key(name)
                            && flags::enabled(
                                &package.flags,
                                FlagKind::UseForBuild,
                                &target.repository,
                                &target.target.arch,
                                if flags::enabled(
                                    &prepared.project_flags,
                                    FlagKind::UseForBuild,
                                    &target.repository,
                                    &target.target.arch,
                                    FlagState::Enable,
                                ) {
                                    FlagState::Enable
                                } else {
                                    FlagState::Disable
                                },
                            )
                    })
                })
        })
        .map(|members| {
            let mut members = members.clone();
            members.sort_unstable();
            topology(input.expanded, members)
        })
        .collect()
}

fn wait_status(code: PackageCode, details: String) -> Decision {
    Decision::Status(PackageStatus {
        code,
        details: Some(details),
    })
}

fn suppress(
    result: &mut CheckResult,
    expanded: &Expanded,
    name: &MultibuildName,
    status: Decision,
) {
    if result.decisions.contains_key(name) {
        result.decisions.insert(name.clone(), status);
        result
            .notready
            .insert(expanded.source_names.get(name).unwrap_or(name).clone());
        if result.state == RepoStateCode::Finished {
            result.state = RepoStateCode::Blocked;
        }
    }
}

fn blocked(name: &MultibuildName, run: &Run) -> Decision {
    wait_status(
        PackageCode::Blocked,
        format!(
            "SCC generation {} wave {}: waiting for {name} and its cycle",
            run.version.generation.0, run.wave,
        ),
    )
}

fn digest_checkpoint(
    evaluation: &Evaluation<'_, '_>,
    path: &[SchedulingTarget],
    components: &[Component],
    policy: i64,
) -> Result<Checkpoint> {
    let config = digest(&(
        &evaluation.prepared.configs,
        evaluation.target.rebuild,
        evaluation.target.block,
        &evaluation
            .target
            .paths
            .iter()
            .map(|p| p.repository_id)
            .collect::<Vec<_>>(),
    ))?;
    let owners: BTreeMap<_, _> = components
        .iter()
        .flat_map(|part| part.members.iter().map(|name| (name, &part.members)))
        .collect();
    let repositories: BTreeMap<_, _> = path
        .iter()
        .zip(&evaluation.prepared.solv)
        .map(|(repo, snapshot)| (repo.target.repository_id, snapshot.generation))
        .collect();
    let path_ids: BTreeMap<_, _> = path
        .iter()
        .map(|repo| ((&repo.project, &repo.repository), repo.target.repository_id))
        .collect();
    let mut external = BTreeMap::new();
    for (name, package) in &evaluation.prepared.packages {
        let info = build_info(evaluation.expanded, name);
        let source = digest(&(
            &config,
            package.srcmd5.as_ref(),
            package.verifymd5.as_ref(),
            package.revision.as_ref().map(|revision| &revision.rev),
        ))?;
        let mut upstream = BTreeSet::new();
        let mut supplied = BTreeMap::new();
        for (repo, name, dep) in info
            .into_iter()
            .flat_map(|info| &info.build_dependencies)
            .filter_map(|dep| {
                if dep.notmeta == Some(true) {
                    return None;
                }
                let project = dep.project.as_ref()?;
                let repository = dep.repository.as_ref()?;
                if project == &evaluation.target.project
                    && repository == &evaluation.target.repository
                    && owners.get(name).is_some_and(|members| {
                        dep.package.as_ref().is_some_and(|p| members.contains(p))
                    })
                {
                    return None;
                }
                Some((
                    *path_ids.get(&(project, repository))?,
                    dep.name.as_deref()?,
                    dep,
                ))
            })
        {
            upstream.insert(repo);
            supplied.insert(
                (repo, name),
                (&dep.package, &dep.hdrmd5, &dep.version, &dep.release),
            );
        }
        let unresolved = info.is_none();
        if unresolved {
            upstream.extend(path.iter().skip(1).map(|repo| repo.target.repository_id));
        }
        external.insert(
            name.clone(),
            External {
                source,
                supplied: digest(&supplied.into_iter().collect::<Vec<_>>())?,
                upstream,
                unresolved,
                operation: crate::state::scc_operator_event(evaluation.previous, [name]),
            },
        );
    }
    Ok(Checkpoint {
        policy,
        mode: PolicyMode::Bounded,
        external,
        repositories,
        ..Checkpoint::default()
    })
}

fn genuine_changes(
    before: &Checkpoint,
    after: &Checkpoint,
    components: &[Component],
) -> Result<BTreeMap<MultibuildName, Causes>> {
    let mut changes = BTreeMap::new();
    for component in components {
        for name in &component.members {
            let Some(now) = after.external.get(name) else {
                continue;
            };
            let previous = before.external.get(name);
            let mut causes = Causes::new();
            if before.policy != after.policy || previous.is_none_or(|old| old.source != now.source)
            {
                causes.insert(
                    CauseKind::Source,
                    format!("policy-source:{}:{name}:{}", after.policy, now.source),
                );
            }
            if let Some(old) = previous
                && ((old.unresolved && !now.unresolved) || old.supplied != now.supplied)
            {
                let revisions: Vec<_> = old
                    .upstream
                    .union(&now.upstream)
                    .filter_map(|id| {
                        let generation = after.repositories.get(id)?;
                        (before.repositories.get(id) != Some(generation))
                            .then_some((id, *generation))
                    })
                    .collect();
                if !revisions.is_empty() {
                    causes.insert(
                        CauseKind::External,
                        format!("external:{name}:{}", digest(&revisions)?),
                    );
                }
            }
            if let Some(operation) = now
                .operation
                .filter(|id| previous.and_then(|old| old.operation) != Some(*id))
            {
                causes.insert(CauseKind::Operator, format!("operator:{operation}:{name}"));
            }
            if !causes.is_empty() {
                changes.insert(name.clone(), causes);
            }
        }
    }
    Ok(changes)
}

impl Checker {
    pub(super) async fn plan_scc(
        &self,
        epoch: &SchedulerEpoch,
        evaluation: &Evaluation<'_, '_>,
        path: &[SchedulingTarget],
        states: &States,
        result: &mut CheckResult,
        now: time::OffsetDateTime,
    ) -> Result<Plan> {
        let target = evaluation.target;
        let prepared = evaluation.prepared;
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *tx)
            .await?;
        let policy = settings::get_policy(&mut *tx, target.project_id).await?;
        let mut previous: Checkpoint = evaluation
            .previous
            .get("scc")
            .map(serde::Deserialize::deserialize)
            .transpose()?
            .unwrap_or_default();
        let mode = policy.effective.mode;
        let policy_changed = previous.policy != policy.effective_revision.0;
        if mode == PolicyMode::Legacy {
            tx.commit().await?;
            if previous.mode == PolicyMode::Bounded && policy_changed {
                self.storage
                    .rollback_scc_policy(&prepared.target, &epoch_wire(epoch))
                    .await?;
            }
            return Ok(Plan::default());
        }
        let components = components(evaluation)?;
        let mut plan = Plan::default();
        if mode == PolicyMode::Observe {
            tx.commit().await?;
            if previous.mode == PolicyMode::Bounded && policy_changed {
                self.storage
                    .rollback_scc_policy(&prepared.target, &epoch_wire(epoch))
                    .await?;
            }
            let mut checkpoint =
                digest_checkpoint(evaluation, path, &components, policy.effective_revision.0)?;
            let changes = genuine_changes(&previous, &checkpoint, &components)?;
            checkpoint.mode = mode;
            checkpoint.shadow = observe::evaluate(
                previous.shadow,
                &components,
                result,
                policy.effective.max_waves,
                evaluation,
                &changes,
                policy_changed || previous.mode != PolicyMode::Observe,
            );
            plan.checkpoint = Some(checkpoint);
            return Ok(plan);
        }
        let mut active = Vec::new();
        let mut wanted: BTreeSet<_> = components
            .iter()
            .flat_map(|part| part.members.iter().cloned())
            .collect();
        let frozen = ledger::frozen_members(&mut tx, &target.target).await?;
        plan.held = frozen
            .iter()
            .filter(|member| member.state == RunState::Held)
            .map(|member| member.source_run_id)
            .collect::<BTreeSet<_>>()
            .len();
        for member in &frozen {
            wanted.insert(member.member.as_str().try_into()?);
        }
        let runs = ledger::active_runs(&mut tx, &target.target).await?;
        for run in runs
            .into_iter()
            .filter(|run| run.effective_policy_revision == policy.effective_revision)
        {
            let members = ledger::run_members(&mut tx, &target.target, run.version.id)
                .await?
                .into_iter()
                .map(TryInto::try_into)
                .collect::<Result<Vec<MultibuildName>, _>>()?;
            let slots =
                ledger::spent_slots(&mut tx, &target.target, run.version.generation).await?;
            wanted.extend(members.iter().cloned());
            active.push(Active {
                run,
                members,
                slots,
            });
        }
        tx.commit().await?;
        if policy_changed && previous.mode == PolicyMode::Bounded {
            self.storage
                .rollback_scc_policy(&prepared.target, &epoch_wire(epoch))
                .await?;
        }
        if wanted.is_empty() {
            if !evaluation.expanded.sccs.is_empty() {
                metrics::counter!("scc_equivalence_total", "result" => "outside_coverage")
                    .increment(1);
            }
            let mut checkpoint =
                digest_checkpoint(evaluation, path, &components, policy.effective_revision.0)?;
            if !policy_changed {
                previous
                    .pending
                    .retain(|name, _| checkpoint.external.contains_key(name));
                checkpoint.pending = previous.pending;
            }
            plan.checkpoint = Some(checkpoint);
            return Ok(plan);
        }
        let supported = policy.effective.equivalence == Equivalence::Meta;
        if !supported {
            for name in wanted {
                plan.managed.insert(name.clone());
                suppress(
                    result,
                    evaluation.expanded,
                    &name,
                    wait_status(
                        PackageCode::Blocked,
                        "SCC policy requires unavailable RPM interface evidence".into(),
                    ),
                );
            }
            return Ok(plan);
        }
        let mut candidates = components.clone();
        let eligible: BTreeSet<_> = candidates
            .iter()
            .flat_map(|p| p.members.iter().cloned())
            .collect();
        for entry in &active {
            if !entry.members.iter().any(|name| eligible.contains(name)) {
                candidates.push(topology(evaluation.expanded, entry.members.clone())?);
            }
        }
        for member in &frozen {
            let name: MultibuildName = member.member.as_str().try_into()?;
            if !candidates.iter().any(|part| part.members.contains(&name)) {
                candidates.push(topology(evaluation.expanded, vec![name])?);
            }
        }
        let mut checkpoint =
            digest_checkpoint(evaluation, path, &candidates, policy.effective_revision.0)?;
        let changes = genuine_changes(&previous, &checkpoint, &candidates)?;
        if !policy_changed {
            previous
                .pending
                .retain(|name, _| checkpoint.external.contains_key(name));
            checkpoint.pending = previous.pending;
        }
        // The observation checkpoint advances every check. A cause belongs to
        // the concrete member until a build becomes possible, not to one scan
        // or one topology fingerprint. New observations supersede older causes
        // for that member while the repository is blocked.
        for (name, causes) in changes {
            checkpoint.pending.entry(name).or_default().extend(causes);
        }
        let mut dirty = Vec::new();
        let mut causes = Vec::new();
        for component in candidates {
            let pending = component
                .members
                .iter()
                .filter_map(|name| checkpoint.pending.get(name))
                .flat_map(Causes::values);
            if pending.clone().next().is_none() {
                continue;
            }
            if component.members.iter().any(|name| {
                matches!(result.decisions.get(name), Some(Decision::Build(_)))
                    || active.iter().any(|entry| entry.members.contains(name))
                    || frozen.iter().any(|member| member.member == name.as_str())
            }) {
                causes.extend(pending.cloned());
                dirty.push(component);
            } else if component.members.iter().all(|name| {
                matches!(
                    result.decisions.get(name),
                    Some(Decision::Status(status)) if status.code == PackageCode::Succeeded
                )
            }) {
                for name in &component.members {
                    checkpoint.pending.remove(name);
                }
            }
        }
        let mut replaced = Vec::new();
        let mut replacing: BTreeSet<_> = dirty
            .iter()
            .flat_map(|p| p.members.iter().cloned())
            .collect();
        // If an external cause intersects an old run, fence it in its entirety;
        // members which detached stay accounted for by the replacement.
        loop {
            let previous_count = replaced.len();
            for entry in &active {
                if !replaced.contains(&entry.run.version)
                    && entry.members.iter().any(|n| replacing.contains(n))
                {
                    replaced.push(entry.run.version);
                    for name in &entry.members {
                        if replacing.insert(name.clone()) {
                            dirty.push(topology(evaluation.expanded, vec![name.clone()])?);
                        }
                    }
                }
            }
            if replaced.len() == previous_count {
                break;
            }
        }
        let known: BTreeSet<_> = active
            .iter()
            .flat_map(|entry| entry.members.iter().cloned())
            .chain(
                frozen
                    .iter()
                    .map(|entry| entry.member.as_str().try_into())
                    .collect::<Result<Vec<_>, _>>()?,
            )
            .collect();
        causes.sort_unstable();
        causes.dedup();
        previous.outputs.retain(|name, sample| {
            !replacing.contains(name)
                && active.iter().any(|entry| {
                    entry.run.version.generation.0 == sample.generation
                        && entry.members.contains(name)
                })
        });
        checkpoint.outputs = previous.outputs;
        previous.progress.retain(|id, _| {
            active
                .iter()
                .any(|entry| entry.run.version.id == *id && !replaced.contains(&entry.run.version))
        });
        checkpoint.progress = previous.progress;
        plan.checkpoint = Some(checkpoint);
        if active.is_empty() && dirty.is_empty() && frozen.is_empty() {
            plan.gate_unowned(result, evaluation.expanded, &components);
            return Ok(plan);
        }
        let shard = ShardId(target.repo_shard_id);
        match self.storage.check_scc_readiness(shard).await {
            Ok(()) => {}
            Err(ClientError::SccUnsupported) => {
                // Do not allow bounded members through the ordinary queue on a
                // mixed-version deployment. Leave unrelated packages alone.
                for name in wanted {
                    plan.managed.insert(name.clone());
                    suppress(
                        result,
                        evaluation.expanded,
                        &name,
                        wait_status(
                            PackageCode::Blocked,
                            "SCC private storage contract unavailable".into(),
                        ),
                    );
                }
                plan.checkpoint = None;
                return Ok(plan);
            }
            Err(error) => return Err(storage_error(error)),
        }
        let wire_epoch = epoch_wire(epoch);
        let stable = self
            .storage
            .scc_snapshot(&prepared.target, &wire_epoch, None)
            .await
            .map_err(storage_error)?
            .stable;
        plan.stable = stable;
        if !dirty.is_empty() {
            plan.activate = Some(Activation {
                policy,
                causes,
                components: dirty,
                replaced,
            });
        }
        for member in &frozen {
            let name: MultibuildName = member.member.as_str().try_into()?;
            if replacing.contains(&name) {
                continue;
            }
            plan.managed.insert(name.clone());
            let difference = member
                .diagnostic
                .as_ref()
                .and_then(|d| d["first_difference"].as_str())
                .unwrap_or("");
            let status = wait_status(
                if member.state == RunState::Failed {
                    PackageCode::Failed
                } else {
                    PackageCode::Blocked
                },
                format!(
                    "SCC generation {} wave {}: {} {difference}",
                    member.generation.0,
                    member.wave,
                    member.state.as_str()
                ),
            );
            suppress(result, evaluation.expanded, &name, status);
        }
        for name in &replacing {
            plan.managed.insert(name.clone());
            if matches!(result.decisions.get(name), Some(Decision::Build(_))) {
                suppress(
                    result,
                    evaluation.expanded,
                    name,
                    wait_status(PackageCode::Blocked, "starting SCC generation".into()),
                );
            }
        }
        for entry in &active {
            let pending = || {
                entry
                    .slots
                    .iter()
                    .filter(|slot| {
                        slot.outcome.is_none()
                            && entry
                                .members
                                .iter()
                                .any(|name| name.as_str() == slot.member)
                    })
                    .map(|slot| JobId::new(slot.job_id))
            };
            if entry.members.iter().any(|name| replacing.contains(name)) {
                plan.retired.extend(pending());
                continue;
            }
            self.plan_scc_run(
                epoch, evaluation, path, states, result, now, &mut plan, entry, &active, &known,
            )
            .await?;
            if plan.followups.iter().any(|action|
                matches!(action, Followup::Stop(guard, ..) if guard.run == entry.run.version))
            {
                plan.retired.extend(pending());
            } else {
                plan.retained.extend(pending());
            }
        }
        // An unsupported/unsolved member remains in its existing dependency
        // status; eligible cycles must never fall through to ordinary enqueue.
        plan.gate_unowned(result, evaluation.expanded, &components);
        Ok(plan)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "one private solve over the check's immutable inputs"
    )]
    async fn plan_scc_run(
        &self,
        epoch: &SchedulerEpoch,
        public: &Evaluation<'_, '_>,
        path: &[SchedulingTarget],
        states: &States,
        result: &mut CheckResult,
        now: time::OffsetDateTime,
        plan: &mut Plan,
        active: &Active,
        all_active: &[Active],
        controlled: &BTreeSet<MultibuildName>,
    ) -> Result<()> {
        let Active {
            run,
            members,
            slots,
        } = active;
        let target = public.target;
        let prepared = public.prepared;
        let guard = Guard {
            run: run.version,
            stable: plan.stable,
        };
        for name in members {
            plan.managed.insert(name.clone());
            if matches!(result.decisions.get(name), Some(Decision::Build(_))) {
                suppress(result, public.expanded, name, blocked(name, run));
            } else {
                result.notready.insert(
                    public
                        .expanded
                        .source_names
                        .get(name)
                        .unwrap_or(name)
                        .clone(),
                );
                if result.state == RepoStateCode::Finished {
                    result.state = RepoStateCode::Blocked;
                }
            }
        }
        if members
            .iter()
            .any(|name| !prepared.packages.contains_key(name) || public.imports.contains_key(name))
            || public.expanded.format != RepositoryFormat::Rpm
        {
            plan.followups.push(Followup::Stop(
                guard,
                ledger::Stop::GraphChanged,
                json!({"first_difference":"a member left the supported target"}),
            ));
            return Ok(());
        }
        let snapshot = self
            .storage
            .scc_snapshot(
                &prepared.target,
                &epoch_wire(epoch),
                Some(run_wire(run.version)),
            )
            .await
            .map_err(storage_error)?;
        if snapshot.stable != plan.stable || snapshot.candidate != run.candidate_view {
            return Err(CheckConflict::new(ConflictCause::Snapshot).into());
        }
        let overlay =
            CandidateOverlay::load(&self.storage, &self.pool, target, prepared, &snapshot).await?;
        let mut expanded = expand_candidate(prepared, &overlay.overlay())?;
        let selections = {
            let mut conn = self.pool.acquire().await?;
            expanded
                .resolve_candidate_inputs(&mut conn, path, |name| {
                    public.current_jobs.contains_key(name)
                })
                .await?
        };
        let candidate = Evaluation {
            target,
            prepared,
            expanded: &expanded,
            previous: public.previous,
            metadata: public.metadata,
            current_jobs: public.current_jobs,
            refresh: public.refresh,
            deps: dependencies(&expanded, path, states),
            imports: public.imports,
            candidate: Some(&snapshot),
        };
        let (mut decisions, mut compared, _) = candidate.decide(self, now).await?;
        drop(candidate);
        let mut current_members = BTreeSet::new();
        let mut successors = Vec::new();
        let mut owners = BTreeSet::from([run.version.id]);
        for cycle in &expanded.sccs {
            if cycle.iter().any(|name| members.contains(name)) {
                let mut cycle = cycle.clone();
                cycle.sort_unstable();
                current_members.extend(cycle.iter().cloned());
                for other in all_active {
                    if other.members.iter().any(|name| cycle.contains(name)) {
                        owners.insert(other.run.version.id);
                    }
                }
                successors.push(topology(&expanded, cycle)?);
            }
        }
        let unsafe_graph = current_members.iter().any(|name| {
            controlled.contains(name)
                && !all_active.iter().any(|entry| entry.members.contains(name))
        }) || all_active.iter().any(|entry| {
            owners.contains(&entry.run.version.id)
                && entry.run.version.generation != run.version.generation
        });
        if unsafe_graph {
            plan.followups.push(Followup::Stop(
                guard,
                ledger::Stop::GraphChanged,
                json!({"first_difference":"component cannot inherit one generation"}),
            ));
            return Ok(());
        }
        if owners.len() == 1 || owners.first() == Some(&run.version.id) {
            let mut prior = Vec::new();
            for entry in all_active
                .iter()
                .filter(|entry| owners.contains(&entry.run.version.id))
            {
                prior.push(entry.run.version);
                for name in &entry.members {
                    if !current_members.contains(name) {
                        successors.push(topology(&expanded, vec![name.clone()])?);
                    }
                }
            }
            if successors.len() != 1
                || successors[0].key != run.component
                || successors[0].graph_hash != run.graph_hash
            {
                plan.followups.push(Followup::Reconcile(prior, successors));
                return Ok(());
            }
        } else {
            return Ok(());
        }
        if run.base_view != plan.stable {
            plan.followups.push(Followup::Rebase(run.version));
            return Ok(());
        }
        let mut member_inputs = Vec::with_capacity(members.len());
        let mut first_difference = None;
        for name in members {
            let current = slots
                .iter()
                .find(|slot| slot.member == name.as_str() && slot.wave == run.wave);
            let latest = slots.iter().rev().find(|slot| {
                slot.member == name.as_str() && slot.outcome.as_deref() == Some("succeeded")
            });
            let failed = slots.iter().any(|slot| {
                slot.member == name.as_str() && slot.outcome.as_deref() == Some("failed")
            });
            let selected = selections.get(name).map_or(&[][..], Vec::as_slice);
            let mode = target.rebuild.unwrap_or(RebuildMode::Transitive);
            let provider = if mode == RebuildMode::Local {
                None
            } else if let Some(latest) = latest
                && let Some(info) = build_info(&expanded, name)
            {
                self.scc_provider_difference(snapshot.shard, latest, info, selected)
                    .await?
            } else {
                None
            };
            if let Some(latest) = latest
                && let Some(package) = snapshot.packages.get(name)
                && let Some(samples) = plan
                    .checkpoint
                    .as_mut()
                    .map(|checkpoint| &mut checkpoint.outputs)
                && samples
                    .get(name)
                    .is_none_or(|sample| sample.last.job != latest.job_id)
            {
                let mut conn = self.pool.acquire().await?;
                let actual = ledger::actual_inputs(&mut conn, JobId::new(latest.job_id))
                    .await?
                    .context("settled SCC slot has no consumption history")?;
                let output = digest(
                    &package
                        .files
                        .iter()
                        .map(|file| (&file.filename, &file.sha256))
                        .collect::<BTreeMap<_, _>>(),
                )?;
                let current = OutputSample {
                    job: latest.job_id,
                    inputs: actual.sha256,
                    output,
                };
                let preceding = samples.remove(name).map(|old| {
                    let category = output_change(&old, &current);
                    tracing::debug!(
                        target = %prepared.target, %name, generation = run.version.generation.0,
                        wave = run.wave, category,
                        before = %old.last.output, after = %current.output,
                        binary = provider.as_deref().unwrap_or(""),
                        "SCC candidate output comparison"
                    );
                    old.last
                });
                samples.insert(
                    name.clone(),
                    RecentOutputs {
                        generation: run.version.generation.0,
                        last: current,
                        preceding,
                    },
                );
            }
            let seed_gap = run
                .policy
                .required_local_producers
                .iter()
                .filter(|selector| {
                    selector.target == prepared.target && members.contains(&selector.producer)
                })
                .any(|selector| {
                    let missing_local = &selector.producer == name
                        && !snapshot.packages.get(name).is_some_and(|package| {
                            package.files.iter().any(|file| file.package.is_some())
                        });
                    missing_local
                        || selected.iter().any(|input| {
                            let (prpa, producer) = match input {
                                wire::InputSelection::Fixed(input) => {
                                    (&input.prpa, &input.producer)
                                }
                                wire::InputSelection::Legacy(input) => {
                                    (&input.prpa, &input.producer)
                                }
                            };
                            prpa != &prepared.target
                                && producer.as_str() == selector.producer.as_str()
                        })
                });
            if seed_gap {
                first_difference
                    .get_or_insert_with(|| format!("{name}: bootstrap producer not replaced"));
            }
            if let Some(binary) = &provider {
                first_difference
                    .get_or_insert_with(|| format!("{name}: provider changed for {binary}"));
                if matches!(decisions.decisions.get(name), Some(Decision::Status(status)) if status.code == PackageCode::Succeeded)
                    && !expanded.build_errors.contains_key(name)
                    && let Some(info) = build_info(&expanded, name)
                {
                    let source = info
                        .verifymd5
                        .as_ref()
                        .or(info.srcmd5.as_ref())
                        .context("missing SCC source")?;
                    let requests = BTreeMap::from([(
                        name.clone(),
                        MetaRequest {
                            source,
                            dependencies: &info.build_dependencies,
                            subpackages: &info.subpackages,
                            force_generate: true,
                            ignore_previous: false,
                        },
                    )]);
                    let check = self
                        .metadata
                        .compare_candidate(
                            &self.pool,
                            target,
                            MetaBatch {
                                requests: &requests,
                                previous: &QuickChecks::new(),
                                summaries: &public.metadata.summaries,
                                formats: &public.metadata.formats,
                                now,
                                format: expanded.format,
                            },
                            &snapshot,
                        )
                        .await?
                        .remove(name)
                        .context("missing SCC provider comparison")??;
                    compared.insert(name.clone(), check);
                    decisions.decisions.insert(
                        name.clone(),
                        Decision::Build(JobRequest {
                            reason: RebuildReason::MetaChange,
                            packagechange: vec![PackageChange {
                                change: ChangeKind::Md5sum,
                                key: binary.clone(),
                            }],
                        }),
                    );
                }
            }
            let decision = decisions.decisions.get(name);
            let status = match &decision {
                Some(Decision::Status(status)) => Some(&status.code),
                _ => None,
            };
            let runnable = matches!(decision, Some(Decision::Build(_)));
            if let Some(Decision::Build(request)) = decision {
                first_difference.get_or_insert_with(|| {
                    request.packagechange.first().map_or_else(
                        || format!("{name}: {}", request.reason.as_str()),
                        |change| format!("{name}: {}", change.key),
                    )
                });
            }
            let state = if failed {
                wave::MemberState::Failed
            } else if current.is_some_and(|slot| slot.outcome.is_none())
                || status == Some(&PackageCode::Scheduled)
            {
                wave::MemberState::InFlight
            } else if status == Some(&PackageCode::Unresolvable) {
                wave::MemberState::Unresolved
            } else if !runnable && status != Some(&PackageCode::Succeeded) {
                wave::MemberState::Blocked
            } else if current.is_some() {
                wave::MemberState::Spent
            } else {
                wave::MemberState::Unspent
            };
            member_inputs.push(wave::Member {
                state,
                runnable,
                actual_diff: provider.map(|_| true),
                seed_gap,
            });
            if !runnable
                && let Some(status) = decisions.decisions.get(name)
                && !matches!(status, Decision::Status(status) if status.code == PackageCode::Succeeded)
            {
                suppress(result, public.expanded, name, status.clone());
            }
        }
        let wave_number = u32::try_from(run.wave)?;
        let limit = u32::from(run.policy.max_waves.get());
        let candidate_bytes = snapshot
            .packages
            .iter()
            .filter(|(name, _)| snapshot.changed.contains(*name))
            .flat_map(|(_, package)| &package.files)
            .map(|file| file.size)
            .fold(0_u64, u64::saturating_add);
        let diagnostic = || json!({"members": members.len(), "first_difference": first_difference, "candidate_bytes": candidate_bytes});
        let decision = wave::decide(wave_number, limit, &member_inputs);
        if let Some(checkpoint) = &mut plan.checkpoint {
            if decision == wave::Decision::Wait {
                let observed =
                    Progress::observe(&mut checkpoint.progress, run, now, self.scc_job_timeout);
                if let Some(stalled) = observed.stalled {
                    plan.stalled.push(stalled);
                }
                if let Some(remaining) = observed.remaining {
                    plan.scc_stall_due = Some(
                        plan.scc_stall_due
                            .map_or(remaining, |due| due.min(remaining)),
                    );
                }
            } else {
                checkpoint.progress.remove(&run.version.id);
            }
        }
        match decision {
            wave::Decision::Dispatch(indices) => {
                plan.runs.insert(run.version.id, run.version);
                for index in indices {
                    let name = &members[index];
                    let Some(Decision::Build(request)) = decisions.decisions.remove(name) else {
                        continue;
                    };
                    let selected = selections.get(name).map_or(&[][..], Vec::as_slice);
                    let info = expanded
                        .packages
                        .remove(name)
                        .and_then(|result| result.ok())
                        .context("SCC member missing buildinfo")?;
                    let inputs = self
                        .storage
                        .prepare_scc_selections(&prepared.target, selected)
                        .await
                        .map_err(storage_error)?;
                    plan.jobs.insert(
                        name.clone(),
                        PlannedJob {
                            evaluation: Some((
                                info,
                                compared
                                    .remove(name)
                                    .context("SCC member missing metadata")?,
                            )),
                            run: run.version.id,
                            inputs,
                            view: snapshot.candidate.or(snapshot.stable),
                        },
                    );
                    result
                        .decisions
                        .insert(name.clone(), Decision::Build(request));
                }
            }
            wave::Decision::Advance => plan.followups.push(Followup::Advance(guard)),
            wave::Decision::Limit => {
                plan.followups
                    .push(Followup::Stop(guard, ledger::Stop::Limit, diagnostic()))
            }
            wave::Decision::Failure => {
                plan.followups
                    .push(Followup::Stop(guard, ledger::Stop::Failed, diagnostic()))
            }
            wave::Decision::Promote => plan.followups.push(Followup::Promote(guard)),
            wave::Decision::Wait => {}
        }
        Ok(())
    }

    async fn scc_provider_difference(
        &self,
        shard: ShardId,
        latest: &SpentSlot,
        info: &BuildInfo,
        selected: &[wire::InputSelection],
    ) -> Result<Option<String>> {
        let mut tx = self.pool.begin().await?;
        let actual = ledger::actual_inputs(&mut tx, JobId::new(latest.job_id))
            .await?
            .context("settled SCC slot has no actual input reference")?;
        let pin = roots::pin_reader(&mut tx, &actual).await?;
        let pool = self.pool.clone();
        let storage = self.storage.clone();
        let recorded = tokio::spawn(async move {
            tx.commit().await?;
            let recorded = storage.scc_inputs(shard, &actual).await;
            roots::release_reader(&pool, pin).await?;
            Ok::<_, anyhow::Error>(recorded?)
        })
        .await??;
        for dep in info
            .build_dependencies
            .iter()
            .filter(|dep| dep.notmeta != Some(true))
        {
            let Some(name) = dep.name.as_deref() else {
                continue;
            };
            let old = recorded.iter().find(|input| input.name == name);
            let new = selected.iter().find_map(|input| match input {
                wire::InputSelection::Fixed(input) if input.name == name => {
                    Some((&input.prpa, &input.producer))
                }
                wire::InputSelection::Legacy(input) if input.name == name => {
                    Some((&input.prpa, &input.producer))
                }
                _ => None,
            });
            if old.map(|input| (&input.prpa, &input.producer)) != new {
                return Ok(Some(name.to_owned()));
            }
        }
        Ok(None)
    }
}

impl Plan {
    fn gate_unowned(
        &mut self,
        result: &mut CheckResult,
        expanded: &Expanded,
        components: &[Component],
    ) {
        for name in components.iter().flat_map(|component| &component.members) {
            if !self.managed.contains(name)
                && matches!(result.decisions.get(name), Some(Decision::Build(_)))
            {
                self.managed.insert(name.clone());
                suppress(
                    result,
                    expanded,
                    name,
                    wait_status(
                        PackageCode::Blocked,
                        "SCC generation has no available external input change".into(),
                    ),
                );
            }
        }
    }

    pub(super) fn manages(&self, name: &MultibuildName) -> bool {
        self.managed.contains(name)
    }

    pub(super) fn has_changes(&self) -> bool {
        self.activate.is_some()
            || !self.followups.is_empty()
            || !self.jobs.is_empty()
            || !self.stalled.is_empty()
    }

    pub(super) fn promotion_basis(
        &self,
        prepared: &Prepared,
        path: &[SchedulingTarget],
        sources: &crate::sources::JobSources<'_>,
    ) -> Option<wire::Promotion> {
        self.followups.iter().find_map(|action| {
            let Followup::Promote(guard) = action else {
                return None;
            };
            Some(wire::Promotion {
                guard: guard_wire(*guard),
                repositories: path
                    .iter()
                    .zip(&prepared.solv)
                    .map(|(repo, snapshot)| (repo.target.repository_id, snapshot.generation))
                    .collect(),
                source_heads: sources.promotion_heads(),
                configs: prepared.configs.clone(),
            })
        })
    }

    pub(super) fn keeps_job(&self, job: JobId) -> bool {
        self.retained.contains(&job)
    }

    pub(super) fn retires_job(&self, job: JobId) -> bool {
        self.retired.contains(&job)
    }

    pub(super) fn take_job_info(&mut self, name: &MultibuildName) -> Option<(BuildInfo, Compared)> {
        self.jobs.get_mut(name)?.evaluation.take()
    }

    pub(super) fn checkpoint(&self, previous: &Value, next: &mut Value) -> Result<()> {
        if let Some(checkpoint) = &self.checkpoint {
            next["scc"] = serde_json::to_value(checkpoint)?;
        }
        if let Some(operators) = previous.get("scc_operator_events") {
            next["scc_operator_events"] = operators.clone();
        }
        Ok(())
    }

    pub(super) fn bounded_job(&self, name: &MultibuildName) -> Option<BoundedJob<'_>> {
        let job = self.jobs.get(name)?;
        Some(BoundedJob {
            guard: Guard {
                run: self.runs[&job.run],
                stable: self.stable,
            },
            input_view: job.view,
            actual: job.inputs.reference(),
        })
    }

    pub(super) async fn bind(
        &mut self,
        tx: &mut PgTransaction<'_>,
        name: &MultibuildName,
        version: Option<RunVersion>,
    ) -> Result<()> {
        if let Some(job) = self.jobs.get(name) {
            anyhow::ensure!(
                roots::release_prepare(tx, PreparePinId(job.inputs.pin_id())).await?,
                CheckConflict::new(ConflictCause::Snapshot)
            );
            if let Some(version) = version {
                self.runs.insert(job.run, version);
                self.recheck = true;
            }
        }
        Ok(())
    }

    pub(super) async fn apply(
        &mut self,
        tx: &mut PgTransaction<'_>,
        epoch: &SchedulerEpoch,
        target: &SchedulingTarget,
    ) -> Result<()> {
        for stalled in &self.stalled {
            let current = ledger::read_run(tx, &target.target, stalled.run.id).await?;
            anyhow::ensure!(current.is_some_and(|run| run.version == stalled.run && run.state == RunState::Running),
                CheckConflict::new(ConflictCause::Snapshot));
        }
        if let Some(activate) = self.activate.take() {
            let events: Vec<_> = activate.causes.iter().map(String::as_str).collect();
            let components: Vec<_> = activate
                .components
                .iter()
                .map(|component| ledger::Component {
                    key: &component.key,
                    graph_hash: &component.graph_hash,
                    members: &component.members,
                    candidate: None,
                })
                .collect();
            let result = ledger::start(
                tx,
                epoch,
                &target.target,
                ledger::Start {
                    events: &events,
                    policy_revision: activate.policy.revision,
                    stable: self.stable,
                    replaces: &activate.replaced,
                    components: &components,
                },
            )
            .await
            .map_err(db_error)?;
            if let ledger::Started::New(_, runs) = result {
                self.started = runs.len();
                self.recheck = true;
            }
            // A duplicate was already durably accepted. Conflicts abort the
            // surrounding transaction and keep the previous checkpoint.
            if let Some(checkpoint) = &mut self.checkpoint {
                for name in activate
                    .components
                    .iter()
                    .flat_map(|component| &component.members)
                {
                    checkpoint.pending.remove(name);
                }
            }
        }
        let mut remote = Vec::new();
        for action in self.followups.drain(..) {
            match action {
                Followup::Advance(guard) => {
                    ledger::advance(tx, epoch, &target.target, guard)
                        .await
                        .map_err(db_error)?;
                    self.recheck = true;
                }
                Followup::Stop(guard, stop, diagnostic) => {
                    let run = ledger::read_run(tx, &target.target, guard.run.id)
                        .await?
                        .ok_or_else(|| CheckConflict::new(ConflictCause::Snapshot))?;
                    let state = ledger::stop(tx, epoch, &target.target, guard, stop, &diagnostic)
                        .await
                        .map_err(db_error)?;
                    self.stopped.push((state, run.wave.try_into()?));
                    self.recheck = true;
                }
                action => remote.push(action),
            }
        }
        self.followups = remote;
        Ok(())
    }

    pub(super) async fn finish(
        mut self,
        checker: &Checker,
        epoch: &SchedulerEpoch,
        target: &Prpa,
        promotion: Option<wire::Promotion>,
    ) -> Result<(bool, usize)> {
        for stalled in self.stalled {
            stalled.emit(target);
        }
        if self.started > 0 {
            metrics::counter!("scc_runs_total", "mode" => "bounded", "outcome" => "started")
                .increment(self.started as u64);
        }
        for (state, wave) in self.stopped {
            metrics::counter!("scc_runs_total", "mode" => "bounded", "outcome" => state.as_str())
                .increment(1);
            metrics::histogram!("scc_waves").record(f64::from(wave));
        }
        for (_, job) in std::mem::take(&mut self.jobs) {
            if let Err(error) = job.inputs.release().await {
                tracing::warn!(%error, "could not confirm SCC prepare cleanup");
            }
        }
        let epoch = epoch_wire(epoch);
        // Each successful remote operation invalidates the snapshot used to
        // plan the other actions. Re-solve before applying another one.
        if let Some(action) = self.followups.into_iter().next() {
            match action {
                Followup::Promote(_) => {
                    let promotion = promotion.context("missing checked SCC publication inputs")?;
                    checker
                        .storage
                        .promote_scc(target, &epoch, &promotion)
                        .await
                        .map_err(storage_error)?;
                    metrics::counter!("scc_runs_total", "mode" => "bounded", "outcome" => "stable")
                        .increment(1);
                }
                Followup::Rebase(run) => {
                    checker
                        .storage
                        .rebase_scc_candidate(target, &epoch, run_wire(run), self.stable)
                        .await
                        .map_err(storage_error)?;
                }
                Followup::Reconcile(old, successors) => {
                    let old: Vec<_> = old.into_iter().map(run_wire).collect();
                    let successors: Vec<_> = successors
                        .into_iter()
                        .map(|next| wire::Component {
                            key: next.key,
                            graph_hash: next.graph_hash,
                            members: next
                                .members
                                .into_iter()
                                .map(|name| name.to_string())
                                .collect(),
                        })
                        .collect();
                    checker
                        .storage
                        .reconcile_scc(target, &epoch, self.stable, &old, &successors)
                        .await
                        .map_err(storage_error)?;
                }
                Followup::Advance(_) | Followup::Stop(..) => unreachable!("PG action not applied"),
            }
            self.recheck = true;
        }
        Ok((self.recheck, self.held))
    }
}
