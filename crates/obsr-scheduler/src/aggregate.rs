//! Resolve aggregate definitions and hand registered imports to the repository owner.

mod manifest;
mod proof;

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    sync::Arc,
};

use anyhow::{Context as _, Result};
use obsr_db::{
    build::{
        BuildError, SchedulerEpoch, Target,
        aggregate::{AggregateInput, AggregateOptions, AggregateSelector, PgAggregateInputs},
        binaries::{BinaryRepository, PgBinaries},
        jobs::CancelMode,
        prpa_state::PackageStatus,
        scheduling::{
            PackageBuildInput, SchedulingTarget, list_scheduling_targets, list_target_jobs,
            load_project_build_inputs,
        },
        transfers::{
            FrozenConditions, PgTransfers, TargetSelection, TransferError, TransferInput,
            TransferPlan, TransferTarget,
        },
    },
    source::revisions::{PgSources, RevisionSelector, SourceRepository as _},
};
use obsr_model::types::{
    Arch, MultibuildName, PackageCode, ProjectName, Prp, Prpa, Sha256, TransferKind, TransferState,
};
use obsr_storage_client::{ShardId, StorageClient};
use serde_json::Value;
use sha2::{Digest as _, Sha256 as Hasher};
use sqlx::PgPool;

use crate::{
    conflict::{CheckConflict, ConflictCause},
    core::LinkOrigin,
    sources::{AggregateSource, Prepared, PreparedPackage, Sources, base_name},
};

pub(crate) use manifest::{Definition, MAX_BYTES};
pub use proof::check_aggregate_conditions;
pub(crate) use proof::live_release;

// Bound graph traversal across independently uploaded manifests.
const MAX_GRAPH_NODES: usize = 1024;
const MAX_RESOLVED_INPUTS: usize = 4096;

#[derive(Default)]
pub(crate) struct Evaluation {
    pub(crate) statuses: BTreeMap<MultibuildName, PackageStatus>,
    pub(crate) projects: BTreeSet<ProjectName>,
    pub(crate) definitions: BTreeSet<MultibuildName>,
    pub(crate) committed: BTreeMap<MultibuildName, i64>,
    pub(crate) work: BTreeMap<MultibuildName, Work>,
}

pub(crate) struct Work {
    plan: TransferPlan,
    frozen: FrozenConditions,
    facts: proof::Conditions,
    shard: ShardId,
}

impl Work {
    async fn freeze(
        pool: &PgPool,
        mut plan: TransferPlan,
        facts: proof::Conditions,
        shard: ShardId,
    ) -> Result<Self, TransferError> {
        let target = Target {
            repository_id: plan.targets[0].repository_id,
            arch: plan.targets[0].arch.clone(),
        };
        let mut tx = pool
            .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .await?;
        let mut frozen = PgTransfers
            .freeze(
                &mut tx,
                &plan,
                TargetSelection::Explicit(vec![target.clone()]),
            )
            .await?;
        if frozen.policy_digest(&plan.targets[0]).is_some() {
            // An installable archive gets new detached signatures under the
            // destination's policy. A retained sidecar would attest old bytes.
            let mut changed = false;
            for input in &mut plan.inputs {
                let count = input.files.len();
                input
                    .files
                    .retain(|file| !proof::detached_signature(file.filename.as_str()));
                changed |= count != input.files.len();
            }
            if changed {
                plan.inputs.retain(|input| !input.files.is_empty());
                plan.targets[0].inputs = (0..plan.inputs.len()).collect();
                frozen = PgTransfers
                    .freeze(&mut tx, &plan, TargetSelection::Explicit(vec![target]))
                    .await?;
            }
        }
        plan.targets[0].policy_digest = frozen.policy_digest(&plan.targets[0]).cloned();
        tx.commit().await?;
        Ok(Self {
            plan,
            frozen,
            facts,
            shard,
        })
    }

    pub(crate) async fn execute(
        self,
        pool: &PgPool,
        storage: &StorageClient,
        epoch: &SchedulerEpoch,
    ) -> Result<()> {
        let Self {
            plan,
            frozen,
            facts,
            shard,
        } = self;
        // Registration is idempotent and owns a separate transaction. Keep
        // the scheduling epoch fenced until the durable work is registered.
        let mut guard = pool.begin().await?;
        epoch.fence(&mut guard).await?;
        let transfer = PgTransfers
            .register(pool, plan, frozen, serde_json::to_value(facts)?)
            .await
            .map_err(transfer_error)?;
        guard.commit().await?;
        if transfer.state != TransferState::Committed {
            storage.execute_transfer(shard, transfer.id).await?;
        }
        Ok(())
    }
}

fn transfer_error(error: TransferError) -> anyhow::Error {
    match error {
        TransferError::Conflict | TransferError::WriterBusy => {
            CheckConflict::new(ConflictCause::Generation).into()
        }
        error => error.into(),
    }
}

#[derive(Clone)]
struct Selection {
    repo: Arc<SchedulingTarget>,
    edge: AggregateInput,
    binary_arches: Vec<Arch>,
}

struct Resolved {
    inputs: Vec<Selection>,
    missing: Option<String>,
}

type Node = (i64, Arch, MultibuildName);

struct Frame {
    node: Node,
    inputs: std::vec::IntoIter<Selection>,
    children: std::vec::IntoIter<(Node, Arc<SchedulingTarget>, Arc<Definition>)>,
}

impl Frame {
    fn new(node: Node, inputs: Vec<Selection>) -> Self {
        Self {
            node,
            inputs: inputs.into_iter(),
            children: Vec::new().into_iter(),
        }
    }
}

type Catalog = BTreeMap<Prp, Arc<SchedulingTarget>>;

struct Planner<'a> {
    pool: &'a PgPool,
    storage: &'a StorageClient,
    sources: &'a Sources,
    catalogs: BTreeMap<Arch, Catalog>,
    projects: BTreeMap<i64, Vec<PackageBuildInput>>,
    visibility: BTreeMap<i64, Vec<obsr_db::source::meta::FlagSpec>>,
    active: BTreeMap<(i64, Arch), BTreeSet<MultibuildName>>,
    prepared_sources: BTreeMap<i64, Arc<AggregateSource>>,
}

impl Planner<'_> {
    async fn resolve(
        &mut self,
        target: &SchedulingTarget,
        definition: &Definition,
        projects: &mut BTreeSet<ProjectName>,
    ) -> Result<Resolved> {
        let mut result = Resolved {
            inputs: Vec::new(),
            missing: None,
        };
        for entry in &definition.entries {
            if entry
                .arch
                .as_ref()
                .is_some_and(|arch| arch != &target.target.arch)
            {
                continue;
            }
            let project = entry.project.as_ref().unwrap_or(&target.project);
            projects.insert(project.clone());
            let arch = entry.source_arch.as_ref().unwrap_or(&target.target.arch);
            if !self.catalogs.contains_key(arch) {
                let mut conn = self.pool.acquire().await?;
                let catalog = list_scheduling_targets(&mut conn, arch)
                    .await?
                    .into_iter()
                    .map(|repo| {
                        (
                            Prp::new(repo.project.clone(), repo.repository.clone()),
                            Arc::new(repo),
                        )
                    })
                    .collect();
                self.catalogs.insert(arch.clone(), catalog);
            }
            let catalog = &self.catalogs[arch];
            let mut maps = entry
                .repositories
                .iter()
                .filter(|mapping| {
                    mapping
                        .target
                        .as_ref()
                        .is_none_or(|repo| repo == &target.repository)
                })
                .peekable();
            let fallback = maps.peek().is_none().then_some(&target.repository);
            let repos = maps
                .filter_map(|mapping| mapping.source.as_ref())
                .chain(fallback);
            for repository in repos {
                let prp = Prp::new(project.clone(), repository.clone());
                let Some(repo) = catalog.get(&prp) else {
                    result.missing.get_or_insert_with(|| {
                        format!("missing aggregate repository {prp}/{arch}")
                    });
                    continue;
                };
                if repo.project_id != target.project_id {
                    if !self.visibility.contains_key(&repo.project_id) {
                        let mut conn = self.pool.acquire().await?;
                        let flags = proof::repository_flags(&mut conn, repo.project_id).await?;
                        self.visibility.insert(repo.project_id, flags);
                    }
                    if !proof::accessible(repo, &self.visibility[&repo.project_id]) {
                        result.missing.get_or_insert_with(|| {
                            format!("missing aggregate repository {prp}/{arch}")
                        });
                        continue;
                    }
                }
                let selectors = entry
                    .packages
                    .iter()
                    .cloned()
                    .map(AggregateSelector::Package)
                    .chain(
                        entry
                            .packages
                            .is_empty()
                            .then_some(AggregateSelector::Repository),
                    );
                for selector in selectors {
                    if result.inputs.len() == MAX_RESOLVED_INPUTS {
                        return Ok(Resolved {
                            inputs: Vec::new(),
                            missing: Some("aggregate resolves to too many inputs".into()),
                        });
                    }
                    result.inputs.push(Selection {
                        repo: Arc::clone(repo),
                        edge: AggregateInput {
                            source: repo.target.clone(),
                            selector,
                            binaries: entry.binaries.iter().map(ToString::to_string).collect(),
                            options: AggregateOptions {
                                no_sources: entry.no_sources.is_some(),
                                no_updateinfo: entry.no_updateinfo.is_some(),
                                resign: definition.resign,
                            },
                        },
                        binary_arches: entry.binary_arches.clone(),
                    });
                }
            }
        }
        Ok(result)
    }

    async fn candidates(&mut self, selection: &Selection) -> Result<Candidates> {
        let repo = &selection.repo;
        if !self.projects.contains_key(&repo.project_id) {
            let mut conn = self.pool.acquire().await?;
            let packages = load_project_build_inputs(&mut conn, repo.project_id)
                .await?
                .ok_or_else(|| CheckConflict::new(ConflictCause::Source))?
                .packages;
            self.projects.insert(repo.project_id, packages);
        }
        let names = match &selection.edge.selector {
            AggregateSelector::Package(name) => Some((name, base_name(name)?)),
            AggregateSelector::Repository => None,
        };
        let packages = &self.projects[&repo.project_id];
        let mut candidates = Vec::new();
        for package in packages {
            if names.is_some_and(|(_, base)| base != package.package.as_str()) {
                continue;
            }
            if !self.prepared_sources.contains_key(&package.package_id) {
                let prepared = self
                    .sources
                    .aggregate_source(self.pool, repo, package.clone())
                    .await?;
                self.prepared_sources
                    .insert(package.package_id, Arc::new(prepared));
            }
            let source = &self.prepared_sources[&package.package_id];
            if let Some((name, _)) = names {
                return Ok(if source.names.contains(name) {
                    Candidates::Found(vec![(name.clone(), Arc::clone(source))])
                } else if source.package.source_error().is_some() {
                    Candidates::Waiting
                } else if name.as_str() == package.package.as_str() {
                    // The base exists, but _multibuild excludes the empty flavor.
                    Candidates::Found(Vec::new())
                } else {
                    Candidates::Missing
                });
            }
            candidates.extend(
                source
                    .names
                    .iter()
                    .map(|name| (name.clone(), Arc::clone(source))),
            );
        }
        Ok(if names.is_some() {
            Candidates::Missing
        } else {
            Candidates::Found(candidates)
        })
    }

    async fn cycle(
        &mut self,
        target: &SchedulingTarget,
        producer: &MultibuildName,
        selections: &[Selection],
        projects: &mut BTreeSet<ProjectName>,
    ) -> Result<Option<&'static str>> {
        let mut done = BTreeSet::new();
        let mut active = BTreeSet::new();
        let key = (
            target.target.repository_id,
            target.target.arch.clone(),
            producer.clone(),
        );
        active.insert(key.clone());
        let mut stack = vec![Frame::new(key, selections.to_vec())];
        while let Some(frame) = stack.last_mut() {
            if let Some((child, repo, definition)) = frame.children.next() {
                if active.contains(&child) {
                    return Ok(Some("aggregate dependency cycle"));
                }
                if done.contains(&child) {
                    continue;
                }
                if active.len() + done.len() >= MAX_GRAPH_NODES {
                    return Ok(Some("aggregate dependency graph is too large"));
                }
                let next = self.resolve(&repo, &definition, projects).await?;
                active.insert(child.clone());
                stack.push(Frame::new(child, next.inputs));
                continue;
            }
            if let Some(selection) = frame.inputs.next() {
                if let Candidates::Found(candidates) = self.candidates(&selection).await? {
                    let repo = &selection.repo;
                    frame.children = candidates
                        .into_iter()
                        .filter_map(|(name, source)| {
                            let definition = source.package.aggregate.as_ref()?;
                            let key = (repo.target.repository_id, repo.target.arch.clone(), name);
                            Some((key, Arc::clone(repo), Arc::clone(definition)))
                        })
                        .collect::<Vec<_>>()
                        .into_iter();
                }
                continue;
            }
            active.remove(&frame.node);
            done.insert(frame.node.clone());
            stack.pop();
        }
        Ok(None)
    }
}

enum Candidates {
    Found(Vec<(MultibuildName, Arc<AggregateSource>)>),
    Missing,
    Waiting,
}

pub(crate) async fn evaluate(
    pool: &PgPool,
    storage: &StorageClient,
    sources: &Sources,
    epoch: &SchedulerEpoch,
    target: &SchedulingTarget,
    prepared: &Prepared,
    previous: &Value,
) -> Result<Evaluation> {
    let mut evaluation = Evaluation::default();
    let mut planner = Planner {
        pool,
        storage,
        sources,
        catalogs: BTreeMap::new(),
        projects: BTreeMap::new(),
        visibility: BTreeMap::new(),
        active: BTreeMap::new(),
        prepared_sources: BTreeMap::new(),
    };
    let packages = &prepared.packages;
    let mut declarations = Vec::new();
    let mut edges = BTreeMap::new();
    for (name, package) in packages {
        let Some(definition) = &package.aggregate else {
            continue;
        };
        if package.origin != LinkOrigin::Own {
            evaluation.statuses.insert(
                name.clone(),
                broken("aggregate requires a local source package"),
            );
            continue;
        }
        let resolved = planner
            .resolve(target, definition, &mut evaluation.projects)
            .await?;
        let base = base_name(name)?.parse()?;
        evaluation.definitions.insert(base);
        let package_id = package.producer_id()?;
        edges.entry(package_id).or_insert_with(|| {
            (
                package,
                resolved
                    .inputs
                    .iter()
                    .map(|input| input.edge.clone())
                    .collect::<Vec<_>>(),
            )
        });
        declarations.push((name, package, resolved));
    }
    // Effective `_link` contents can change without a new definition revision.
    // Clear a previously recorded group even when the new tree has no valid manifest.
    if let Some(old) = previous.get("aggregate_definitions") {
        let old: BTreeSet<MultibuildName> = serde::Deserialize::deserialize(old)?;
        for name in old.difference(&evaluation.definitions) {
            if let Some(package) = packages
                .get(name)
                .filter(|p| p.origin == LinkOrigin::Own && p.revision.is_some())
            {
                edges
                    .entry(package.producer_id()?)
                    .or_insert((package, Vec::new()));
            }
        }
    }
    if !edges.is_empty() {
        let mut tx = pool.begin().await?;
        epoch.fence(&mut tx).await?;
        for (id, (package, expected)) in edges {
            let revision = head(&mut tx, id, package).await?;
            let old = PgAggregateInputs
                .list(&mut tx, revision, &target.target)
                .await?;
            if old != expected {
                PgAggregateInputs
                    .replace(&mut tx, epoch, revision, &target.target, &expected)
                    .await?;
            }
        }
        tx.commit().await?;
    }
    let (excluded, only) = crate::expand::build_filters(&prepared.config);
    for (name, package, resolved) in declarations {
        let status = if !proof::allowed(target, &prepared.project_flags, &package.flags)
            || excluded.contains(name.as_str())
            || (!only.is_empty() && !only.contains(name.as_str()))
        {
            // Core applies the same gate before consulting this status.
            status(PackageCode::Excluded, None)
        } else if let Some(missing) = resolved.missing {
            broken(missing)
        } else if resolved.inputs.is_empty() {
            status(PackageCode::Excluded, None)
        } else if let Some(cycle) = planner
            .cycle(target, name, &resolved.inputs, &mut evaluation.projects)
            .await?
        {
            broken(cycle)
        } else {
            match planner
                .plan(target, name, package, &resolved.inputs)
                .await?
            {
                Readiness::Status(status) => status,
                Readiness::Committed(id) => {
                    evaluation.committed.insert(name.clone(), id);
                    status(PackageCode::Succeeded, None)
                }
                Readiness::Ready(work) => {
                    evaluation.work.insert(name.clone(), *work);
                    blocked("aggregate import pending")
                }
            }
        };
        evaluation.statuses.insert(name.clone(), status);
    }
    Ok(evaluation)
}

enum Readiness {
    Ready(Box<Work>),
    Committed(i64),
    Status(PackageStatus),
}

impl Planner<'_> {
    async fn plan(
        &mut self,
        destination: &SchedulingTarget,
        name: &MultibuildName,
        definition: &PreparedPackage,
        selections: &[Selection],
    ) -> Result<Readiness> {
        let mut inputs = Vec::new();
        let mut files = BTreeMap::new();
        let mut links = definition.aggregate_links().to_vec();
        let srcmd5 = definition
            .srcmd5
            .as_ref()
            .context("aggregate has no effective tree")?;
        let mut waiting = None;
        let mut selection_keys = Vec::new();
        for (position, selection) in selections.iter().enumerate() {
            let exact = match &selection.edge.selector {
                AggregateSelector::Package(name) => Some(name),
                AggregateSelector::Repository => None,
            };
            let repo = &selection.repo;
            let prpa = to_prpa(repo);
            let candidates = match self.candidates(selection).await? {
                Candidates::Found(candidates) => candidates,
                Candidates::Missing => {
                    return Ok(Readiness::Status(broken(format!(
                        "missing aggregate package {prpa}/{}",
                        exact.context("missing exact selector")?,
                    ))));
                }
                Candidates::Waiting => {
                    waiting.get_or_insert_with(|| format!("waiting for aggregate source {prpa}"));
                    continue;
                }
            };
            let source_target = (repo.target.repository_id, repo.target.arch.clone());
            if let std::collections::btree_map::Entry::Vacant(entry) =
                self.active.entry(source_target.clone())
            {
                let mut conn = self.pool.acquire().await?;
                let jobs = list_target_jobs(&mut conn, &repo.target).await?;
                entry.insert(
                    jobs.into_iter()
                        .filter_map(|job| {
                            (job.cancel_mode != Some(CancelMode::Discard))
                                .then_some(job.package_name)
                        })
                        .collect(),
                );
            }
            for (producer, source) in candidates {
                let selected = proof::input(
                    self.pool,
                    self.storage,
                    repo,
                    selection,
                    &producer,
                    &source.package,
                    self.active[&source_target].contains(&producer),
                )
                .await?;
                let proof::Input::Selected(mut input) = selected else {
                    if matches!(selected, proof::Input::Waiting) {
                        waiting.get_or_insert_with(|| {
                            format!("waiting for aggregate input {prpa}/{producer}")
                        });
                    }
                    continue;
                };
                links.extend_from_slice(source.package.aggregate_links());
                let mut collision = None;
                input.files.retain(|file| {
                    if let Some(other) = files.get(&file.filename) {
                        if other != &file.sha256 {
                            collision =
                                Some(format!("conflicting aggregate output {}", file.filename));
                        }
                        false
                    } else {
                        files.insert(file.filename.clone(), file.sha256.clone());
                        true
                    }
                });
                if let Some(conflict) = collision {
                    return Ok(Readiness::Status(broken(conflict)));
                }
                if !input.files.is_empty() {
                    inputs.push(input);
                    selection_keys.push(position);
                }
            }
        }
        if let Some(waiting) = waiting {
            return Ok(Readiness::Status(blocked(waiting)));
        }
        if inputs.is_empty() {
            return Ok(Readiness::Status(status(PackageCode::Excluded, None)));
        }
        let mut conn = self.pool.acquire().await?;
        let package_id = definition.producer_id()?;
        let revision = head(&mut conn, package_id, definition).await?;
        let generation = PgBinaries
            .full_generation(&mut conn, &destination.target)
            .await?;
        let facts =
            proof::Conditions::capture(&mut conn, destination, package_id, srcmd5, links).await?;
        drop(conn);
        let shard = ShardId(destination.repo_shard_id);
        let mut plan = TransferPlan {
            kind: TransferKind::Aggregate,
            source_package_id: package_id,
            source_revision_id: revision,
            actor: "scheduler".parse()?,
            targets: vec![TransferTarget {
                repository_id: destination.target.repository_id,
                arch: destination.target.arch.clone(),
                producer: name.clone(),
                package_id: Some(package_id),
                head_id: Some(revision),
                generation,
                inputs: (0..inputs.len()).collect(),
                policy_digest: None,
            }],
            inputs,
        };
        if let Some(view) = self
            .storage
            .transfer_view(shard, &to_prpa(destination), name)
            .await?
        {
            let prior = PgTransfers.get(self.pool, view.transfer_id).await?;
            if let Some(old) = prior.plan.targets.iter().find(|old| {
                old.repository_id == destination.target.repository_id
                    && old.arch == destination.target.arch
                    && &old.producer == name
            }) {
                key_inputs(
                    &mut plan.inputs,
                    selections,
                    &selection_keys,
                    &facts,
                    old.generation,
                )?;
                if prior.state == TransferState::Committed
                    && prior.attempt == view.attempt
                    && prior.plan.kind == TransferKind::Aggregate
                    && prior.plan.source_package_id == package_id
                    && prior.plan.source_revision_id == revision
                    && proof::same_inputs(
                        &plan.inputs,
                        &prior.plan.inputs,
                        old.policy_digest.is_some(),
                    )
                    && proof::current_policy(self.pool, &plan, old).await?
                    && proof::view_is_live(self.pool, destination, name, view, package_id, revision)
                        .await?
                {
                    return Ok(Readiness::Committed(view.transfer_id));
                }
            }
        }
        key_inputs(
            &mut plan.inputs,
            selections,
            &selection_keys,
            &facts,
            generation,
        )?;
        match Work::freeze(self.pool, plan, facts, shard).await {
            Ok(work) => Ok(Readiness::Ready(Box::new(work))),
            Err(TransferError::Conflict) => Ok(Readiness::Status(blocked(
                "aggregate signing or repository configuration prevents import",
            ))),
            Err(error) => Err(error.into()),
        }
    }
}

fn key_inputs(
    inputs: &mut [TransferInput],
    selections: &[Selection],
    positions: &[usize],
    facts: &proof::Conditions,
    generation: i64,
) -> Result<()> {
    for (input, &position) in inputs.iter_mut().zip(positions) {
        let selection = &selections[position];
        let options = &selection.edge.options;
        input.selection = hash(&serde_json::to_vec(&(
            facts,
            generation,
            position,
            &selection.edge.binaries,
            &selection.binary_arches,
            options.no_sources,
            options.no_updateinfo,
            options.resign,
        ))?)?;
    }
    Ok(())
}

fn hash(bytes: &[u8]) -> Result<Sha256> {
    let mut digest = String::with_capacity(64);
    for byte in Hasher::digest(bytes) {
        write!(digest, "{byte:02x}").expect("writing to String cannot fail");
    }
    Ok(digest.try_into()?)
}

fn to_prpa(repo: &SchedulingTarget) -> Prpa {
    Prpa::new(
        repo.project.clone(),
        repo.repository.clone(),
        repo.target.arch.clone(),
    )
}

async fn head(conn: &mut sqlx::PgConnection, id: i64, package: &PreparedPackage) -> Result<i64> {
    let revision = package
        .revision
        .as_ref()
        .context("aggregate has no source revision")?;
    PgSources
        .get_revision(conn, id, RevisionSelector::Latest)
        .await?
        .filter(|head| head.rev == revision.rev && head.srcmd5 == revision.srcmd5)
        .map(|head| head.id)
        .ok_or_else(|| BuildError::Conflict.into())
}

fn status(code: PackageCode, details: Option<String>) -> PackageStatus {
    PackageStatus { code, details }
}

fn blocked(details: impl Into<String>) -> PackageStatus {
    status(PackageCode::Blocked, Some(details.into()))
}

fn broken(details: impl Into<String>) -> PackageStatus {
    status(PackageCode::Broken, Some(details.into()))
}
