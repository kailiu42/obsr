//! Orchestrate one dependency-ordered target check. The write transaction
//! starts only after source, repository, and metadata reads are complete.

mod projection;
mod scc;

use crate::{
    aggregate,
    conflict::{CheckConflict, ConflictCause},
    core::{
        CheckResult, Decision, Dependency, PackageInput, PrpaInput, Recipe,
        check::{BlockerSources, Blockers, checkpkgs_with_blockers},
        critical_path, flags,
        repo_state::{Publication, PublicationChanges, publication},
    },
    expand::{Expanded, expand},
    jobs::{QueuedConfig, Writer},
    meta::{Compared, MetaBatch, MetaRequest, MetaSnapshot, Metadata, QuickChecks},
    policy::{self, PackageSigning, ResolvedKey},
    sources::{Prepared, SetupError, Sources, base_name},
};
use anyhow::{Context, Result, anyhow, bail};
use moka::future::Cache;
use obsr_buildrecipe::prjconf::{
    BuildConfigContext, ConfigLayer, SearchPath, concat_configs_for_arches, effective_format,
    read_config,
};
use obsr_db::{
    advisory,
    build::{
        BuildError, SchedulerEpoch,
        binaries::{BinaryRepository, PgBinaries},
        jobs::{
            BuildJobRepository, BuildJobState, CancelMode, CancelOutcome, JobAttempt, PgBuildJobs,
        },
        meta::{BuildMetaRepository, PgBuildMeta},
        profiles,
        prpa_state::{
            PackStatusSnapshot, PackageStatus, PgPrpaState, PrpaState, PrpaStateRepository,
            PrpaStateUpdate,
        },
        scheduling::{SchedulingTarget, list_target_jobs},
    },
    config::{ConfigurationRepository, PgConfiguration},
    events::{self, NewEvent},
    publish::{PgPublishedRepos, PublishedRepoRepository},
    source::{
        meta::RepositoryPathKind,
        projects::{PgProjects, ProjectRepository},
    },
};
use obsr_model::{
    events::{EventPayload, RepoFinishedV2, RepoScanV1},
    types::{
        Arch, Attempt, BlockMode, FlagKind, FlagState, JobId, LinkedBuildMode, MultibuildName,
        PackageCode, PackageName, ProjectName, Prp, Prpa, RebuildMode, RepoStateCode,
    },
    xml::{BuildInfo, buildinfo::BuildDependency},
};
use obsr_sizing::{SizingParams, expected_duration};
use obsr_storage_client::StorageClient;
use serde_json::{Value, json};
use sqlx::{PgConnection, PgPool};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    path::PathBuf,
    time::Duration,
};

const PUBLISH_REQUEST: &str = "publish-request";
const DURATION_CACHE_CAPACITY: u64 = 100_000;
const DURATION_CACHE_TTL: Duration = Duration::from_secs(30 * 60);
const PROFILE_BATCH_SIZE: usize = 500;
type Targets = BTreeMap<i64, SchedulingTarget>;
type States = BTreeMap<i64, PrpaStateUpdate>;
type Comparisons = BTreeMap<MultibuildName, Compared>;
type DurationKey = (i64, Arch, MultibuildName);

pub struct Checked {
    /// Inputs that changed while solving. Recheck before publishing.
    pub stale: BTreeSet<ConflictCause>,
    pub state: PrpaStateUpdate,
    pub links: Vec<(ProjectName, PackageName)>,
    pub link_projects: Vec<ProjectName>,
    /// A deferred package check has no new link inventory.
    pub(crate) preserve_links: bool,
    pub created: usize,
    pub(crate) scc_recheck: bool,
    pub(crate) scc_held: usize,
    pub(crate) scc_stall_due: Option<Duration>,
}

pub struct Checker {
    pool: PgPool,
    storage: StorageClient,
    sources: Sources,
    metadata: Metadata,
    durations: Cache<DurationKey, u64>,
    sizing: SizingParams,
    scc_job_timeout: Duration,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum PathError {
    #[error("cross builds are not supported yet")]
    CrossBuild,
    #[error("repository {0} does not exist")]
    Missing(Prp),
}

pub(crate) fn search_path(id: i64, targets: &Targets) -> Result<Vec<SchedulingTarget>, PathError> {
    let ids = search_path_ids(id, targets, |target| {
        target
            .paths
            .iter()
            .map(|p| (p.kind, p.repository_id, &p.target))
    })?;
    Ok(ids.into_iter().map(|id| targets[&id].clone()).collect())
}

fn search_path_ids<'a, T, I>(
    id: i64,
    targets: &'a BTreeMap<i64, T>,
    paths: impl Fn(&'a T) -> I,
) -> Result<Vec<i64>, PathError>
where
    I: Iterator<Item = (RepositoryPathKind, i64, &'a Prp)>,
{
    if paths(&targets[&id]).any(|(kind, ..)| kind == RepositoryPathKind::HostSystem) {
        return Err(PathError::CrossBuild);
    }
    let mut search = SearchPath::new(id);
    while let Some(tail) = search.next_tail() {
        // All direct path entries of an expanded tail enter the search path.
        // Validate just those edges, while we still have their project names.
        let deps = paths(&targets[&tail]).filter(|(kind, ..)| *kind == RepositoryPathKind::Path);
        let mut missing = None;
        search.expand(deps.map(|(_, repo, prp)| {
            if !targets.contains_key(&repo) {
                missing.get_or_insert(prp);
            }
            repo
        }));
        if let Some(prp) = missing {
            return Err(PathError::Missing(prp.clone()));
        }
    }
    Ok(search.into_path())
}

async fn vendor_project(
    conn: &mut PgConnection,
    target: &SchedulingTarget,
    owner: Option<i64>,
) -> Result<Option<ProjectName>> {
    let Some(owner) = owner.filter(|&id| id != target.project_id) else {
        return Ok(None);
    };
    for parent in target.project.parents() {
        let parent = parent.parse()?;
        if PgProjects
            .get_by_name(conn, &parent)
            .await?
            .is_some_and(|row| row.id == owner)
        {
            return Ok(Some(parent));
        }
    }
    Ok(None)
}

async fn job_config(
    conn: &mut PgConnection,
    target: &SchedulingTarget,
    path: &[SchedulingTarget],
    prepared: &Prepared,
    key: Option<&ResolvedKey>,
) -> Result<QueuedConfig> {
    let vendor = vendor_project(conn, target, key.and_then(|key| key.owner)).await?;
    let instance = PgConfiguration.get(conn).await?;
    let context = BuildConfigContext {
        project: target.project.as_str(),
        repository: target.repository.as_str(),
        instance_name: &instance.name,
        vendor_project: vendor.as_ref().unwrap_or(&target.project).as_str(),
        download_url: None,
    };
    let layers: Vec<_> = path
        .iter()
        .map(|repo| ConfigLayer {
            project: repo.project.as_str(),
            repository: repo.repository.as_str(),
            config: prepared.configs[&repo.project_id]
                .as_deref()
                .unwrap_or_default(),
        })
        .collect();
    let arch = target.target.arch.as_str().as_bytes();
    let text = concat_configs_for_arches(&context, &layers, [arch]);
    let config = read_config(arch, text.as_bytes());
    if let Some(error) = config.parse_error {
        bail!(
            "queued build config for {} could not be parsed: {error}",
            prepared.target
        );
    }
    let expected = effective_format(&prepared.config).map_err(anyhow::Error::msg)?;
    let format = effective_format(&config)
        .map_err(anyhow::Error::msg)
        .with_context(|| format!("queued build config for {}", prepared.target))?;
    if format != expected {
        bail!(
            "queued build config for {} selects {format:?}, but scheduling selected {expected:?}",
            prepared.target
        );
    }
    Ok(QueuedConfig::new(text, &config))
}

fn build_info<'a>(expanded: &'a Expanded, name: &MultibuildName) -> Option<&'a BuildInfo> {
    expanded.packages.get(name)?.as_ref().ok()
}

fn invalid_input(
    local: &Prpa,
    dep: &BuildDependency,
    obsolete: &[MultibuildName],
    replaced: &BTreeSet<String>,
) -> Option<ConflictCause> {
    if dep.project.as_ref() != Some(local.project())
        || dep.repository.as_ref() != Some(local.repository())
        || dep
            .repoarch
            .as_ref()
            .is_some_and(|arch| arch != local.arch())
    {
        return None;
    }
    if dep
        .package
        .as_ref()
        .is_some_and(|p| obsolete.binary_search(p).is_ok())
    {
        return Some(ConflictCause::Wipe);
    }
    dep.name
        .as_deref()
        .is_some_and(|name| replaced.contains(name))
        .then_some(ConflictCause::Producers)
}

fn dependencies<'a>(
    expanded: &'a Expanded,
    path: &[SchedulingTarget],
    states: &States,
) -> BTreeMap<MultibuildName, Vec<Dependency<'a>>> {
    let mut notready = BTreeSet::new();
    for repo in path.iter().skip(1) {
        if let Some(packages) = states
            .get(&repo.target.repository_id)
            .and_then(|s| s.lastcheck.as_ref())
            .and_then(|v| v["notready"].as_array())
        {
            for name in packages.iter().filter_map(Value::as_str) {
                notready.insert((repo.project.as_str(), repo.repository.as_str(), name));
            }
        }
    }
    let local = &path[0];
    expanded
        .packages
        .iter()
        .filter_map(|(name, result)| {
            let deps = result
                .as_ref()
                .ok()?
                .build_dependencies
                .iter()
                .filter(|d| d.notmeta != Some(true))
                .filter_map(|d| {
                    let binary = d.name.as_deref()?;
                    let source = d.package.as_ref()?;
                    let project = d.project.as_ref()?;
                    let repository = d.repository.as_ref()?;
                    let same_arch = d
                        .repoarch
                        .as_ref()
                        .is_none_or(|arch| arch == &local.target.arch);
                    let is_local =
                        same_arch && project == &local.project && repository == &local.repository;
                    let source = if is_local {
                        expanded.source_names.get(source).unwrap_or(source)
                    } else {
                        expanded.remote_sources.get(binary).unwrap_or(source)
                    };
                    Some(Dependency {
                        binary,
                        source,
                        local: is_local,
                        remote_notready: same_arch
                            && notready.contains(&(
                                project.as_str(),
                                repository.as_str(),
                                source.as_str(),
                            )),
                    })
                })
                .collect();
            Some((name.clone(), deps))
        })
        .collect()
}

fn pending(decision: &Decision) -> bool {
    matches!(
        decision,
        Decision::Build(_)
            | Decision::Status(PackageStatus {
                code: PackageCode::Scheduled | PackageCode::Blocked | PackageCode::Unresolvable,
                ..
            })
    )
}

fn pending_edges(
    names: &[&MultibuildName],
    expanded: &Expanded,
    deps: &BTreeMap<MultibuildName, Vec<Dependency<'_>>>,
) -> Vec<(u32, u32)> {
    let source_name = |name| expanded.source_names.get(name).unwrap_or(name);
    let mut producers = HashMap::<_, Vec<u32>>::with_capacity(names.len());
    for (index, &name) in (0..).zip(names) {
        producers.entry(source_name(name)).or_default().push(index);
    }

    let mut edges = Vec::new();
    let mut seen = HashSet::new();
    for (downstream, &name) in (0..).zip(names) {
        let resolved = deps.get(name).into_iter().flatten().map(|dep| dep.source);
        let unresolved = expanded.unresolved.get(name).into_iter().flatten();
        seen.clear();
        for source in resolved.chain(unresolved) {
            // As in the blocking check, a local producer takes precedence
            // even if the solver is still supplying a remote binary.
            if let Some(upstream) = producers.get(source)
                && seen.insert(source)
            {
                edges.extend(
                    upstream
                        .iter()
                        .filter_map(|&node| (node != downstream).then_some((node, downstream))),
                );
            }
        }
    }
    edges
}

fn exhaustion<'a>(previous: &'a Value, name: &MultibuildName, binary: &str) -> Option<&'a Value> {
    let exhausted = &previous["exhausted"][name.as_str()];
    (exhausted["binary"].as_str() == Some(binary)).then_some(exhausted)
}

struct Refresh {
    job: JobAttempt,
    fingerprint: Option<String>,
}

#[derive(serde::Serialize)]
struct QueuedInput<'a> {
    job_id: JobId,
    fingerprint: Cow<'a, str>,
}

fn queued_fingerprint<'a>(
    previous: &'a Value,
    name: &MultibuildName,
    id: JobId,
) -> Option<&'a str> {
    let input = &previous["queued_inputs"][name.as_str()];
    if input["job_id"].as_i64() != Some(id.get()) {
        return None;
    }
    input["fingerprint"].as_str()
}

struct Evaluation<'a, 'imports> {
    target: &'a SchedulingTarget,
    prepared: &'a Prepared,
    expanded: &'a Expanded,
    previous: &'a Value,
    metadata: &'a MetaSnapshot,
    current_jobs: &'a BTreeMap<&'a MultibuildName, JobAttempt>,
    refresh: &'a BTreeMap<&'a MultibuildName, Refresh>,
    deps: BTreeMap<MultibuildName, Vec<Dependency<'a>>>,
    imports: &'imports BTreeMap<MultibuildName, PackageStatus>,
    candidate: Option<&'a obsr_storage_client::scc::Snapshot>,
}
impl Evaluation<'_, '_> {
    async fn decide(
        &self,
        checker: &Checker,
        now: time::OffsetDateTime,
    ) -> Result<(CheckResult, Comparisons, Blockers)> {
        let target = self.target;
        let prepared = self.prepared;
        let expanded = self.expanded;
        let (excluded, only) = crate::expand::build_filters(&prepared.config);
        let summaries = &self.metadata.summaries;
        let previous: QuickChecks = match self
            .previous
            .get("quick")
            .filter(|_| self.candidate.is_none())
        {
            Some(value) => serde::Deserialize::deserialize(value)?,
            None => QuickChecks::new(),
        };
        let mut compared = Comparisons::new();
        let mut invalid_meta = BTreeMap::new();
        loop {
            let mut packages = BTreeMap::new();
            for (name, package) in &prepared.packages {
                let info = build_info(expanded, name);
                let recipe = if package.recipe_excluded(&target.target.arch, &prepared.config) {
                    Recipe::Excluded
                } else if let Some(error) =
                    package.error.as_ref().or_else(|| invalid_meta.get(name))
                {
                    Recipe::Broken(error)
                } else if let Some(status) = self.imports.get(name) {
                    Recipe::Import(status)
                } else if package.recipe.is_some() {
                    Recipe::Rpm
                } else if package.missing_base_spec {
                    Recipe::MissingBaseSpec
                } else {
                    Recipe::Missing
                };
                let meta = compared.get(name);
                let exhausted_at = (!self.refresh.contains_key(name))
                    .then(|| exhaustion(self.previous, name, expanded.format.binary()))
                    .flatten()
                    .and_then(|exhausted| {
                        exhausted["at"].as_i64().filter(|_| {
                            package.srcmd5.as_ref().is_some_and(|src| {
                                Some(src.as_str()) == exhausted["srcmd5"].as_str()
                            }) && exhausted["meta_md5"].as_str().is_none_or(|digest| {
                                meta.and_then(|m| m.job_meta.as_ref())
                                    .is_some_and(|m| m.md5.as_str() == digest)
                            })
                        })
                    });
                packages.insert(
                    name.clone(),
                    PackageInput {
                        source_name: expanded.source_names.get(name).or(Some(name)),
                        release_name: info.and_then(|v| v.releasename.as_deref()),
                        origin: package.origin,
                        flags: &package.flags,
                        source_error: package.source_error(),
                        recipe,
                        current_job: self.current_jobs.contains_key(name),
                        expansion_error: expanded
                            .packages
                            .get(name)
                            .and_then(|r| r.as_ref().err())
                            .map(String::as_str),
                        dependencies: self.deps.get(name).map_or(&[], Vec::as_slice),
                        meta: meta.map(|m| m.comparison.as_core()),
                        last_failed: summaries
                            .get(name)
                            .is_some_and(|m| m.consecutive_failures > 0),
                        exhausted_at,
                        build_error: expanded.build_errors.get(name).map(String::as_str),
                    },
                );
            }
            let (result, blockers) = checkpkgs_with_blockers(
                &PrpaInput {
                    arch: &target.target.arch,
                    repository: &target.repository,
                    project_kind: target.project_kind,
                    flags: &prepared.project_flags,
                    block: target.block.unwrap_or(BlockMode::All),
                    rebuild: target.rebuild.unwrap_or(RebuildMode::Transitive),
                    linked_build: target.linked_build.unwrap_or(LinkedBuildMode::Off),
                    now: now.unix_timestamp(),
                    packages,
                    order: &expanded.order,
                    cycles: &expanded.sccs,
                    excludebuild: &excluded,
                    onlybuild: (!only.is_empty()).then_some(&only),
                },
                BlockerSources {
                    local_repository: target.target.repository_id,
                    remote_producers: &expanded.remote_producers,
                },
            );
            let mut requests = BTreeMap::new();
            for (name, decision) in &result.decisions {
                if !matches!(decision, Decision::NeedsMeta) {
                    continue;
                }
                anyhow::ensure!(
                    !compared.contains_key(name),
                    "unresolved comparison for {name}"
                );
                let info = build_info(expanded, name)
                    .with_context(|| format!("missing build inputs for {name}"))?;
                let source = info
                    .verifymd5
                    .as_ref()
                    .or(info.srcmd5.as_ref())
                    .context("missing build source")?;
                let ignore_previous = self.refresh.contains_key(name);
                requests.insert(
                    name.clone(),
                    MetaRequest {
                        source,
                        dependencies: &info.build_dependencies,
                        subpackages: &info.subpackages,
                        force_generate: !ignore_previous
                            && exhaustion(self.previous, name, expanded.format.binary()).is_some(),
                        ignore_previous,
                    },
                );
            }
            if requests.is_empty() {
                return Ok((result, compared, blockers));
            }
            let batch = MetaBatch {
                requests: &requests,
                previous: &previous,
                summaries,
                formats: &self.metadata.formats,
                now,
                format: self.expanded.format,
            };
            let batch = match self.candidate {
                Some(candidate) => {
                    checker
                        .metadata
                        .compare_candidate(&checker.pool, target, batch, candidate)
                        .await?
                }
                None => {
                    checker
                        .metadata
                        .compare(&checker.pool, target, batch)
                        .await?
                }
            };
            anyhow::ensure!(
                requests.keys().eq(batch.keys()),
                "incomplete metadata comparison"
            );
            for (name, outcome) in batch {
                match outcome {
                    Ok(value) => {
                        compared.insert(name, value);
                    }
                    Err(error) => {
                        invalid_meta.insert(name, error.to_string());
                    }
                }
            }
        }
    }
}

impl Checker {
    /// Resolves current build inputs without creating a job or requiring leadership.
    ///
    /// # Errors
    /// Returns a protocol status for invalid input, missing targets and service failures.
    pub async fn buildinfo(
        &self,
        request: obsr_storage_client::buildinfo::proto::GetBuildInfoRequest,
    ) -> Result<BuildInfo, tonic::Status> {
        crate::ondemand::compute(&self.pool, &self.sources, request).await
    }

    pub fn invalidate_links(&self) {
        self.sources.invalidate_links();
    }
    pub(crate) async fn transfer_results(
        &self,
        transfer_id: i64,
    ) -> Result<Vec<obsr_db::build::transfers::CommittedTarget>> {
        Ok(obsr_db::build::transfers::PgTransfers
            .results(&self.pool, transfer_id)
            .await?)
    }
    pub fn new(pool: PgPool, storage: StorageClient, cache: PathBuf) -> Self {
        let sources = Sources::new(storage.clone(), cache);
        Self::with_sources(pool, storage, sources)
    }
    pub fn with_sources(pool: PgPool, storage: StorageClient, sources: Sources) -> Self {
        let metadata = Metadata::new(storage.clone());
        Self {
            pool,
            storage,
            sources,
            metadata,
            durations: Cache::builder()
                .max_capacity(DURATION_CACHE_CAPACITY)
                .time_to_live(DURATION_CACHE_TTL)
                .build(),
            sizing: SizingParams::default(),
            scc_job_timeout: crate::runtime::DEFAULT_SCC_JOB_TIMEOUT,
        }
    }

    pub(crate) fn with_scc_job_timeout(mut self, timeout: Duration) -> Self {
        self.scc_job_timeout = timeout;
        self
    }

    async fn pending_durations(
        &self,
        target: &SchedulingTarget,
        names: &[&MultibuildName],
    ) -> Result<Vec<u64>> {
        let repository = target.target.repository_id;
        let arch = &target.target.arch;
        let mut seconds = vec![0; names.len()];
        let mut missing = Vec::new();
        for (index, &name) in names.iter().enumerate() {
            let key = (repository, arch.clone(), name.clone());
            if let Some(duration) = self.durations.get(&key).await {
                seconds[index] = duration;
            } else {
                missing.push(index);
            }
        }
        if !missing.is_empty() {
            let mut conn = self.pool.acquire().await?;
            let mut keys = Vec::with_capacity(missing.len().min(PROFILE_BATCH_SIZE));
            for batch in missing.chunks(PROFILE_BATCH_SIZE) {
                keys.clear();
                keys.extend(batch.iter().map(|&index| (repository, names[index])));
                let profiles = profiles::load_batch(&mut conn, arch, &keys).await?;
                for (&index, profile) in batch.iter().zip(profiles) {
                    let duration = profile
                        .as_ref()
                        .and_then(|p| expected_duration(p, &self.sizing));
                    let duration = duration.map_or_else(
                        || self.sizing.default_duration_seconds(),
                        |d| {
                            d.as_secs()
                                .saturating_add(u64::from(d.subsec_nanos() > 0))
                                .max(1)
                        },
                    );
                    seconds[index] = duration;
                    self.durations
                        .insert((repository, arch.clone(), names[index].clone()), duration)
                        .await;
                }
            }
        }
        Ok(seconds)
    }

    async fn pending_tails(
        &self,
        target: &SchedulingTarget,
        result: &CheckResult,
        expanded: &Expanded,
        deps: &BTreeMap<MultibuildName, Vec<Dependency<'_>>>,
    ) -> Result<HashMap<MultibuildName, u64>> {
        let names: Vec<_> = result
            .decisions
            .iter()
            .filter_map(|(name, decision)| pending(decision).then_some(name))
            .collect();
        if names.is_empty() {
            return Ok(HashMap::new());
        }
        u32::try_from(names.len()).context("too many packages in pending build graph")?;
        let weights = self.pending_durations(target, &names).await?;
        let edges = pending_edges(&names, expanded, deps);
        let tails =
            tokio::task::spawn_blocking(move || critical_path::tails(&weights, &edges)).await?;
        Ok(result
            .decisions
            .iter()
            .filter(|(_, decision)| pending(decision))
            .zip(tails)
            .filter(|((_, decision), _)| {
                matches!(
                    decision,
                    Decision::Build(_)
                        | Decision::Status(PackageStatus {
                            code: PackageCode::Scheduled,
                            ..
                        })
                )
            })
            .map(|((name, _), tail)| (name.clone(), tail))
            .collect())
    }
    async fn store_without_package_check(
        &self,
        epoch: &SchedulerEpoch,
        target: &SchedulingTarget,
        previous: Option<&PrpaState>,
        code: RepoStateCode,
        details: String,
    ) -> Result<Checked> {
        let preserve_links = code == RepoStateCode::Blocked;
        let mut lastcheck = previous.and_then(|s| s.content.lastcheck.clone());
        projection::clear(&mut lastcheck);
        let state = PrpaStateUpdate {
            state: code,
            details: Some(details),
            dirty: false,
            packstatus: previous
                .map(|s| s.content.packstatus.clone())
                .unwrap_or_else(|| PackStatusSnapshot {
                    format: 1,
                    packages: BTreeMap::new(),
                }),
            lastcheck,
        };
        let mut tx = self.pool.begin().await?;
        projection::store(
            &mut tx,
            epoch,
            &target.target,
            previous.map(|old| old.generation),
            &state,
            &BTreeMap::new(),
        )
        .await?;
        tx.commit().await?;
        Ok(Checked {
            stale: BTreeSet::new(),
            state,
            links: vec![],
            link_projects: vec![],
            preserve_links,
            created: 0,
            scc_recheck: false,
            scc_held: 0,
            scc_stall_due: None,
        })
    }
    pub async fn check(
        &self,
        epoch: &SchedulerEpoch,
        id: i64,
        targets: &Targets,
        states: &States,
    ) -> Result<Checked> {
        let target = targets.get(&id).context("unknown scheduling target")?;
        if target.target.arch != epoch.arch {
            return Err(BuildError::Fenced.into());
        }
        let persisted = {
            let mut conn = self.pool.acquire().await?;
            PgPrpaState.load(&mut conn, &target.target).await?
        };
        let old = persisted.as_ref().map(|row| &row.content);
        let previous = old
            .and_then(|s| s.lastcheck.as_ref())
            .unwrap_or(&Value::Null);
        let previous_policy = policy::checkpoint(previous)?;
        let path = match search_path(id, targets) {
            Ok(path) => path,
            Err(e) => {
                return self
                    .store_without_package_check(
                        epoch,
                        target,
                        persisted.as_ref(),
                        RepoStateCode::Broken,
                        e.to_string(),
                    )
                    .await;
            }
        };
        // Read jobs before solv: an import atomically changes :full, retires
        // the job and emits BuildFinished. A later import therefore leaves its
        // producer in this check's blocking set. Only the fenced leader creates
        // jobs; it processes import and external wipe events between checks.
        let (jobs, key) = {
            let mut conn = self.pool.acquire().await?;
            let jobs = list_target_jobs(&mut conn, &target.target).await?;
            let key = ResolvedKey::read(&mut conn, &target.project).await?;
            (jobs, key)
        };
        let mut prepared = match self.sources.prepare(&self.pool, target, &path).await {
            Ok(Some(prepared)) => prepared,
            Ok(None) => {
                return self
                    .store_without_package_check(
                        epoch,
                        target,
                        persisted.as_ref(),
                        RepoStateCode::Blocked,
                        "source update running".into(),
                    )
                    .await;
            }
            Err(e) if e.is::<SetupError>() => {
                return self
                    .store_without_package_check(
                        epoch,
                        target,
                        persisted.as_ref(),
                        RepoStateCode::Broken,
                        e.to_string(),
                    )
                    .await;
            }
            Err(e) => return Err(e),
        };
        if let Some(old) = old {
            for name in old.packstatus.packages.keys() {
                if !prepared.packages.contains_key(name)
                    && let Ok(base) = base_name(name)
                    && let Some(package) = prepared
                        .packages
                        .get(base)
                        .filter(|package| package.service_unavailable())
                {
                    // Keep known flavors blocked/broken without looking at
                    // the preceding tree or prematurely wiping their binaries.
                    prepared.packages.insert(name.clone(), package.clone());
                }
            }
        }
        let (prepared, expanded) = tokio::task::spawn_blocking(move || {
            let result = expand(&prepared);
            (prepared, result)
        })
        .await?;
        let mut expanded = match expanded {
            Ok(v) => v,
            Err(e) => {
                return self
                    .store_without_package_check(
                        epoch,
                        target,
                        persisted.as_ref(),
                        RepoStateCode::Broken,
                        e.to_string(),
                    )
                    .await;
            }
        };
        let mut imports = aggregate::evaluate(
            &self.pool,
            &self.storage,
            &self.sources,
            epoch,
            target,
            &prepared,
            previous,
        )
        .await?;
        let mut conn = self.pool.acquire().await?;
        let replaced = expanded
            .resolve_producers(&mut conn, &path, |name| {
                jobs.binary_search_by(|job| job.package_name.cmp(name))
                    .is_ok()
            })
            .await?;
        let mut current_jobs = BTreeMap::new();
        let mut other_formats = BTreeSet::new();
        let signing = policy::package_signing(expanded.format, key.as_ref());
        let mut expected_config = None;
        let mut refresh = BTreeMap::new();
        for job in &jobs {
            let name = &job.package_name;
            if self.metadata.job_format(&mut conn, job.job.id).await? != Some(expanded.format) {
                other_formats.insert(job.job.id);
                continue;
            }
            let Some(package) = prepared.packages.get(name).filter(|package| {
                job.cancel_mode != Some(CancelMode::Discard)
                    && package.srcmd5.as_ref() == Some(&job.srcmd5)
            }) else {
                continue;
            };
            if job.state == BuildJobState::Scheduled
                && expanded.packages.contains_key(name)
                && !package.is_aggregate()
            {
                let config = match expected_config {
                    Some(ref config) => config,
                    None => expected_config.insert(
                        job_config(&mut conn, target, &path, &prepared, key.as_ref()).await?,
                    ),
                };
                let previous_fingerprint = queued_fingerprint(previous, name, job.job.id);
                let fingerprint = match (previous_fingerprint, build_info(&expanded, name)) {
                    (Some(_), Some(info)) if !expanded.build_errors.contains_key(name) => {
                        Some(config.fingerprint(
                            info,
                            package,
                            expanded.format,
                            signing == PackageSigning::Required,
                        )?)
                    }
                    _ => None,
                };
                if fingerprint.is_none() || fingerprint.as_deref() != previous_fingerprint {
                    refresh.insert(
                        name,
                        Refresh {
                            job: job.job,
                            fingerprint,
                        },
                    );
                    continue;
                }
            }
            // A queued buildtime job cannot survive losing its locked inputs.
            if !expanded.invalid_buildtime_inputs(name) {
                current_jobs.insert(name, job.job);
            }
        }
        // A signing predecessor must not hide its stale runnable successor.
        for &name in refresh.keys() {
            current_jobs.remove(name);
        }
        let metadata = self.metadata.snapshot(&mut conn, target, previous).await?;
        let now = crate::clock(&mut conn).await?;
        drop(conn);
        let mut stale = BTreeSet::new();
        if !replaced.is_empty() {
            stale.insert(ConflictCause::Producers);
        }
        let evaluation = Evaluation {
            target,
            prepared: &prepared,
            expanded: &expanded,
            previous,
            metadata: &metadata,
            current_jobs: &current_jobs,
            refresh: &refresh,
            deps: dependencies(&expanded, &path, states),
            imports: &imports.statuses,
            candidate: None,
        };
        let (mut result, mut compared, mut blockers) = evaluation.decide(self, now).await?;
        let mut released = BTreeMap::new();
        let mut release_rebuild: BTreeMap<MultibuildName, Option<i64>> = previous
            .get("release_rebuild")
            .map(serde::Deserialize::deserialize)
            .transpose()?
            .unwrap_or_default();
        let mut release_statuses = BTreeMap::new();
        for (name, decision) in &result.decisions {
            if imports.statuses.contains_key(name)
                || !(matches!(
                    decision,
                    Decision::Build(_)
                        | Decision::Status(PackageStatus {
                            code: PackageCode::Scheduled,
                            ..
                        })
                ) || refresh.contains_key(name)
                    || previous["release_transfers"].get(name.as_str()).is_some())
                || prepared.packages[name].origin != crate::core::LinkOrigin::Own
            {
                continue;
            }
            let Some(receipt) = aggregate::live_release(
                &self.pool,
                &self.storage,
                target,
                name,
                &prepared.packages[name],
            )
            .await?
            else {
                release_rebuild.remove(name);
                continue;
            };
            if let Some(bypass) = release_rebuild.get_mut(name)
                && bypass.is_none_or(|id| id == receipt)
            {
                *bypass = Some(receipt);
                continue;
            }
            release_rebuild.remove(name);
            released.insert(name.clone(), receipt);
            release_statuses.insert(
                name.clone(),
                PackageStatus {
                    code: PackageCode::Succeeded,
                    details: None,
                },
            );
        }
        let Evaluation { deps, .. } = evaluation;
        let deps = if release_statuses.is_empty() {
            deps
        } else {
            imports.statuses.extend(release_statuses);
            let evaluation = Evaluation {
                target,
                prepared: &prepared,
                expanded: &expanded,
                previous,
                metadata: &metadata,
                current_jobs: &current_jobs,
                refresh: &refresh,
                deps,
                imports: &imports.statuses,
                candidate: None,
            };
            (result, compared, blockers) = evaluation.decide(self, now).await?;
            evaluation.deps
        };
        let evaluation = Evaluation {
            target,
            prepared: &prepared,
            expanded: &expanded,
            previous,
            metadata: &metadata,
            current_jobs: &current_jobs,
            refresh: &refresh,
            deps,
            imports: &imports.statuses,
            candidate: None,
        };
        let mut scc = self
            .plan_scc(epoch, &evaluation, &path, states, &mut result, now)
            .await?;
        let Evaluation { deps, .. } = evaluation;
        let tails = if jobs.iter().any(|job| job.state == BuildJobState::Scheduled)
            || result
                .decisions
                .values()
                .any(|d| matches!(d, Decision::Build(_)))
        {
            self.pending_tails(target, &result, &expanded, &deps)
                .await?
        } else {
            HashMap::new()
        };
        drop(deps);
        refresh.retain(|name, _| !scc.manages(name));
        imports.work.retain(|name, _| {
            matches!(result.decisions.get(name), Some(Decision::Status(status)) if imports.statuses.get(name) == Some(status))
            && !jobs.iter().any(|job| &job.package_name == name)
        });
        let job_sources = self
            .sources
            .job_sources(
                result
                    .decisions
                    .iter()
                    .filter(|(name, decision)| {
                        matches!(decision, Decision::Build(_))
                            || refresh.contains_key(*name)
                            || (scc.has_changes()
                                && scc.manages(name)
                                && prepared.packages[*name].revision.is_some())
                    })
                    .map(|(name, _)| (name, &prepared.packages[name]))
                    .chain(
                        imports
                            .work
                            .keys()
                            .map(|name| (name, &prepared.packages[name])),
                    ),
            )
            .await?;
        let promotion = scc.promotion_basis(&prepared, &path, &job_sources);
        // Packstatus is ordered, so the wipe list is also binary-searchable.
        let mut obsolete = Vec::new();
        if let Some(old) = old {
            for (name, status) in &old.packstatus.packages {
                if !prepared.packages.contains_key(name)
                    || (status.code != PackageCode::Excluded
                        && matches!(result.decisions.get(name),Some(Decision::Status(s)) if s.code==PackageCode::Excluded))
                {
                    obsolete.push(name.clone());
                }
            }
        }
        if !obsolete.is_empty() {
            let mut guard = self.pool.begin().await?;
            epoch.fence(&mut guard).await?;
            let wiped = self.storage.wipe(&prepared.target, &obsolete).await?;
            guard.commit().await?;
            if wiped.generation != prepared.solv[0].generation {
                stale.insert(ConflictCause::Generation);
            }
        }
        // Include install-only dependencies: even a non-blocking consumer
        // cannot fetch a binary we already know has disappeared.
        if !obsolete.is_empty() || !replaced.is_empty() {
            for (name, decision) in &result.decisions {
                if matches!(decision, Decision::Build(_))
                    && let Some(info) = build_info(&expanded, name)
                    && let Some(cause) = info
                        .build_dependencies
                        .iter()
                        .find_map(|dep| invalid_input(&prepared.target, dep, &obsolete, &replaced))
                {
                    return Err(CheckConflict::new(cause).into());
                }
            }
        }
        let mut tx = self.pool.begin().await?;
        epoch.fence(&mut tx).await?;
        if let Err(error) = job_sources.lock(&mut tx).await {
            self.invalidate_links();
            return Err(error);
        }
        if scc.has_changes() {
            let locks: Vec<_> = path.iter().map(|repo| repo.target.clone()).collect();
            obsr_db::build::scc::lock_targets(&mut tx, epoch, &locks).await?;
        }
        let current = list_target_jobs(&mut tx, &target.target).await?;
        // Dispatch, start and completion do not invalidate a scheduling
        // decision. A settled job may disappear; its outbox event queues a
        // fresh check. Never apply an old cancellation to a replacement.
        // Both scans are ordered by package and job ID. A signing job and
        // its runnable successor can coexist, so compare by ID, not name.
        let mut prior = jobs.iter();
        if !current.iter().all(|job| {
            prior
                .by_ref()
                .find(|old| old.job.id == job.job.id)
                .is_some_and(|old| old.srcmd5 == job.srcmd5 && old.cancel_mode == job.cancel_mode)
        }) {
            return Err(CheckConflict::new(ConflictCause::Jobs).into());
        }
        let needs_build = result
            .decisions
            .values()
            .any(|decision| matches!(decision, Decision::Build(_)));
        if (needs_build
            || expected_config.is_some()
            || !imports.work.is_empty()
            || scc.has_changes())
            && policy::live_inputs(&mut tx, &path, &prepared)
                .await?
                .is_none()
        {
            return Err(CheckConflict::new(ConflictCause::Policy).into());
        }
        let (sign, config) = if needs_build || expected_config.is_some() {
            let live_key = ResolvedKey::read(&mut tx, &target.project).await?;
            let live_signing = policy::package_signing(expanded.format, live_key.as_ref());
            let config = if let Some(expected) = expected_config {
                if live_key != key
                    || live_signing != signing
                    || job_config(&mut tx, target, &path, &prepared, live_key.as_ref()).await?
                        != expected
                {
                    return Err(CheckConflict::new(ConflictCause::Policy).into());
                }
                expected
            } else if matches!(live_signing, PackageSigning::MissingKey(_)) {
                QueuedConfig::default()
            } else {
                job_config(&mut tx, target, &path, &prepared, live_key.as_ref()).await?
            };
            if let PackageSigning::MissingKey(details) = live_signing {
                block_unsigned_jobs(&mut result, details);
            }
            (live_signing == PackageSigning::Required, config)
        } else {
            (false, QueuedConfig::default())
        };
        let writer = Writer {
            epoch,
            target,
            prepared: &prepared,
            config: &config,
            sign,
            now: now.unix_timestamp(),
        };
        if scc.has_changes() {
            for (repo, snapshot) in path.iter().zip(&prepared.solv) {
                if u64::try_from(PgBinaries.full_generation(&mut tx, &repo.target).await?)?
                    != snapshot.generation
                {
                    return Err(CheckConflict::new(ConflictCause::PathGeneration).into());
                }
            }
            scc.apply(&mut tx, epoch, target).await?;
        }
        let mut reserved = BTreeMap::new();
        let mut job_tails = Vec::new();
        let mut observed_jobs = BTreeMap::new();
        let mut queued_inputs = BTreeMap::new();
        let refresh_only = |name: &MultibuildName| {
            !released.contains_key(name) && !expanded.invalid_buildtime_inputs(name)
        };
        // Ordinary cancellations can follow a job into a live attempt. A
        // refresh may only discard the exact Scheduled attempt we evaluated.
        let mut pending_refreshes = refresh.keys().filter(|name| refresh_only(name)).count();
        for job in &current {
            let name = &job.package_name;
            if scc.keeps_job(job.job.id) {
                observed_jobs.insert(name, job.job);
                if let Some(fingerprint) = queued_fingerprint(previous, name, job.job.id) {
                    queued_inputs.insert(
                        name,
                        QueuedInput {
                            job_id: job.job.id,
                            fingerprint: Cow::Borrowed(fingerprint),
                        },
                    );
                }
                continue;
            }
            let refreshing = refresh.get(name);
            if let Some(entry) =
                refreshing.filter(|entry| entry.job.id == job.job.id && refresh_only(name))
            {
                if entry.job != job.job || job.state != BuildJobState::Scheduled {
                    return Err(CheckConflict::new(ConflictCause::Jobs).into());
                }
                // cancel_package rechecks the runnable row under its lock. A
                // racing dispatch must not leave a cancellation request behind.
                let cancelled = PgBuildJobs
                    .cancel_package(&mut tx, epoch, &target.target, name, CancelMode::Discard)
                    .await?;
                if !cancelled.is_some_and(|result| {
                    result.job == job.job && result.outcome == CancelOutcome::Cancelled
                }) {
                    return Err(CheckConflict::new(ConflictCause::Jobs).into());
                }
                pending_refreshes -= 1;
                continue;
            }
            let source_changed = || {
                prepared
                    .packages
                    .get(name)
                    .is_some_and(|package| package.srcmd5.as_ref() != Some(&job.srcmd5))
            };
            let cancel = scc.retires_job(job.job.id)
                || prepared
                    .packages
                    .get(name)
                    .is_some_and(crate::sources::PreparedPackage::is_aggregate)
                || released.contains_key(name)
                || other_formats.contains(&job.job.id)
                || (job.state == BuildJobState::Scheduled
                    && expanded.invalid_buildtime_inputs(name))
                || match result.decisions.get(name) {
                    None => true,
                    // A refresh-driven Build replaces the runnable attempt,
                    // not a same-source signing predecessor.
                    Some(Decision::Build(_)) => refreshing.is_none() || source_changed(),
                    Some(Decision::Status(status)) => match status.code {
                        PackageCode::Disabled | PackageCode::Excluded | PackageCode::Locked => true,
                        PackageCode::Blocked | PackageCode::Broken | PackageCode::Unresolvable => {
                            job.state == BuildJobState::Scheduled
                                || prepared
                                    .packages
                                    .get(name)
                                    .is_some_and(|package| package.service_unavailable())
                                || (refreshing.is_some() && source_changed())
                        }
                        _ => source_changed(),
                    },
                    Some(Decision::NeedsMeta) => bail!("unresolved decision"),
                };
            if !cancel {
                if current_jobs
                    .get(name)
                    .is_some_and(|prior| prior.id == job.job.id)
                    && matches!(
                        result.decisions.get(name),
                        Some(Decision::Status(status)) if status.code == PackageCode::Scheduled
                    )
                {
                    observed_jobs.insert(name, job.job);
                }
                if job.state == BuildJobState::Scheduled
                    && let Some(&tail) = tails.get(name)
                {
                    job_tails.push((job.job, Some(tail)));
                }
            } else {
                let outcome = match job.state {
                    BuildJobState::Signing | BuildJobState::Finished => PgBuildJobs
                        .cancel(&mut tx, epoch, job.job, CancelMode::Discard)
                        .await
                        .map_err(|error| match error {
                            BuildError::InvalidTransition => {
                                anyhow!(CheckConflict::new(ConflictCause::Jobs))
                            }
                            _ => error.into(),
                        })?,
                    _ => {
                        PgBuildJobs
                            .cancel_package(
                                &mut tx,
                                epoch,
                                &target.target,
                                name,
                                CancelMode::Discard,
                            )
                            .await?
                            .ok_or_else(|| CheckConflict::new(ConflictCause::Jobs))?
                            .outcome
                    }
                };
                if !matches!(outcome, CancelOutcome::Requested { .. }) {
                    continue;
                }
                if matches!(result.decisions.get(name), Some(Decision::Build(_))) {
                    reserved.insert(name.clone(), prepared.packages[name].srcmd5.as_ref());
                }
            }
            if let Some(fingerprint) = queued_fingerprint(previous, name, job.job.id) {
                queued_inputs.insert(
                    name,
                    QueuedInput {
                        job_id: job.job.id,
                        fingerprint: Cow::Borrowed(fingerprint),
                    },
                );
            }
        }
        if pending_refreshes != 0 {
            return Err(CheckConflict::new(ConflictCause::Jobs).into());
        }
        let mut statuses = BTreeMap::new();
        let mut changes = BTreeMap::new();
        let mut digests = BTreeMap::new();
        let mut exhausted = BTreeMap::new();
        let mut reasons = Vec::new();
        let mut scc_reasons = Vec::new();
        for (name, decision) in result.decisions {
            let status = match decision {
                Decision::Status(status) => {
                    let (prepared_name, package) = prepared
                        .packages
                        .get_key_value(&name)
                        .expect("checked package was prepared");
                    match status.code {
                        PackageCode::Scheduled => {
                            if let Some(digest) = previous["jobs"][name.as_str()].as_str() {
                                digests.insert(name.clone(), Cow::Borrowed(digest));
                            }
                            if let Some(&job) = current_jobs.get(&name) {
                                observed_jobs.entry(prepared_name).or_insert(job);
                            }
                        }
                        PackageCode::Succeeded | PackageCode::Failed => {
                            let record = (status.code == PackageCode::Failed)
                                .then(|| exhaustion(previous, &name, expanded.format.binary()))
                                .flatten();
                            let job = if let Some(record) = record {
                                exhausted.insert(name.clone(), record);
                                projection::exhausted_attempt(record)
                            } else if imports.statuses.contains_key(&name) {
                                None
                            } else {
                                package
                                    .verifymd5
                                    .as_ref()
                                    .or(package.srcmd5.as_ref())
                                    .and_then(|source| {
                                        metadata.imported_job(&name, expanded.format, source)
                                    })
                            };
                            if let Some(job) = job {
                                observed_jobs.insert(prepared_name, job);
                            }
                        }
                        _ => {}
                    }
                    status
                }
                Decision::Build(request) => {
                    if !reserved.contains_key(&name) {
                        let mut private = scc.take_job_info(&name);
                        let (info, comparison) = if let Some((info, candidate)) = &mut private {
                            (info, &*candidate)
                        } else {
                            let info = expanded
                                .packages
                                .get_mut(&name)
                                .and_then(|r| r.as_mut().ok())
                                .context("buildinfo missing")?;
                            (info, &compared[&name])
                        };
                        let meta = comparison.job_meta.as_ref().context("job meta missing")?;
                        let fingerprint = match refresh.remove(&name).and_then(|r| r.fingerprint) {
                            Some(fingerprint) => fingerprint,
                            None => config.fingerprint(
                                info,
                                &prepared.packages[&name],
                                expanded.format,
                                sign,
                            )?,
                        };
                        let reason = request.reason.as_str();
                        let bounded = scc.bounded_job(&name);
                        let (id, revision) = writer
                            .enqueue(&mut tx, &name, info, meta, reason, bounded)
                            .await?;
                        scc.bind(&mut tx, &name, revision).await?;
                        if revision.is_some() {
                            scc_reasons.push(reason);
                        }
                        let job = JobAttempt {
                            id,
                            attempt: Attempt::new(0),
                        };
                        let (prepared_name, _) = prepared
                            .packages
                            .get_key_value(&name)
                            .expect("enqueued package was prepared");
                        observed_jobs.insert(prepared_name, job);
                        queued_inputs.insert(
                            prepared_name,
                            QueuedInput {
                                job_id: id,
                                fingerprint: Cow::Owned(fingerprint),
                            },
                        );
                        job_tails.push((job, Some(tails[&name])));
                        reasons.push(reason);
                        digests.insert(name.clone(), Cow::Owned(meta.md5.as_str().to_owned()));
                        if !request.packagechange.is_empty() {
                            changes.insert(name.clone(), request.packagechange);
                        }
                    }
                    PackageStatus {
                        code: PackageCode::Scheduled,
                        details: None,
                    }
                }
                Decision::NeedsMeta => return Err(anyhow!("missing comparison for {name}")),
            };
            statuses.insert(name, status);
        }
        if !job_tails.is_empty() {
            crate::score::apply_tails(&mut tx, epoch, &target.target, &job_tails).await?;
        }
        // A wrong-format job is not a readiness blocker, but it may have
        // imported between our metadata snapshot and the cancellation pass.
        if result.state == RepoStateCode::Finished
            && !other_formats.is_empty()
            && PgBuildMeta
                .list(&mut tx, &target.target)
                .await?
                .iter()
                .ne(metadata.summaries.values())
        {
            stale.insert(ConflictCause::Meta);
        }
        // Serialize completion with Begin/Unpublish even without a publication
        // row. All final reads happen after waiting for this lock.
        let repository_id = target.target.repository_id;
        let mut publication_policy = None;
        if result.state == RepoStateCode::Finished && stale.is_empty() {
            advisory::xact_lock(&mut tx, PUBLISH_REQUEST, &repository_id.to_string()).await?;
            if let Some(meta) = policy::live_inputs(&mut tx, &path, &prepared).await?
                && flags::enabled(
                    &meta.children.flags,
                    FlagKind::Publish,
                    &target.repository,
                    &target.target.arch,
                    FlagState::Enable,
                )
            {
                publication_policy = policy::snapshot(
                    &mut tx,
                    expanded.format,
                    target,
                    &prepared,
                    &meta,
                    key.as_ref(),
                )
                .await?;
            }
            if publication_policy.is_none()
                || ResolvedKey::read(&mut tx, &target.project).await? != key
            {
                stale.insert(ConflictCause::Policy);
            }
        }
        // Preserve progress but never announce completion on stale inputs,
        // including imports racing with publication-policy validation.
        for (repo, snapshot) in path.iter().zip(&prepared.solv) {
            let current = PgBinaries.full_generation(&mut tx, &repo.target).await?;
            if u64::try_from(current)? != snapshot.generation {
                stale.insert(if repo.target.repository_id == id {
                    ConflictCause::Generation
                } else {
                    ConflictCause::PathGeneration
                });
            }
        }
        let generation = i64::try_from(prepared.solv[0].generation)?;
        let mut published = previous["published_generation"].as_i64();
        let pending = previous["publication_pending"] == true;
        let completion = publication(
            old.map(|s| &s.state),
            &result.state,
            generation,
            published,
            PublicationChanges {
                clean: stale.is_empty(),
                pending,
                policy: publication_policy.as_ref().is_some_and(|proposal| {
                    previous_policy.is_none_or(|(_, digest)| digest != proposal.digest)
                }),
            },
        );
        if completion == Publication::Finished {
            published = Some(generation);
        }
        let quick: BTreeMap<_, _> = compared
            .iter()
            .filter_map(|(name, c)| c.quick.as_ref().map(|q| (name, q)))
            .collect();
        release_rebuild.retain(|name, _| prepared.packages.contains_key(name));
        let mut lastcheck = json!({"notready":result.notready,"quick":quick,"import_formats":metadata.formats,"published_generation":published,"reserved":reserved,"jobs":digests,"exhausted":exhausted,"packagechange":changes});
        scc.checkpoint(previous, &mut lastcheck)?;
        if !queued_inputs.is_empty() {
            lastcheck["queued_inputs"] = json!(queued_inputs);
        }
        if !imports.definitions.is_empty() {
            lastcheck["aggregate_definitions"] = json!(imports.definitions);
        }
        if !imports.projects.is_empty() {
            lastcheck["aggregate_projects"] = json!(imports.projects);
        }
        if !imports.committed.is_empty() {
            lastcheck["aggregate_transfers"] = json!(imports.committed);
            let effective: BTreeMap<_, _> = imports
                .committed
                .keys()
                .filter_map(|name| {
                    prepared.packages[name]
                        .srcmd5
                        .as_ref()
                        .map(|source| (name, source))
                })
                .collect();
            lastcheck["aggregate_sources"] = json!(effective);
        }
        let aggregate_ready = !imports.committed.is_empty()
            && lastcheck["aggregate_transfers"] != previous["aggregate_transfers"];
        if !released.is_empty() {
            lastcheck["release_transfers"] = json!(released);
        }
        if !release_rebuild.is_empty() {
            lastcheck["release_rebuild"] = json!(release_rebuild);
        }
        if completion == Publication::Finished {
            let policy::Snapshot { policy, digest } =
                publication_policy.context("finished check missing publication policy")?;
            lastcheck["publication_policy"] = policy;
            lastcheck["policy_digest"] = Value::String(digest);
        } else {
            if let Some((policy, digest)) = previous_policy {
                lastcheck["publication_policy"] = policy.clone();
                lastcheck["policy_digest"] = Value::String(digest.to_owned());
            }
            if pending || completion == Publication::Pending {
                lastcheck["publication_pending"] = Value::Bool(true);
            }
        }
        let mut state = PrpaStateUpdate {
            state: result.state,
            details: None,
            dirty: !stale.is_empty(),
            packstatus: PackStatusSnapshot {
                format: 1,
                packages: statuses,
            },
            lastcheck: Some(lastcheck),
        };
        let versions = projection::versions(&path, states, &prepared, &expanded, &state)?;
        if !state.dirty {
            projection::set_checkpoint(
                state
                    .lastcheck
                    .as_mut()
                    .expect("package check has a checkpoint"),
                &versions,
            )?;
        }
        let evidence = projection::evidence(
            &state,
            &versions,
            &blockers,
            &expanded.missing_providers,
            &observed_jobs,
        );
        projection::store(
            &mut tx,
            epoch,
            &target.target,
            persisted.as_ref().map(|old| old.generation),
            &state,
            &evidence,
        )
        .await?;
        if aggregate_ready {
            // An import event may reach a downstream scheduler before this
            // scheduler validates the installed aggregate and stores readiness.
            let payload = serde_json::to_value(RepoScanV1::new(prepared.target.clone()))?;
            events::append(
                &mut tx,
                &NewEvent {
                    kind: RepoScanV1::TYPE,
                    version: RepoScanV1::VERSION.try_into()?,
                    payload: &payload,
                },
            )
            .await?;
        }
        if completion == Publication::Finished {
            let publication_generation = PgPublishedRepos
                .get(&mut tx, repository_id)
                .await?
                .map(|row| row.generation.try_into())
                .transpose()?;
            let payload = serde_json::to_value(RepoFinishedV2::new(
                prepared.target.clone(),
                repository_id.try_into()?,
                publication_generation,
            ))?;
            events::append(
                &mut tx,
                &NewEvent {
                    kind: RepoFinishedV2::TYPE,
                    version: RepoFinishedV2::VERSION.try_into()?,
                    payload: &payload,
                },
            )
            .await?;
        }
        tx.commit().await?;
        for reason in scc_reasons {
            metrics::counter!("scc_jobs_total", "reason" => reason).increment(1);
        }
        let scc_stall_due = scc.scc_stall_due;
        let (scc_recheck, scc_held) = scc.finish(self, epoch, &prepared.target, promotion).await?;
        for work in imports.work.into_values() {
            work.execute(&self.pool, &self.storage, epoch).await?;
            stale.insert(ConflictCause::Generation);
        }
        let created = reasons.len();
        for reason in reasons {
            metrics::counter!("obsr_scheduler_jobs_created_total","reason"=>reason).increment(1);
        }
        Ok(Checked {
            stale,
            state,
            links: prepared.links,
            link_projects: prepared.link_projects,
            preserve_links: false,
            created,
            scc_recheck,
            scc_held,
            scc_stall_due,
        })
    }
}

fn block_unsigned_jobs(result: &mut CheckResult, details: &str) {
    let mut scheduled = false;
    for decision in result.decisions.values_mut() {
        match decision {
            Decision::Build(_) => {
                *decision = Decision::Status(PackageStatus {
                    code: PackageCode::Blocked,
                    details: Some(details.into()),
                });
            }
            Decision::Status(status) => scheduled |= status.code == PackageCode::Scheduled,
            Decision::NeedsMeta => {}
        }
    }
    if !scheduled {
        result.state = RepoStateCode::Blocked;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn search_path_only_expands_tails_and_checks_the_destination_host() -> Result<()> {
        use RepositoryPathKind::{HostSystem, Path};
        let prp: Prp = "Base/standard".parse()?;
        let mut targets = BTreeMap::from([
            (1, vec![(Path, 2, &prp), (Path, 3, &prp)]),
            (2, vec![(Path, 99, &prp)]),
            (3, vec![(HostSystem, 98, &prp), (Path, 4, &prp)]),
            (4, vec![]),
        ]);
        assert_eq!(
            search_path_ids(1, &targets, |p| p.iter().copied())?,
            [1, 2, 3, 4]
        );
        assert!(matches!(
            search_path_ids(3, &targets, |p| p.iter().copied()),
            Err(PathError::CrossBuild)
        ));
        targets.remove(&4);
        assert!(
            matches!(search_path_ids(1, &targets, |p| p.iter().copied()), Err(PathError::Missing(name)) if name == prp)
        );
        Ok(())
    }

    #[test]
    fn only_local_inputs_are_invalidated_by_wipes_and_replacements() {
        let local: Prpa = "Build/standard/x86_64".parse().expect("local target");
        let mut dep = BuildDependency::default();
        dep.project = Some(local.project().clone());
        dep.repository = Some(local.repository().clone());
        dep.package = Some("provider".parse().expect("producer"));
        dep.name = Some("libprovider".into());
        let obsolete = ["provider".parse().expect("obsolete producer")];
        let replaced = BTreeSet::from(["libprovider".to_owned()]);
        assert_eq!(
            invalid_input(&local, &dep, &obsolete, &replaced),
            Some(ConflictCause::Wipe)
        );
        assert_eq!(
            invalid_input(&local, &dep, &[], &replaced),
            Some(ConflictCause::Producers)
        );
        dep.repoarch = Some("aarch64".parse().expect("remote arch"));
        assert_eq!(invalid_input(&local, &dep, &obsolete, &replaced), None);
        dep.repoarch = None;
        dep.repository = Some("remote".parse().expect("remote repo"));
        assert_eq!(invalid_input(&local, &dep, &obsolete, &replaced), None);
    }
}
