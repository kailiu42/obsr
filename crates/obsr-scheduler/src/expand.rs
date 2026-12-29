//! Expand build dependencies against the ordered repository search path.

use std::{
    borrow::Cow,
    cell::RefCell,
    collections::{BTreeMap, BTreeSet, HashMap},
    str,
};

use anyhow::{Context, Result, anyhow};
use bstr::BString;
use obsr_buildrecipe::{
    expand::{
        BuildEnv, DepExpander, ExpandError, ExpandRequest, ExpandResult, Expansion, MemRepo,
        RepoPackage,
    },
    prjconf::{BuildConfig, RepositoryFormat, effective_format},
    recipe::RecipeType,
};
use obsr_db::build::binaries::BinaryKind;
use obsr_db::build::diagnostics::SchedulerReason;
use obsr_db::build::scheduling::SchedulingTarget;
use obsr_model::{
    types::{
        Arch, FileName, FlagKind, FlagState, LinkedBuildMode, Md5, MultibuildName, Producer, Prpa,
        Sha256,
    },
    xml::{BuildInfo, buildinfo::BuildDependency},
};
use obsr_solv::{
    BinaryInfo, Pool, PreparedHashes, RepoOrder,
    depsort::{SccMode, depsort2},
    expander::{ExpandProblem, ExpandRequest as SolvRequest, Expander, ExpanderConfig},
};
use obsr_storage_client::{
    ShardId,
    scc::{InputSelection, LegacyInput},
};

use crate::{
    buildinfo::{
        BinaryInputs, BuildInfoView, IndexedBinaries, InstallLists, JobInfo, LOCAL_DEPS_REPO, fixup,
    },
    buildtime,
    conflict::{CheckConflict, ConflictCause},
    core::{LinkOrigin, check::REASON_PREFIX_LIMIT, flags},
    meta::REBUILD_OBJECT_PREFIX,
    solv::{CandidateFile, CandidateOverlay, pool_for},
    sources::{Prepared, PreparedPackage, PreparedRecipe, base_name, recipe_format},
};

type CandidateInputs = BTreeMap<MultibuildName, Vec<InputSelection>>;

const BOOT_PACKAGE: &str = "kernel-obs-build";

/// Dependency order and per-package build inputs for a single scheduler target.
#[derive(Debug)]
pub struct Expanded {
    indexed_binaries: BTreeMap<Prpa, IndexedBinaries>,
    candidate_files: Option<HashMap<String, CandidateFile>>,
    buildtime: BTreeMap<MultibuildName, buildtime::Selected>,
    pub(crate) format: RepositoryFormat,
    /// Package names with known dependencies before their consumers.
    pub order: Vec<MultibuildName>,
    /// Individual loops cut to compute dependency-first order.
    pub cycles: Vec<Vec<MultibuildName>>,
    /// Strongly connected components used for multi-pass cycle scheduling.
    pub sccs: Vec<Vec<MultibuildName>>,
    /// Header source names used for ordering when different from the OBS package name.
    pub source_names: BTreeMap<MultibuildName, MultibuildName>,
    /// Readiness keys for remote binaries whose worker pin names a different producer.
    pub(crate) remote_sources: HashMap<String, MultibuildName>,
    pub(crate) remote_producers: HashMap<String, (i64, MultibuildName)>,
    pub(crate) missing_providers: BTreeMap<MultibuildName, Vec<SchedulerReason>>,
    /// Known local dependency source names for recipes whose expansion failed.
    pub(crate) unresolved: BTreeMap<MultibuildName, Vec<MultibuildName>>,
    /// Build inputs or rebuild-dependency expansion errors, keyed by OBS package name.
    ///
    /// The job writer adds the shared configuration and enqueue-time fields.
    pub packages: BTreeMap<MultibuildName, Result<BuildInfo, String>>,
    /// Installation errors that only matter if the package needs a new build.
    ///
    /// In these cases `packages` still contains the rebuild inputs required for
    /// blocking and metadata comparison; it is not safe to queue that buildinfo.
    pub build_errors: BTreeMap<MultibuildName, String>,
}

impl Expanded {
    pub(crate) fn invalid_buildtime_inputs(&self, package: &MultibuildName) -> bool {
        self.buildtime.contains_key(package)
            && (self.packages.get(package).is_some_and(Result::is_err)
                || self.build_errors.contains_key(package))
    }

    /// Resolve ownership against the immutable binary row IDs from the solver snapshots.
    pub(crate) async fn resolve_producers(
        &mut self,
        conn: &mut sqlx::PgConnection,
        path: &[SchedulingTarget],
        in_flight: impl Fn(&MultibuildName) -> bool,
    ) -> Result<BTreeSet<String>> {
        let (replaced, _) = self.resolve_inputs(conn, path, in_flight, false).await?;
        Ok(replaced)
    }

    /// Pin every worker input to the exact public row or private artifact selected by the solve.
    pub(crate) async fn resolve_candidate_inputs(
        &mut self,
        conn: &mut sqlx::PgConnection,
        path: &[SchedulingTarget],
        in_flight: impl Fn(&MultibuildName) -> bool,
    ) -> Result<CandidateInputs> {
        let (_, selections) = self.resolve_inputs(conn, path, in_flight, true).await?;
        Ok(selections)
    }

    async fn resolve_inputs(
        &mut self,
        conn: &mut sqlx::PgConnection,
        path: &[SchedulingTarget],
        in_flight: impl Fn(&MultibuildName) -> bool,
        exact: bool,
    ) -> Result<(BTreeSet<String>, CandidateInputs)> {
        use obsr_db::build::binaries::{BinaryRepository, PgBinaries};
        let mut replaced = BTreeSet::new();
        let mut selections = BTreeMap::new();
        let mut origins = HashMap::new();
        if let Some(files) = &self.candidate_files {
            for (name, file) in files {
                let input = &file.input;
                origins.insert(
                    name.as_str(),
                    BinaryOrigin {
                        target: &input.prpa,
                        file: Some(BinaryObject {
                            filename: input.filename.clone(),
                            arch: file.arch.clone(),
                            published_version: None,
                            hdrmd5: file.hdrmd5.clone(),
                            sha256: input.sha256.clone(),
                        }),
                        producer: input.producer.clone(),
                        local: true,
                        selection: Some(InputSelection::Fixed(input.clone())),
                    },
                );
            }
        }
        for (prpa, binaries) in &self.indexed_binaries {
            let repo = path
                .iter()
                .find(|repo| {
                    &repo.project == prpa.project()
                        && &repo.repository == prpa.repository()
                        && &repo.target.arch == prpa.arch()
                })
                .context("indexed binary originates outside the build path")?;
            let local = repo.target == path[0].target;
            let names: Vec<_> = binaries.keys().cloned().collect();
            let full = PgBinaries.resolve_full(conn, &repo.target, &names).await?;
            if full.len() != names.len() {
                return Err(CheckConflict::new(ConflictCause::Producers).into());
            }
            for entry in full {
                let (id, binary) = &binaries[&entry.name];
                let stored = entry.binary;
                let mut selection = None;
                let file = if stored.id == *id {
                    let BinaryKind::Package(header) = stored.file.kind else {
                        return Err(CheckConflict::new(ConflictCause::Producers).into());
                    };
                    if &header.name != binary
                        || !self
                            .format
                            .binary_suffixes()
                            .iter()
                            .any(|&suffix| stored.file.filename.as_str().ends_with(suffix))
                    {
                        return Err(CheckConflict::new(ConflictCause::Producers).into());
                    }
                    if exact {
                        selection = Some(InputSelection::Legacy(LegacyInput {
                            name: binary.clone(),
                            prpa: prpa.clone(),
                            producer: stored.package.clone(),
                            filename: stored.file.filename.clone(),
                            sha256: stored.file.sha256.clone(),
                            size: stored.file.size,
                            shard: ShardId(repo.repo_shard_id),
                        }));
                    }
                    Some(BinaryObject {
                        filename: stored.file.filename,
                        arch: header.arch,
                        published_version: Some(BinaryVersion {
                            epoch: header.epoch,
                            version: header.version,
                            release: header.release,
                        }),
                        hdrmd5: header.hdrmd5,
                        sha256: stored.file.sha256,
                    })
                } else {
                    // Only a local in-flight build can explain a changed selection.
                    // Repository uploads have no in-flight job.
                    if exact || !local || !stored.package.as_package().is_some_and(&in_flight) {
                        return Err(CheckConflict::new(ConflictCause::Producers).into());
                    }
                    replaced.insert(binary.clone());
                    None
                };
                if !local && let Producer::Package(package) = &stored.package {
                    self.remote_producers
                        .insert(binary.clone(), (repo.target.repository_id, package.clone()));
                }
                origins.insert(
                    binary.as_str(),
                    BinaryOrigin {
                        target: prpa,
                        file,
                        producer: stored.package,
                        local,
                        selection,
                    },
                );
            }
        }
        let project_boot_arch = path[0].target.arch.as_str() == "x86_64";
        for (package, result) in &mut self.packages {
            let Ok(info) = result else { continue };
            let track_objects = project_boot_arch && is_boot_package(package);
            let mut missing = BTreeSet::new();
            let mut inputs = Vec::new();
            let collect = exact && !self.build_errors.contains_key(package);
            let mut boot_error = None;
            for dep in &mut info.build_dependencies {
                let Some(name) = dep.name.as_deref() else {
                    continue;
                };
                let origin = origins.get(name);
                let boot = project_boot_arch && is_boot_dependency(dep);
                let rpm_install = self.format == RepositoryFormat::Rpm
                    && (dep.preinstall == Some(true) || dep.vminstall == Some(true));
                let rebuild_input = track_objects && dep.notmeta != Some(true);
                if boot || rpm_install || rebuild_input || collect {
                    let Some(origin) = origin else {
                        if !rpm_install && !collect {
                            boot_error = Some(format!("{name} has no indexed object"));
                            break;
                        }
                        missing.insert(name);
                        continue;
                    };
                    // Never add the digest of a newer selection to an older solve.
                    let Some(file) = &origin.file else {
                        return Err(CheckConflict::new(ConflictCause::Producers).into());
                    };
                    if dep.project.as_ref() != Some(origin.target.project())
                        || dep.repository.as_ref() != Some(origin.target.repository())
                        || dep.repoarch.as_ref() != Some(origin.target.arch())
                        || dep.hdrmd5.as_ref() != Some(&file.hdrmd5)
                        || dep.arch.as_ref() != Some(&file.arch)
                        || ((boot || rebuild_input)
                            && file
                                .published_version
                                .as_ref()
                                .is_some_and(|version| !version.matches(dep)))
                    {
                        return Err(CheckConflict::new(ConflictCause::Producers).into());
                    }
                    if boot {
                        let arch = if self.format == RepositoryFormat::Debian {
                            "amd64"
                        } else {
                            "x86_64"
                        };
                        let producer = origin.producer.as_package();
                        // Private SCC artefacts are not published boot inputs.
                        if file.arch.as_str() != arch
                            || producer.is_none()
                            || file.published_version.is_none()
                        {
                            boot_error = Some(format!(
                                "VMinstall: {BOOT_PACKAGE} must be a published {arch} binary"
                            ));
                            break;
                        }
                        if origin.local && producer == Some(package) {
                            boot_error = Some(format!(
                                "VMinstall: {BOOT_PACKAGE} makes {package} depend on itself"
                            ));
                            break;
                        }
                    }
                    if rpm_install {
                        dep.annotation = Some(buildtime::rpm_pin_annotation(&file.sha256));
                    } else if boot {
                        dep.annotation = Some(format!("obsr-bootstrap-sha256:{}", file.sha256));
                    } else if rebuild_input {
                        dep.annotation = Some(format!("{REBUILD_OBJECT_PREFIX}{}", file.sha256));
                    }
                    if collect {
                        let selection = origin
                            .selection
                            .as_ref()
                            .context("candidate dependency has no immutable input selection")?;
                        inputs.push(selection.clone());
                    }
                }
                if let Some(origin) = origin {
                    dep.binary = origin.file.as_ref().map(|file| file.filename.clone());
                    match &origin.producer {
                        Producer::Package(owner)
                            if (boot
                                || rebuild_input
                                || origin.local
                                || self.format != RepositoryFormat::Rpm)
                                && dep.package.as_ref() != Some(owner) =>
                        {
                            let source = dep.package.replace(owner.clone());
                            if !origin.local
                                // APK scheduler states are keyed by the actual producer.
                                && self.format != RepositoryFormat::Apk
                                && let Some(source) = source
                                && !self.remote_sources.contains_key(name)
                            {
                                self.remote_sources.insert(name.to_owned(), source);
                            }
                        }
                        Producer::Volatile => dep.package = None,
                        // Remote RPM job XML retains the physical header's source.
                        Producer::Package(_) => {}
                    }
                }
            }
            if let Some(error) = boot_error {
                *result = Err(error);
            } else if !missing.is_empty() {
                let what = if exact {
                    "build inputs"
                } else {
                    "pre/vminstall RPMs"
                };
                *result = Err(format!(
                    "{what} have no indexed object: {}",
                    missing.into_iter().collect::<Vec<_>>().join(", ")
                ));
            } else if collect {
                selections.insert(package.clone(), inputs);
            }
        }
        for (package, selected) in &self.buildtime {
            if self.build_errors.contains_key(package) {
                continue;
            }
            let Some(result) = self.packages.get_mut(package) else {
                continue;
            };
            if let Ok(info) = result
                && let Err(error) = selected.check_assignment(info, |name| {
                    origins.get(name)?.file.as_ref().map(|file| &file.sha256)
                })
            {
                *result = Err(error);
                selections.remove(package);
            }
        }
        Ok((replaced, selections))
    }
}

struct BinaryOrigin<'a> {
    target: &'a Prpa,
    file: Option<BinaryObject>,
    producer: Producer,
    local: bool,
    selection: Option<InputSelection>,
}

struct BinaryObject {
    filename: FileName,
    arch: Arch,
    published_version: Option<BinaryVersion>,
    hdrmd5: Md5,
    sha256: Sha256,
}

struct BinaryVersion {
    epoch: u32,
    version: String,
    release: String,
}

impl BinaryVersion {
    fn matches(&self, dep: &BuildDependency) -> bool {
        dep.version.as_deref() == Some(self.version.as_str())
            && dep.release.as_deref().unwrap_or_default() == self.release
            && dep.epoch.as_deref().unwrap_or("0").parse() == Ok(self.epoch)
    }
}

pub(super) fn is_boot_package(package: &MultibuildName) -> bool {
    base_name(package).is_ok_and(|base| base == BOOT_PACKAGE)
}

fn is_boot_dependency(dep: &BuildDependency) -> bool {
    dep.vminstall == Some(true) && dep.name.as_deref() == Some(BOOT_PACKAGE)
}

#[derive(Debug)]
struct SolvExpander<'a> {
    pool: &'a mut Pool,
    engine: &'a Expander,
    missing: Option<&'a RefCell<Vec<SchedulerReason>>>,
}

impl DepExpander for SolvExpander<'_> {
    fn expand(&mut self, _config: &BuildConfig, request: &ExpandRequest) -> Expansion {
        let args = request.to_upstream_args();
        let args = args
            .iter()
            .map(solv_text)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| ExpandError {
                diagnostics: vec![error.into()],
            })?;
        let result = self
            .engine
            .expand(self.pool, &SolvRequest::from_args(args))
            .map_err(|problems| {
                if let Some(missing) = self.missing {
                    let mut missing = missing.borrow_mut();
                    let available = REASON_PREFIX_LIMIT - missing.len();
                    missing.extend(
                        problems
                            .iter()
                            .filter_map(|problem| match problem {
                                ExpandProblem::NoProvider { dependency, .. } => Some(dependency),
                                _ => None,
                            })
                            .take(available)
                            .map(|dependency| missing_provider(dependency)),
                    );
                }
                ExpandError {
                    diagnostics: problems
                        .into_iter()
                        .map(|problem| problem.to_string().into())
                        .collect(),
                }
            })?;
        Ok(ExpandResult {
            packages: result.packages.into_iter().map(BString::from).collect(),
            native: result.native.into_iter().map(BString::from).collect(),
        })
    }
}

fn solv_text(value: &BString) -> Result<&str, String> {
    // The native API takes text and would otherwise truncate at an embedded NUL.
    let text = str::from_utf8(value.as_slice())
        .map_err(|_| format!("invalid UTF-8 in dependency {value:?}"))?;
    if text.contains('\0') {
        return Err(format!("invalid NUL in dependency {value:?}"));
    }
    Ok(text)
}

fn solv_list<'a>(values: impl IntoIterator<Item = &'a BString>) -> Result<Vec<String>, String> {
    values
        .into_iter()
        .map(|value| solv_text(value).map(str::to_owned))
        .collect()
}

fn config_for_solv(config: &BuildConfig) -> Result<ExpanderConfig, String> {
    let flag = |name: &[u8]| config.expandflag(name).is_some_and(|flag| flag.is_truthy());
    let fileprovides = config
        .fileprovides
        .iter()
        .map(|(file, providers)| Ok((solv_text(file)?.to_owned(), solv_list(providers)?)))
        .collect::<Result<_, String>>()?;

    Ok(ExpanderConfig {
        prefer: solv_list(&config.prefer)?,
        // read_config splits scoped multi-argument rules like consumer:a,b
        // into the individual pairs that the solv expander consumes.
        ignore: solv_list(&config.ignoreh)?,
        conflict: solv_list(&config.conflict)?,
        fileprovides,
        ignore_conflicts: flag(b"ignoreconflicts"),
        do_recommends: flag(b"dorecommends"),
        do_supplements: flag(b"dosupplements"),
        keep_file_requires: flag(b"keepfilerequires"),
        ..ExpanderConfig::default()
    })
}

/// Read scheduler blacklist and whitelist entries, in that order.
///
/// An empty whitelist imposes no restriction.
#[must_use]
pub fn build_filters(config: &BuildConfig) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut excluded = BTreeSet::new();
    let mut only = BTreeSet::new();
    for flag in &config.buildflags {
        if let Some(name) = flag
            .as_slice()
            .strip_prefix(b"excludebuild:")
            .and_then(|v| str::from_utf8(v).ok())
        {
            excluded.insert(name.to_owned());
        } else if let Some(name) = flag
            .as_slice()
            .strip_prefix(b"onlybuild:")
            .and_then(|v| str::from_utf8(v).ok())
        {
            only.insert(name.to_owned());
        }
    }
    (excluded, only)
}

struct Pending {
    tracked: Vec<BString>,
    build: Result<Vec<BString>, String>,
}

struct CheckedInstalls {
    lists: InstallLists,
    system_error: Option<InstallFailure>,
    missing_declared: Option<InstallFailure>,
}

struct InstallFailure {
    details: String,
    reasons: Vec<SchedulerReason>,
}

#[derive(Default)]
struct ExpansionState<'a> {
    installs: Option<CheckedInstalls>,
    observed: Option<&'a RefCell<Vec<SchedulerReason>>>,
}

fn load_repositories(
    input: &Prepared,
    pool: &mut Pool,
    candidate: Option<&CandidateOverlay<'_>>,
) -> Result<()> {
    for (index, repo) in input.solv.iter().enumerate() {
        let name = repo.target.prp().to_string();
        let repo = pool
            .repo_from_full_solv(&name, &repo.bytes)
            .with_context(|| format!("repository '{name}' is unavailable"))?;
        if index == 0
            && let Some(candidate) = candidate
        {
            candidate.update(pool, repo)?;
        }
    }
    pool.create_whatprovides(RepoOrder::Ordered)
        .with_context(|| format!("repository '{}' is unavailable", input.target.prp()))
}

fn expand_package(
    env: &mut BuildEnv<'_, SolvExpander<'_>>,
    config: &BuildConfig,
    hashes: &PreparedHashes,
    state: &mut ExpansionState<'_>,
    recipe: &PreparedRecipe,
    previous_subpacks: &[String],
    add: &[String],
) -> Result<Pending, String> {
    let subpacks: Vec<_> = previous_subpacks
        .iter()
        .map(|name| BString::from(name.as_str()))
        .collect();
    let mut request = ExpandRequest::from_args(&recipe.info.deps);
    for root in recipe.buildtime.roots() {
        if !request
            .direct
            .iter()
            .any(|dep| dep.as_slice() == root.as_bytes())
        {
            request.direct.push(root.into());
        }
    }
    let tracked = env
        .get_deps(&subpacks, &request)
        .map_err(|error| details(&error))?
        .packages;
    let installs = state.installs.get_or_insert_with(|| {
        let (system, error) = match env.get_sysbuild(None, &[]) {
            Ok(system) => (system.unwrap_or_default(), None),
            Err(error) => (
                Vec::new(),
                Some(InstallFailure {
                    details: details(&error),
                    reasons: state.observed.map_or_else(Vec::new, RefCell::take),
                }),
            ),
        };
        let lists = InstallLists {
            preinstall: env.get_preinstalls().into_owned(),
            vminstall: env.get_vminstalls().into_owned(),
            runscripts: env.get_runscripts().to_vec(),
            system,
        };
        CheckedInstalls {
            missing_declared: missing_installs(hashes, &lists),
            lists,
            system_error: error,
        }
    });
    let build = if let Some(missing) = installs
        .system_error
        .as_ref()
        .or(installs.missing_declared.as_ref())
    {
        if let Some(observed) = state.observed {
            observed.borrow_mut().extend_from_slice(&missing.reasons);
        }
        Err(missing.details.clone())
    } else {
        request.flags.ignore_config_ignores |= !installs.lists.system.is_empty();
        request
            .direct
            .extend(add.iter().map(|dep| BString::from(dep.as_str())));
        // OBS filters recipe prereqs before deferring them to build expansion.
        let info = &recipe.info;
        request.deferred.extend(
            info.prereqs
                .iter()
                .filter(|dep| {
                    !dep.starts_with(b"%")
                        && (!dep.starts_with(b"/")
                            || config.fileprovides.contains_key(dep.as_slice()))
                        && !info.deps.contains(dep)
                        && !info.subpacks.contains(dep)
                })
                .cloned(),
        );
        env.get_build(&subpacks, &request)
            .map(|result| result.packages)
            .map_err(|error| details(&error))
    };
    Ok(Pending { tracked, build })
}

/// Resolve package dependencies and construct scheduler job buildinfo.
///
/// Call this from the scheduler's blocking task: the libsolv pool stays within
/// that task and loads only the repository snapshots already fetched by `Sources`.
///
/// # Errors
///
/// Returns a target-wide error for invalid repository snapshots or expander
/// configuration. Dependency and installation errors remain package-local.
pub fn expand(input: &Prepared) -> Result<Expanded> {
    expand_with(input, None)
}

pub(crate) fn expand_candidate(
    input: &Prepared,
    candidate: &CandidateOverlay<'_>,
) -> Result<Expanded> {
    expand_with(input, Some(candidate))
}

fn expand_with(input: &Prepared, candidate: Option<&CandidateOverlay<'_>>) -> Result<Expanded> {
    let format =
        effective_format(&input.config).map_err(|error| anyhow!("project config: {error}"))?;
    let mut pool = pool_for(format);
    load_repositories(input, &mut pool, candidate)?;
    let hashes = pool.prepare_full_hashes(&input.target.prp().to_string(), &Default::default());
    let (excluded, only) = build_filters(&input.config);
    let target = &input.target;
    let boot_declared = target.arch().as_str() == "x86_64"
        && input
            .config
            .vminstall
            .iter()
            .any(|name| name.as_slice() == BOOT_PACKAGE.as_bytes());
    let project_build = flags::enabled(
        &input.project_flags,
        FlagKind::Build,
        target.repository(),
        target.arch(),
        FlagState::Enable,
    );
    let project_lock = flags::enabled(
        &input.project_flags,
        FlagKind::Lock,
        target.repository(),
        target.arch(),
        FlagState::Disable,
    );
    let mut pending = BTreeMap::new();
    let mut producers = HashMap::new();
    let observed = RefCell::default();
    let mut state = ExpansionState {
        observed: Some(&observed),
        ..ExpansionState::default()
    };
    let mut missing_providers = BTreeMap::new();
    {
        let config =
            config_for_solv(&input.config).map_err(|error| anyhow!("project config: {error}"))?;
        let engine = Expander::new(&mut pool, &config);
        let adapter = SolvExpander {
            pool: &mut pool,
            engine: &engine,
            missing: Some(&observed),
        };
        let mut env = BuildEnv::new(&input.config, adapter);
        for (name, package) in &input.packages {
            let Some(recipe) = &package.recipe else {
                continue;
            };
            // A physical source name need not be its OBS package name. A
            // repeated source name cannot identify a unique package by itself.
            producers
                .entry(source_name(name, recipe))
                .and_modify(|entry| *entry = None)
                .or_insert(Some(name));
            if name.as_str() == "_product"
                || package.recipe_excluded(target.arch(), &input.config)
                || package.error.is_some()
                || package.source_error().is_some()
                || excluded.contains(name.as_str())
                || (!only.is_empty() && !only.contains(name.as_str()))
                || !link_eligible(package.origin, input.linked_build)
                || !flags::enabled(
                    &package.flags,
                    FlagKind::Build,
                    target.repository(),
                    target.arch(),
                    flags::state(project_build),
                )
                || flags::enabled(
                    &package.flags,
                    FlagKind::Lock,
                    target.repository(),
                    target.arch(),
                    flags::state(project_lock),
                )
            {
                continue;
            }
            pending.insert(
                name,
                expand_package(
                    &mut env,
                    &input.config,
                    &hashes,
                    &mut state,
                    recipe,
                    subpackages(source_name(name, recipe), &hashes),
                    &[],
                ),
            );
            let reasons = observed.take();
            if !reasons.is_empty() {
                missing_providers.insert(name.clone(), reasons);
            }
        }
    }

    let order = sort(input, &pool, format, &hashes, &pending, &producers);
    let job = JobInfo::new(input);
    let mut binaries = BinaryInputs::new(
        &pool,
        &hashes,
        target,
        producers,
        input.solv.iter().map(|repo| &repo.target),
    );
    let empty_installs = InstallLists::default();
    let project_debug = project_debuginfo(input);
    let mut build_errors = BTreeMap::new();
    let mut buildtime = BTreeMap::new();
    let packages = pending
        .into_iter()
        .map(|(name, result)| {
            let package = &input.packages[name];
            let recipe = package
                .recipe
                .as_ref()
                .expect("expanded packages have recipes");
            if !recipe.buildtime.is_empty() {
                buildtime.insert(name.clone(), recipe.buildtime);
            }
            let result = result.and_then(|pending| {
                if boot_declared && is_boot_package(name) {
                    return Err(format!(
                        "VMinstall: {BOOT_PACKAGE} is not allowed in its own bootstrap build"
                    ));
                }
                let installs = state
                    .installs
                    .as_ref()
                    .expect("dependencies resolved after install checks");
                if (boot_declared || format == RepositoryFormat::Rpm)
                    && let Some(missing) = &installs.missing_declared
                {
                    return Err(missing.details.clone());
                }
                let build_dependencies = match pending.build.and_then(|build| {
                    binaries.dependencies(&installs.lists, &pending.tracked, &build)
                }) {
                    Ok(dependencies) => dependencies,
                    Err(error) => {
                        let tracked =
                            binaries.dependencies(&empty_installs, &pending.tracked, &[])?;
                        build_errors.insert(name.clone(), error);
                        tracked
                    }
                };
                if boot_declared
                    && !build_errors.contains_key(name)
                    && !build_dependencies.iter().any(is_boot_dependency)
                {
                    return Err(format!(
                        "VMinstall: {BOOT_PACKAGE} did not select a real binary named {BOOT_PACKAGE}"
                    ));
                }
                let mut info = job.package(
                    name,
                    package,
                    recipe,
                    subpackages(source_name(name, recipe), &hashes),
                    package_debuginfo(input, package, project_debug),
                )?;
                info.build_dependencies = build_dependencies;
                info.needed = Some(order.needed.get(name.as_str()).copied().unwrap_or_default());
                Ok(info)
            });
            (name.clone(), result)
        })
        .collect();

    Ok(Expanded {
        format,
        buildtime,
        candidate_files: candidate.map(|candidate| candidate.selected_files(&pool, &hashes)),
        indexed_binaries: binaries
            .indexed_binaries
            .into_iter()
            .map(|(target, binaries)| (target.clone(), binaries))
            .collect(),
        order: order.packages,
        cycles: order.cycles,
        sccs: order.sccs,
        source_names: order.source_names,
        remote_sources: HashMap::new(),
        remote_producers: HashMap::new(),
        missing_providers,
        unresolved: order.unresolved,
        packages,
        build_errors,
    })
}

/// One prepared package or uploaded recipe to resolve without scheduling.
#[derive(Debug)]
pub(crate) struct BuildInfoOptions<'a> {
    pub name: &'a MultibuildName,
    pub upload: bool,
    pub repository_upload: bool,
    pub add: &'a [String],
    pub debug: bool,
    pub internal: bool,
    pub local_deps: Option<&'a MemRepo>,
}

impl BuildInfoOptions<'_> {
    fn view(&self) -> BuildInfoView {
        if self.internal {
            BuildInfoView::Internal
        } else {
            BuildInfoView::Public
        }
    }
}

/// Solve a buildinfo request, ignoring the scheduler's build, lock and link filters.
///
/// Call from a blocking task after preparation validates the requested package and source.
/// Package errors are reported in the XML; failure to load trusted solv inputs is transient.
pub(crate) fn expand_buildinfo(
    input: &Prepared,
    options: BuildInfoOptions<'_>,
) -> Result<BuildInfo> {
    let package = &input.packages[options.name];
    let mut info = JobInfo::source_base(
        &input.target,
        (!options.repository_upload).then_some(options.name),
        package,
    );
    if options.upload {
        // The upload filename identifies the parser, not a stored source file.
        info.file = None;
    }
    let recipe = package.recipe.as_ref();
    if let Some(error) = &package.error {
        info.error = Some(error.clone());
    } else if package.aggregate.is_some() {
        info.error = Some("aggregate packages do not have a build job".into());
    } else if let Some(recipe) = recipe {
        let version = if options.upload {
            Ok(())
        } else {
            JobInfo::set_versrel(&mut info, package, recipe)
        };
        let debuginfo = package_debuginfo(input, package, project_debuginfo(input));
        info.debuginfo = debuginfo.then_some(true);
        info.check = Some(flags::check(
            &input.target,
            &input.project_flags,
            &package.flags,
        ));
        if !options.upload && package.recipe_excluded(input.target.arch(), &input.config) {
            info.error = Some("excluded".into());
        } else if let Err(error) = version {
            info.error = Some(error);
        } else {
            match solve_buildinfo(input, &options, recipe, &mut info) {
                Ok(subpackages) => {
                    match JobInfo::set_recipe_fields(&mut info, recipe, options.view()) {
                        Ok(()) => info.subpackages = subpackages,
                        Err(error) => info.error = Some(error),
                    }
                }
                Err(BuildInfoIssue::Broken(error)) => info.error = Some(error),
                Err(BuildInfoIssue::Unresolvable(error)) => {
                    info.error = Some(format!("unresolvable: {error}"));
                }
                Err(BuildInfoIssue::Unavailable(error)) => return Err(error),
            }
        }
    } else {
        info.error = Some("excluded".into());
    }
    if !options.internal {
        fixup(&mut info, recipe.filter(|_| options.upload));
    }
    Ok(info)
}

enum BuildInfoIssue {
    Broken(String),
    Unresolvable(String),
    Unavailable(anyhow::Error),
}

fn solve_buildinfo(
    input: &Prepared,
    options: &BuildInfoOptions<'_>,
    recipe: &PreparedRecipe,
    info: &mut BuildInfo,
) -> Result<Vec<String>, BuildInfoIssue> {
    let broken_config = |error| BuildInfoIssue::Broken(format!("project config: {error}"));
    let format = effective_format(&input.config).map_err(broken_config)?;
    let mut pool = pool_for(format);
    if let Some(repo) = options.local_deps {
        let invalid =
            |error| BuildInfoIssue::Unresolvable(format!("invalid local dependencies: {error}"));
        let binaries = repo
            .packages()
            .map(local_binary)
            .collect::<Result<Vec<_>, _>>()
            .map_err(invalid)?;
        if !binaries.is_empty() {
            pool.repo_from_data(LOCAL_DEPS_REPO, &binaries)
                .map_err(|error| invalid(error.to_string()))?;
        }
    }
    load_repositories(input, &mut pool, None).map_err(BuildInfoIssue::Unavailable)?;
    let repository = input.target.prp().to_string();
    let apk_upload = options.upload && format == RepositoryFormat::Apk;
    let named_apk_upload = apk_upload && !options.repository_upload;
    let (hashes, source) = if apk_upload && options.repository_upload {
        // An anonymous upload has no OBS producer, so match by header origin.
        (
            pool.prepare_hashes(&repository, &Default::default()),
            recipe_source_name(options.name, recipe),
        )
    } else {
        (
            pool.prepare_full_hashes(&repository, &Default::default()),
            source_name(options.name, recipe),
        )
    };
    // A repository POST has no OBS producer. Its map key is not an Arch package identity.
    let anonymous_arch = options.repository_upload && recipe.kind == RecipeType::Arch;
    let previous_subpacks = if anonymous_arch {
        &[][..]
    } else {
        subpackages(source, &hashes)
    };
    let mut config = config_for_solv(&input.config).map_err(broken_config)?;
    if options.debug {
        config.expand_debug = 4; // Capture without printing user-controlled trace text.
    }
    let engine = Expander::new(&mut pool, &config);
    let mut state = ExpansionState::default();
    // Newc selects the actual recipe independently of the repository Binarytype.
    let recipe_type = recipe_format(recipe.kind)
        .expect("only supported formats prepare a recipe")
        .recipe()
        .as_bytes();
    let build_config = if recipe_type == input.config.recipe_type.as_slice() {
        Cow::Borrowed(&input.config)
    } else {
        let mut config = input.config.clone();
        config.recipe_type = recipe_type.into();
        Cow::Owned(config)
    };
    let pending = {
        let adapter = SolvExpander {
            pool: &mut pool,
            engine: &engine,
            missing: None,
        };
        let mut env = BuildEnv::new(&build_config, adapter);
        expand_package(
            &mut env,
            &build_config,
            &hashes,
            &mut state,
            recipe,
            previous_subpacks,
            options.add,
        )
    };
    if options.debug {
        let trace = engine.take_debug_trace();
        info.expanddebug = Some(
            String::from_utf8(trace)
                .unwrap_or_else(|error| String::from_utf8_lossy(error.as_bytes()).into_owned()),
        );
    }
    let pending = pending.map_err(BuildInfoIssue::Unresolvable)?;
    let build = pending.build.map_err(BuildInfoIssue::Unresolvable)?;
    let installs = &state
        .installs
        .as_ref()
        .expect("dependencies resolved after install checks")
        .lists;
    let producers = if options.internal && !anonymous_arch {
        HashMap::from([(source, info.package.as_ref())])
    } else {
        HashMap::new()
    };
    let mut binaries = BinaryInputs::new(
        &pool,
        &hashes,
        &input.target,
        producers,
        input.solv.iter().map(|repo| &repo.target),
    )
    .with_view(options.view());
    info.build_dependencies = binaries
        .dependencies(installs, &pending.tracked, &build)
        .map_err(BuildInfoIssue::Unresolvable)?;
    info.paths = JobInfo::paths(input);
    if named_apk_upload {
        if !options.internal && !recipe.info.subpacks.is_empty() {
            return Ok(Vec::new()); // Public fixup displays the parsed names.
        }
        // POST's origin-based display fallback is independent of self-dependency filtering.
        return Ok(pool
            .prepare_hashes(&repository, &Default::default())
            .subpacks
            .remove(recipe_source_name(options.name, recipe))
            .unwrap_or_default());
    }
    if !options.upload
        || options.internal
        || matches!(recipe.kind, RecipeType::Dsc | RecipeType::Apk)
    {
        return Ok(previous_subpacks.to_vec());
    }
    if anonymous_arch
        && recipe.info.subpacks.is_empty()
        && let Some(name) = &recipe.info.name
    {
        // BSRepServer uses pkg2srcname, not the catalog's split-package owner.
        // These display candidates must not be used for self-dependency filtering.
        return Ok(hashes
            .dep2pkg
            .into_iter()
            .filter_map(|(binary, id)| {
                (pool.pkg(id)?.source_name().as_bytes() == name.as_slice()).then_some(binary)
            })
            .collect());
    }
    Ok(Vec::new())
}

fn local_binary(package: &RepoPackage) -> Result<BinaryInfo, String> {
    let optional = |value: &Option<BString>| {
        value
            .as_ref()
            .map(solv_text)
            .transpose()
            .map(|value| value.map(str::to_owned))
    };
    Ok(BinaryInfo {
        name: solv_text(&package.name)?.to_owned(),
        arch: optional(&package.arch)?.unwrap_or_default(),
        epoch: optional(&package.epoch)?,
        version: optional(&package.version)?.unwrap_or_default(),
        release: optional(&package.release)?,
        multiarch: optional(&package.multiarch)?,
        provides: solv_list(&package.provides)?,
        requires: solv_list(&package.requires)?,
        conflicts: solv_list(&package.conflicts)?,
        obsoletes: solv_list(&package.obsoletes)?,
        recommends: solv_list(&package.recommends)?,
        supplements: solv_list(&package.supplements)?,
        ..BinaryInfo::default()
    })
}

fn project_debuginfo(input: &Prepared) -> bool {
    flags::enabled(
        &input.project_flags,
        FlagKind::Debuginfo,
        input.target.repository(),
        input.target.arch(),
        flags::state(
            input
                .config
                .buildflag(b"debuginfo")
                .is_some_and(|flag| flag.is_truthy()),
        ),
    )
}

fn package_debuginfo(input: &Prepared, package: &PreparedPackage, project_debug: bool) -> bool {
    flags::enabled(
        &package.flags,
        FlagKind::Debuginfo,
        input.target.repository(),
        input.target.arch(),
        flags::state(project_debug),
    )
}

fn link_eligible(origin: LinkOrigin, mode: Option<LinkedBuildMode>) -> bool {
    match mode.unwrap_or(LinkedBuildMode::Off) {
        LinkedBuildMode::Off => origin == LinkOrigin::Own,
        LinkedBuildMode::AllDirect => origin != LinkOrigin::Indirect,
        _ => true,
    }
}

fn source_name<'a>(name: &'a MultibuildName, recipe: &'a PreparedRecipe) -> &'a str {
    if matches!(recipe.kind, RecipeType::Arch | RecipeType::Apk) {
        // The catalog producer includes the OBS flavor and need not match
        // either the recipe name or, for APK, the header's origin.
        name.as_str()
    } else {
        recipe_source_name(name, recipe)
    }
}

fn recipe_source_name<'a>(name: &'a MultibuildName, recipe: &'a PreparedRecipe) -> &'a str {
    recipe
        .info
        .name
        .as_ref()
        .and_then(|name| str::from_utf8(name.as_slice()).ok())
        .unwrap_or(name.as_str())
}

fn subpackages<'a>(source: &str, hashes: &'a PreparedHashes) -> &'a [String] {
    hashes.subpacks.get(source).map_or(&[], Vec::as_slice)
}

fn details(error: &ExpandError) -> String {
    error
        .diagnostics
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

fn missing_provider(dependency: &str) -> SchedulerReason {
    // The solver supplies the canonical requirement, not a rendered problem.
    // Rich expressions remain intact: projecting one alternative as mandatory
    // would misrepresent the solver's result.
    let (capability, constraint) = dependency
        .split_once(' ')
        .filter(|(name, constraint)| {
            let mut tokens = constraint.split_ascii_whitespace();
            let op = tokens.next();
            let _version = tokens.next();
            !name.starts_with('(')
                && matches!(
                    op,
                    Some("<" | "<=" | "=" | "==" | ">=" | ">" | "!=" | "<>" | "<=>")
                )
                && tokens.next().is_none()
        })
        .map_or((dependency, None), |(name, tail)| (name, Some(tail)));
    let multiarch = capability
        .strip_suffix(":any")
        .filter(|name| !name.is_empty() && !name.bytes().any(|byte| byte.is_ascii_whitespace()));
    let (capability, constraint) = if let Some(name) = multiarch {
        let value =
            constraint.map_or_else(|| ":any".to_owned(), |version| format!(":any {version}"));
        (name, Some(value))
    } else {
        (capability, constraint.map(str::to_owned))
    };
    SchedulerReason::MissingProvider {
        capability: capability.to_owned(),
        constraint,
    }
}

fn missing_installs(hashes: &PreparedHashes, installs: &InstallLists) -> Option<InstallFailure> {
    let missing: BTreeSet<_> = installs
        .preinstall
        .iter()
        .chain(&installs.vminstall)
        .filter(|name| solv_text(name).map_or(true, |name| !hashes.dep2pkg.contains_key(name)))
        .collect();
    (!missing.is_empty()).then(|| {
        let names: Vec<_> = missing.iter().map(ToString::to_string).collect();
        InstallFailure {
            details: format!("missing pre/vminstalls: {}", names.join(", ")),
            reasons: missing
                .into_iter()
                .filter_map(|name| solv_text(name).ok())
                .take(REASON_PREFIX_LIMIT)
                .map(missing_provider)
                .collect(),
        }
    })
}

struct Sorted<'a> {
    packages: Vec<MultibuildName>,
    cycles: Vec<Vec<MultibuildName>>,
    sccs: Vec<Vec<MultibuildName>>,
    source_names: BTreeMap<MultibuildName, MultibuildName>,
    needed: HashMap<&'a str, u64>,
    unresolved: BTreeMap<MultibuildName, Vec<MultibuildName>>,
}

fn sort<'a>(
    input: &'a Prepared,
    pool: &Pool,
    format: RepositoryFormat,
    hashes: &PreparedHashes,
    pending: &BTreeMap<&MultibuildName, Result<Pending, String>>,
    producers: &HashMap<&str, Option<&'a MultibuildName>>,
) -> Sorted<'a> {
    let packages: Vec<_> = input.packages.keys().map(MultibuildName::as_str).collect();
    let uses_catalog_owner = matches!(format, RepositoryFormat::Arch | RepositoryFormat::Apk);
    let dep2src: HashMap<_, _> = hashes
        .dep2src
        .iter()
        .filter(|(bin, _)| {
            !uses_catalog_owner
                || (hashes.depislocal.contains(*bin)
                    && pool
                        .pkg(hashes.dep2pkg[*bin])
                        .is_some_and(|pkg| pkg.obs_producer().is_some()))
        })
        .map(|(bin, source)| (bin.as_str(), source.as_str()))
        .collect();
    let mut pkg2src = HashMap::new();
    let mut dependencies = HashMap::new();
    let mut source_names = BTreeMap::new();
    let mut needed = HashMap::new();
    let mut unresolved = BTreeMap::new();
    for (&name, result) in pending {
        let recipe = input.packages[name]
            .recipe
            .as_ref()
            .expect("expanded packages have recipes");
        let source = source_name(name, recipe);
        pkg2src.insert(name.as_str(), source);
        if source != name.as_str()
            && let Ok(source) = source.parse()
        {
            source_names.insert(name.clone(), source);
        }
        // Like OBS, retain the original names for sorting if expansion failed.
        let deps = result
            .as_ref()
            .map_or(recipe.info.deps.as_slice(), |v| v.tracked.as_slice());
        let deps: Vec<_> = deps
            .iter()
            .filter_map(|dep| str::from_utf8(dep.as_slice()).ok())
            .filter(|dep| {
                !uses_catalog_owner
                    || dep2src.contains_key(dep)
                    || !hashes.dep2pkg.contains_key(*dep)
            })
            .collect();
        let mut upstream = Vec::new();
        for &dep in &deps {
            let source = dep2src.get(dep).copied().unwrap_or(dep);
            if let Some(producer) = producers
                .get(source)
                .copied()
                .flatten()
                .or_else(|| input.packages.get_key_value(source).map(|(name, _)| name))
            {
                *needed.entry(producer.as_str()).or_default() += 1;
                if result.is_err() {
                    let source = input.packages[producer]
                        .recipe
                        .as_ref()
                        .and_then(|recipe| source_name(producer, recipe).parse().ok());
                    upstream.push(source.unwrap_or_else(|| producer.clone()));
                }
            } else if result.is_err()
                && producers.contains_key(source)
                && let Ok(source) = source.parse()
            {
                // The header name names several local producers. Resolve
                // the whole source group when building the pending graph.
                upstream.push(source);
            }
        }
        if !upstream.is_empty() {
            unresolved.insert(name.clone(), upstream);
        }
        dependencies.insert(name.as_str(), deps);
    }
    let sorted = depsort2(
        &dependencies,
        Some(&dep2src),
        Some(&pkg2src),
        &packages,
        SccMode::Both,
    );
    let key = |name: &&str| {
        input
            .packages
            .get_key_value(*name)
            .expect("sort only returns supplied package names")
            .0
            .clone()
    };
    let mut groups = sorted.cycles.splitn(2, Vec::is_empty);
    let sccs = groups
        .next()
        .unwrap_or_default()
        .iter()
        .map(|group| group.iter().copied().map(key).collect())
        .collect();
    let cycles = groups
        .next()
        .unwrap_or_default()
        .iter()
        .map(|group| group.iter().copied().map(key).collect())
        .collect();
    Sorted {
        packages: sorted.order.into_iter().map(key).collect(),
        cycles,
        sccs,
        source_names,
        needed,
        unresolved,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use obsr_buildrecipe::{
        prjconf::read_config,
        recipe::{RecipeContext, RecipeInfo, RecipeParser},
    };

    use super::*;

    #[test]
    fn ordered_path_and_file_provider_rules_apply_through_build_env() {
        let package = |name: &str, requires: &str| BinaryInfo {
            name: name.into(),
            arch: "noarch".into(),
            version: "1".into(),
            provides: vec![format!("{name} = 1")],
            requires: vec![requires.into()],
            ..BinaryInfo::default()
        };
        let mut pool = Pool::new();
        pool.repo_from_data("Main/default", &[package("dep", "/tool/entry")])
            .expect("first repo");
        pool.repo_from_data(
            "Parent/default",
            &[
                package("dep", "missing-from-parent"),
                BinaryInfo {
                    requires: vec![],
                    ..package("file-provider", "")
                },
            ],
        )
        .expect("fallback repo");
        pool.create_whatprovides(RepoOrder::Ordered)
            .expect("provider index");
        let config = read_config(
            b"x86_64",
            b"Type: spec\nFileProvides: /tool/entry file-provider",
        );
        let engine = Expander::new(&mut pool, &config_for_solv(&config).expect("valid config"));
        let adapter = SolvExpander {
            pool: &mut pool,
            engine: &engine,
            missing: None,
        };
        let mut env = BuildEnv::new(&config, adapter);
        let deps = env
            .get_deps(&[], &ExpandRequest::from_args(["dep"]))
            .expect("the ordered path selects the first dep and the configured file provider");
        assert_eq!(
            deps.packages,
            vec![BString::from("dep"), BString::from("file-provider")]
        );
    }

    #[test]
    fn missing_requirements_keep_upstream_diagnostic_punctuation() {
        let mut pool = Pool::new();
        pool.create_whatprovides(RepoOrder::Ordered)
            .expect("empty provider index");
        let config = read_config(b"x86_64", b"Type: spec");
        let engine = Expander::new(&mut pool, &config_for_solv(&config).expect("valid config"));
        let observed = RefCell::default();
        let adapter = SolvExpander {
            pool: &mut pool,
            engine: &engine,
            missing: Some(&observed),
        };
        let mut env = BuildEnv::new(&config, adapter);
        let error = env
            .get_deps(
                &[],
                &ExpandRequest::from_args(["missing-a >= 2", "missing-b"]),
            )
            .expect_err("requirements have no providers");
        assert_eq!(
            details(&error),
            "nothing provides missing-a >= 2, nothing provides missing-b"
        );
        assert_eq!(
            observed.take(),
            [
                SchedulerReason::MissingProvider {
                    capability: "missing-a".to_owned(),
                    constraint: Some(">= 2".to_owned()),
                },
                SchedulerReason::MissingProvider {
                    capability: "missing-b".to_owned(),
                    constraint: None,
                },
            ]
        );
    }

    #[test]
    fn extra_dependency_selects_its_named_binary_without_entering_meta() {
        let binary = |name: &str, extra: &[&str]| BinaryInfo {
            name: name.into(),
            arch: "noarch".into(),
            version: "1".into(),
            provides: std::iter::once(name.to_owned())
                .chain(extra.iter().copied().map(str::to_owned))
                .collect(),
            ..BinaryInfo::default()
        };
        let mut pool = Pool::new();
        pool.repo_from_data(
            "Main/default",
            &[
                binary("base", &[]),
                binary("helper", &[]),
                binary("addon", &[]),
                binary("alternate", &["addon"]),
            ],
        )
        .expect("repository");
        pool.create_whatprovides(RepoOrder::Ordered)
            .expect("provider index");
        let hashes = pool.prepare_hashes("Main/default", &Default::default());
        let config = read_config(b"x86_64", b"Type: spec\nPrefer: alternate");
        let engine = Expander::new(&mut pool, &config_for_solv(&config).expect("valid config"));
        let adapter = SolvExpander {
            pool: &mut pool,
            engine: &engine,
            missing: None,
        };
        let mut env = BuildEnv::new(&config, adapter);
        let mut info = RecipeInfo::default();
        info.deps.push("base".into());
        info.prereqs.push("helper".into());
        let recipe = PreparedRecipe {
            file: "pkg.spec".parse().expect("recipe filename"),
            kind: RecipeType::Spec,
            info: Arc::new(info),
            buildtime: Default::default(),
        };
        let pending = expand_package(
            &mut env,
            &config,
            &hashes,
            &mut ExpansionState::default(),
            &recipe,
            &[],
            &["addon".to_owned()],
        )
        .expect("meta expansion");
        assert_eq!(pending.tracked, [BString::from("base")]);
        let build = pending.build.expect("build expansion");
        assert!(build.contains(&BString::from("addon")));
        assert!(build.contains(&BString::from("helper")));
        assert!(!build.contains(&BString::from("alternate")));
    }

    fn expand_spec(
        name: &str,
        body: &str,
        config: &[u8],
        providers: &[&str],
    ) -> Result<Pending, String> {
        let config = read_config(b"x86_64", config);
        let file = format!("{name}.spec");
        let spec = format!("Name: {name}\nVersion: 1\nRelease: 1\n{body}\n");
        let info = RecipeParser::new(RecipeType::Spec, &config)
            .expect("spec parser")
            .parse(
                spec.as_bytes(),
                &RecipeContext::for_package(name.as_bytes()),
            )
            .expect("valid spec");
        let recipe = PreparedRecipe {
            file: file.parse().expect("recipe filename"),
            kind: RecipeType::Spec,
            info: Arc::new(info),
            buildtime: Default::default(),
        };

        let binaries: Vec<_> = providers
            .iter()
            .map(|&name| BinaryInfo {
                name: name.into(),
                arch: "noarch".into(),
                version: "1".into(),
                provides: vec![format!("{name} = 1")],
                ..BinaryInfo::default()
            })
            .collect();
        let mut pool = Pool::new();
        pool.repo_from_data("Main/default", &binaries)
            .expect("repository");
        pool.create_whatprovides(RepoOrder::Ordered)
            .expect("provider index");
        let hashes = pool.prepare_hashes("Main/default", &Default::default());
        let engine = Expander::new(&mut pool, &config_for_solv(&config).expect("valid config"));
        let adapter = SolvExpander {
            pool: &mut pool,
            engine: &engine,
            missing: None,
        };
        let mut env = BuildEnv::new(&config, adapter);
        expand_package(
            &mut env,
            &config,
            &hashes,
            &mut ExpansionState::default(),
            &recipe,
            &[],
            &[],
        )
    }

    #[test]
    fn unresolved_rpm_prerequisite_macros_do_not_block_docbook_builds() {
        for (name, declaration) in [
            ("docbook-xsl", "Requires(pre): %{_bindir}/xmlcatalog"),
            ("docbook_4", "Requires(pre): %{_bindir}/xmlcatalog"),
            ("iso_ent", "Requires(pre): %{_bindir}/sgml-register-catalog"),
            (
                "other",
                "Requires(post): %_bindir/xmlcatalog\nPreReq: %{unexpanded_prefix}/tool",
            ),
        ] {
            let body = format!("BuildRequires: base\n{declaration}");
            let pending = expand_spec(name, &body, b"Type: spec", &["base"])
                .expect("resolve direct build dependencies");
            assert_eq!(pending.tracked, [BString::from("base")], "{name}");
            assert_eq!(
                pending
                    .build
                    .unwrap_or_else(|error| panic!("{name}: {error}")),
                [BString::from("base")],
                "{name}"
            );
        }
    }

    #[test]
    fn expanded_prerequisite_paths_require_a_fileprovides_mapping() {
        let body =
            "%define _bindir /usr/bin\nBuildRequires: base\nRequires(pre): %{_bindir}/xmlcatalog";
        for config in [
            b"Type: spec".as_slice(),
            b"Type: spec\nFileProvides: /usr/bin/xmlcatalog file-provider",
        ] {
            let pending = expand_spec("docbook-xsl", body, config, &["base", "file-provider"])
                .expect("resolve direct build dependencies");
            assert_eq!(pending.tracked, [BString::from("base")]);
            let build = pending.build.expect("resolve build environment");
            if config == b"Type: spec" {
                assert_eq!(build, [BString::from("base")]);
            } else {
                assert_eq!(build, ["base", "file-provider"].map(BString::from));
            }
        }
    }

    #[test]
    fn prereqs_skip_current_outputs_but_install_external_dependencies() {
        let pending = expand_spec(
            "fixture",
            "BuildRequires: base\nPreReq: base fixture fixture-tools helper\n%package tools",
            b"Type: spec",
            &["base", "helper"],
        )
        .expect("resolve direct build dependencies");
        assert_eq!(pending.tracked, [BString::from("base")]);
        assert_eq!(
            pending.build.expect("resolve external build inputs"),
            ["base", "helper"].map(BString::from)
        );
    }

    #[test]
    fn missing_real_dependencies_still_block_build_expansion() {
        for dependency in ["helper", "helper%unknown"] {
            let pending = expand_spec(
                "fixture",
                &format!("BuildRequires: base\nRequires(post): {dependency}"),
                b"Type: spec",
                &["base"],
            )
            .expect("resolve direct build dependencies");
            assert_eq!(
                pending.build.unwrap_err(),
                format!("nothing provides {dependency}")
            );
        }

        let result = expand_spec(
            "fixture",
            "BuildRequires: missing\nPreReq: %{_bindir}/xmlcatalog",
            b"Type: spec",
            &[],
        );
        assert_eq!(result.err().as_deref(), Some("nothing provides missing"));
    }

    #[test]
    fn support_is_installed_but_only_explicit_support_is_tracked() {
        // Build.pm:get_deps appends the Support ignore after direct dependency
        // substitution. A direct dependency survives that transitive ignore.
        let config = read_config(
            b"x86_64",
            b"Type: dsc\nSupport: fixture-support\nExpandFlags: ignorerebuildforsupport",
        );
        let mut pool = pool_for(effective_format(&config).expect("Debian format"));
        let binary = |name: &str, requires: &[&str]| BinaryInfo {
            name: name.into(),
            arch: "all".into(),
            version: "1".into(),
            requires: requires.iter().map(ToString::to_string).collect(),
            ..BinaryInfo::default()
        };
        pool.repo_from_data(
            "Main/default",
            &[
                binary("consumer", &["fixture-support"]),
                binary("fixture-support", &["support-leaf"]),
                binary("support-leaf", &[]),
            ],
        )
        .expect("repository");
        pool.create_whatprovides(RepoOrder::Ordered).expect("index");
        let engine = Expander::new(&mut pool, &config_for_solv(&config).expect("config"));
        let adapter = SolvExpander {
            pool: &mut pool,
            engine: &engine,
            missing: None,
        };
        let mut env = BuildEnv::new(&config, adapter);

        let build = ExpandRequest::from_args(["consumer"]);
        assert_eq!(
            env.get_deps(&[], &build).expect("pure support").packages,
            [BString::from("consumer")]
        );
        assert_eq!(
            env.get_build(&[], &build)
                .expect("install support")
                .packages,
            ["consumer", "fixture-support", "support-leaf"].map(BString::from)
        );
        let build = ExpandRequest::from_args(["consumer", "fixture-support"]);
        assert_eq!(
            env.get_deps(&[], &build)
                .expect("explicit support")
                .packages,
            ["consumer", "fixture-support", "support-leaf"].map(BString::from)
        );
    }

    #[test]
    fn versioned_apk_support_is_installed_without_preceding_real_build_dependencies() -> Result<()>
    {
        let config = read_config(
            b"x86_64",
            b"Type: apk\nRepotype: apk\nSupport: abuild>1.0_rc1",
        );
        let mut pool = pool_for(RepositoryFormat::Apk);
        pool.repo_from_data(
            LOCAL_DEPS_REPO,
            &[
                BinaryInfo {
                    name: "abuild".into(),
                    arch: "noarch".into(),
                    version: "1.0".into(),
                    release: Some("r2".into()),
                    provides: vec!["abuild = 1.0-r2".into()],
                    ..BinaryInfo::default()
                },
                BinaryInfo {
                    name: "recipe-dep".into(),
                    arch: "x86_64".into(),
                    version: "2.0".into(),
                    release: Some("r0".into()),
                    provides: vec!["recipe-dep = 2.0-r0".into()],
                    ..BinaryInfo::default()
                },
            ],
        )?;
        pool.create_whatprovides(RepoOrder::Ordered)?;
        let target = "Main/default/x86_64".parse()?;
        let hashes = pool.prepare_hashes("Main/default", &Default::default());
        let engine = Expander::new(&mut pool, &config_for_solv(&config).expect("config"));
        for explicit_support in [false, true] {
            let mut recipe = RecipeInfo::default();
            recipe.deps.push("recipe-dep".into());
            if explicit_support {
                recipe.deps.push("abuild>1.0_rc1".into());
            }
            let recipe = PreparedRecipe {
                file: "APKBUILD".parse()?,
                kind: RecipeType::Apk,
                info: Arc::new(recipe),
                buildtime: Default::default(),
            };
            let adapter = SolvExpander {
                pool: &mut pool,
                engine: &engine,
                missing: None,
            };
            let mut env = BuildEnv::new(&config, adapter);
            let mut state = ExpansionState::default();
            let pending = expand_package(&mut env, &config, &hashes, &mut state, &recipe, &[], &[])
                .map_err(anyhow::Error::msg)?;
            let build = pending.build.map_err(anyhow::Error::msg)?;
            let lists = state.installs.expect("install lists").lists;
            let deps = BinaryInputs::new(&pool, &hashes, &target, HashMap::new(), [])
                .dependencies(&lists, &pending.tracked, &build)
                .map_err(anyhow::Error::msg)?;
            let [required, support] = &deps[..] else {
                panic!("expected the recipe and Support dependencies, got {deps:?}");
            };
            assert_eq!(required.name.as_deref(), Some("recipe-dep"));
            assert_eq!(required.notmeta, None);
            assert_eq!(support.name.as_deref(), Some("abuild"));
            assert_eq!(support.version.as_deref(), Some("1.0"));
            assert_eq!(support.release.as_deref(), Some("r2"));
            assert_eq!(support.notmeta, (!explicit_support).then_some(true));
        }
        Ok(())
    }
}
