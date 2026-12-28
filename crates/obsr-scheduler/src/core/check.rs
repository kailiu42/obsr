//! Dependency-ordered package decisions, including the three passes over a cycle.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use obsr_db::build::{diagnostics::SchedulerReason, prpa_state::PackageStatus};
use obsr_model::types::{
    BlockMode, FlagKind, FlagState, LinkedBuildMode, MultibuildName, PackageCode, ProjectKind,
    RebuildMode,
};
use obsr_solv::depsort::{SccMode, depsort};

use super::block::{self, CycleLevels};
use super::rebuild::{self, MetaComparison, Rebuild, RebuildReason};
use super::{
    CheckResult, Decision, JobRequest, LinkOrigin, PackageInput, PrpaInput, Recipe, flags,
    repo_state,
};

/// Check packages in dependency order, asking for metadata only after earlier gates pass.
#[must_use]
pub fn checkpkgs(input: &PrpaInput<'_>) -> CheckResult {
    run(input, None).0
}

#[derive(Clone, Copy)]
pub(crate) struct BlockerSources<'a> {
    pub local_repository: i64,
    pub remote_producers: &'a HashMap<String, (i64, MultibuildName)>,
}

pub(crate) type Blockers = BTreeMap<MultibuildName, Vec<SchedulerReason>>;

// One extra reason lets the database mark the already bounded list truncated.
pub(crate) const REASON_PREFIX_LIMIT: usize = 65;

pub(crate) fn checkpkgs_with_blockers(
    input: &PrpaInput<'_>,
    sources: BlockerSources<'_>,
) -> (CheckResult, Blockers) {
    run(input, Some(sources))
}

fn run(
    input: &PrpaInput<'_>,
    blocker_sources: Option<BlockerSources<'_>>,
) -> (CheckResult, Blockers) {
    let mut check = Check {
        input,
        project: ProjectFlags::resolve(input),
        decisions: BTreeMap::new(),
        notready: BTreeMap::new(),
        blockers: BTreeMap::new(),
        blocker_sources,
    };

    let components: BTreeMap<_, _> = input
        .cycles
        .iter()
        .filter(|cycle| cycle.len() > 1)
        .flat_map(|cycle| cycle.iter().map(move |member| (member, cycle.as_slice())))
        .collect();
    let imports = input
        .packages
        .iter()
        .filter_map(|(name, package)| matches!(package.recipe, Recipe::Import(_)).then_some(name));
    for name in imports.chain(input.order).chain(input.packages.keys()) {
        if check.decisions.contains_key(name) {
            continue;
        }
        if let Some(members) = components.get(name) {
            check.cycle(members);
        } else if let Some(package) = input.packages.get(name) {
            let (decision, _, blockers) = check.decide(name, package, Pass::Ordinary);
            check.record(name, package, decision, blockers);
        }
    }

    (
        CheckResult {
            state: repo_state::aggregate(check.decisions.values(), check.project.publish),
            decisions: check.decisions,
            notready: check.notready.into_keys().cloned().collect(),
        },
        check.blockers,
    )
}

struct ProjectFlags {
    build: FlagState,
    lock: FlagState,
    useforbuild: FlagState,
    publish: bool,
}

impl ProjectFlags {
    fn resolve(input: &PrpaInput<'_>) -> Self {
        let enabled = |kind, default| {
            flags::enabled(input.flags, kind, input.repository, input.arch, default)
        };
        // OBS maintenance release projects default to disabled in the absence of
        // project build rules, but a present build flag defaults to enabled.
        let build_default = input.project_kind != ProjectKind::MaintenanceRelease
            || input.flags.iter().any(|rule| rule.kind == FlagKind::Build);
        Self {
            build: flags::state(enabled(FlagKind::Build, flags::state(build_default))),
            lock: flags::state(enabled(FlagKind::Lock, FlagState::Disable)),
            useforbuild: flags::state(enabled(FlagKind::UseForBuild, FlagState::Enable)),
            publish: enabled(FlagKind::Publish, FlagState::Enable),
        }
    }
}

struct Check<'input, 'data, 'sources> {
    input: &'input PrpaInput<'data>,
    project: ProjectFlags,
    decisions: BTreeMap<MultibuildName, Decision>,
    notready: BTreeMap<&'input MultibuildName, &'input MultibuildName>,
    blockers: Blockers,
    blocker_sources: Option<BlockerSources<'sources>>,
}

enum Pass<'a> {
    Ordinary,
    FindDepth,
    BuildAtDepth(Option<CycleLevels<'a>>),
}

impl<'input> Check<'input, '_, '_> {
    fn enabled(&self, package: &PackageInput<'_>, kind: FlagKind, default: FlagState) -> bool {
        flags::enabled(
            package.flags,
            kind,
            self.input.repository,
            self.input.arch,
            default,
        )
    }

    fn record(
        &mut self,
        name: &'input MultibuildName,
        package: &PackageInput<'input>,
        decision: Decision,
        blockers: Vec<SchedulerReason>,
    ) {
        let unfinished = match &decision {
            Decision::Build(_) => true,
            Decision::Status(status) => {
                matches!(status.code, PackageCode::Scheduled | PackageCode::Blocked)
            }
            Decision::NeedsMeta => false,
        };
        if unfinished && self.enabled(package, FlagKind::UseForBuild, self.project.useforbuild) {
            self.notready
                .insert(package.source_name.unwrap_or(name), name);
        }
        if !blockers.is_empty() {
            self.blockers.insert(name.clone(), blockers);
        }
        self.decisions.insert(name.clone(), decision);
    }

    fn gate(&self, name: &MultibuildName, package: &PackageInput<'_>) -> Option<Decision> {
        if name.as_str() == "_product" {
            return Some(status(PackageCode::Excluded));
        }
        let listed = |list: &BTreeSet<String>| {
            list.contains(name.as_str())
                || package
                    .release_name
                    .is_some_and(|release| list.contains(release))
        };
        if listed(self.input.excludebuild) {
            return Some(status_with(PackageCode::Excluded, "package blacklist"));
        }
        if self.input.onlybuild.is_some_and(|list| !listed(list)) {
            return Some(status_with(PackageCode::Excluded, "package whitelist"));
        }
        if !matches!(package.origin, LinkOrigin::Own)
            && (self.input.linked_build == LinkedBuildMode::Off
                || (self.input.linked_build == LinkedBuildMode::AllDirect
                    && package.origin == LinkOrigin::Indirect))
        {
            return Some(status_with(PackageCode::Excluded, "project link"));
        }
        if package.recipe == Recipe::Excluded {
            return Some(status(PackageCode::Excluded));
        }
        if self.enabled(package, FlagKind::Lock, self.project.lock) {
            return Some(status(PackageCode::Locked));
        }
        if let Some(error) = package.source_error {
            return Some(source_error(error));
        }
        if !self.enabled(package, FlagKind::Build, self.project.build) {
            return Some(status(PackageCode::Disabled));
        }
        match package.recipe {
            Recipe::Missing => return Some(status_with(PackageCode::Broken, "no recipe file")),
            Recipe::MissingBaseSpec => return Some(status(PackageCode::Excluded)),
            Recipe::Broken(error) => return Some(status_with(PackageCode::Broken, error)),
            Recipe::Import(status) => return Some(Decision::Status(status.clone())),
            Recipe::Excluded | Recipe::Rpm => {}
        }
        if package.current_job {
            return Some(status(PackageCode::Scheduled));
        }
        if let Some(error) = package.expansion_error {
            return Some(status_with(PackageCode::Unresolvable, error));
        }
        let need_local = package.origin != LinkOrigin::Own
            && (self.input.linked_build == LinkedBuildMode::LocalDep
                || (self.input.linked_build == LinkedBuildMode::AllDirectOrLocalDep
                    && package.origin == LinkOrigin::Indirect));
        if need_local
            && !package
                .dependencies
                .iter()
                .any(|dependency| dependency.local)
        {
            return Some(status_with(
                PackageCode::Excluded,
                "project link, only depends on non-local packages",
            ));
        }
        None
    }

    fn decide(
        &self,
        name: &MultibuildName,
        package: &PackageInput<'_>,
        pass: Pass<'_>,
    ) -> (Decision, usize, Vec<SchedulerReason>) {
        if let Some(decision) = self.gate(name, package) {
            return (decision, 0, Vec::new());
        }

        let looking_for_depth = matches!(pass, Pass::FindDepth);
        let cycle_levels = match pass {
            Pass::BuildAtDepth(levels) => levels,
            _ => None,
        };
        let mode = self.input.rebuild;
        // Local rebuilds do not have to wait if existing metadata still matches the source.
        let blockers = block::blocking(
            self.input.block,
            package.dependencies,
            |source| self.notready.contains_key(source),
            cycle_levels,
        );
        if let Some(details) = block::details(blockers.clone().map(|(dep, _)| dep.binary)) {
            if mode == RebuildMode::Local {
                match package.meta {
                    None => return (Decision::NeedsMeta, 0, Vec::new()),
                    Some(meta) if meta.reusable_for_local() => {
                        return (done(package), 0, Vec::new());
                    }
                    Some(_) => {}
                }
            }
            let observed = self.blocker_sources.map_or_else(Vec::new, |sources| {
                let mut seen = BTreeSet::new();
                blockers
                    .flat_map(|(dep, local)| {
                        let local =
                            local.then(|| (sources.local_repository, self.notready[dep.source]));
                        let remote = (self.input.block == BlockMode::All && dep.remote_notready)
                            .then(|| sources.remote_producers.get(dep.binary))
                            .flatten()
                            .map(|(id, package)| (*id, package));
                        [local, remote].into_iter().flatten()
                    })
                    .filter(|&edge| seen.insert(edge))
                    .take(REASON_PREFIX_LIMIT)
                    .map(|(repository_id, package)| SchedulerReason::BlockedBy {
                        repository_id,
                        package: package.clone(),
                    })
                    .collect()
            });
            return (status_with(PackageCode::Blocked, details), 0, observed);
        }

        let Some(meta) = package.meta else {
            return (Decision::NeedsMeta, 0, Vec::new());
        };
        let rebuild = rebuild::decide(mode, meta, self.input.now, package.exhausted_at);
        let (depth, changes) = match (rebuild, meta) {
            (
                Rebuild::Build(RebuildReason::MetaChange),
                MetaComparison::Changed {
                    depth,
                    packagechange,
                },
            ) => (depth, packagechange),
            _ => (0, &[][..]),
        };
        let decision = match rebuild {
            Rebuild::Done => done(package),
            Rebuild::Failed => status(PackageCode::Failed),
            Rebuild::Build(_) if looking_for_depth && depth > 1 => done(package),
            Rebuild::Build(reason) => {
                if let Some(error) = package.build_error {
                    status_with(PackageCode::Unresolvable, error)
                } else {
                    Decision::Build(JobRequest {
                        reason,
                        packagechange: changes.to_vec(),
                    })
                }
            }
        };
        (decision, depth, Vec::new())
    }

    fn cycle(&mut self, members: &'input [MultibuildName]) {
        let ordered = cycle_order(members, &self.input.packages);
        let mut first_pass = Vec::with_capacity(ordered.len());
        let mut source_levels = BTreeMap::new();

        // Pass 1 builds new, source-changed and directly affected packages
        // in cycle order; deeper changes wait for their dependency depth.
        for name in ordered {
            let package = &self.input.packages[name];
            let (decision, depth, blockers) = self.decide(name, package, Pass::FindDepth);
            let source = package.source_name.unwrap_or(name);
            source_levels.insert(source, depth.max(1));
            first_pass.push((name, depth));
            self.record(name, package, decision, blockers);
        }

        // Pass 2 visits settled packages by increasing change depth. A package
        // affected at depth d need not wait for peers affected at d or deeper.
        first_pass.sort_by_key(|&(_, depth)| depth);
        for &(name, depth) in &first_pass {
            if !matches!(
                &self.decisions[name],
                Decision::Status(status)
                    if matches!(status.code, PackageCode::Succeeded | PackageCode::Failed)
            ) {
                continue;
            }
            let levels = (depth > 0).then_some(CycleLevels {
                depth,
                members: &source_levels,
            });
            let package = &self.input.packages[name];
            let (decision, _, blockers) = self.decide(name, package, Pass::BuildAtDepth(levels));
            self.record(name, package, decision, blockers);
        }

        // Pass 3 exposes the entire cycle as not ready whenever one member
        // can still change its binaries, so consumers wait for the cycle.
        if source_levels
            .keys()
            .any(|source| self.notready.contains_key(*source))
        {
            for (name, _) in first_pass {
                let source = self.input.packages[name].source_name.unwrap_or(name);
                self.notready.entry(source).or_insert(name);
            }
        }
    }
}

fn cycle_order<'a>(
    members: &'a [MultibuildName],
    packages: &BTreeMap<MultibuildName, PackageInput<'_>>,
) -> Vec<&'a MultibuildName> {
    let mut members: Vec<_> = members
        .iter()
        .filter(|name| packages.contains_key(*name))
        .collect();
    members.sort_unstable();
    members.dedup();

    // BSSched/Checker.pm:cycsort removes reciprocal edges before sorting the
    // component. Expand source names into concrete members before testing reciprocity.
    let mut by_source: BTreeMap<&MultibuildName, Vec<&MultibuildName>> = BTreeMap::new();
    for &name in &members {
        by_source
            .entry(packages[name].source_name.unwrap_or(name))
            .or_default()
            .push(name);
    }
    let edges: HashMap<_, BTreeSet<_>> = members
        .iter()
        .map(|&name| {
            let targets = packages[name]
                .dependencies
                .iter()
                .filter_map(|dependency| by_source.get(dependency.source))
                .flatten()
                .copied()
                .filter(|target| *target != name)
                .collect();
            (name, targets)
        })
        .collect();
    let edges = edges
        .iter()
        .map(|(&name, targets)| {
            let targets: Vec<_> = targets
                .iter()
                .copied()
                .filter(|target| !edges[target].contains(name))
                .collect();
            (name, targets)
        })
        .collect();
    depsort(&edges, None, &members, SccMode::Cycles)
        .order
        .into_iter()
        .copied()
        .collect()
}

fn done(package: &PackageInput<'_>) -> Decision {
    status(if package.last_failed {
        PackageCode::Failed
    } else {
        PackageCode::Succeeded
    })
}

fn status(code: PackageCode) -> Decision {
    Decision::Status(PackageStatus {
        code,
        details: None,
    })
}

fn status_with(code: PackageCode, details: impl Into<String>) -> Decision {
    Decision::Status(PackageStatus {
        code,
        details: Some(details.into()),
    })
}

fn source_error(error: &str) -> Decision {
    match error {
        "disabled" => status(PackageCode::Disabled),
        "locked" => status(PackageCode::Locked),
        "excluded" => status(PackageCode::Excluded),
        _ => {
            let temporary = error == "delayed startup"
                || [
                    "download in progress",
                    "source update running",
                    "service in progress",
                    "interconnect error:",
                ]
                .into_iter()
                .any(|pattern| error.contains(pattern));
            status_with(
                if temporary {
                    PackageCode::Blocked
                } else {
                    PackageCode::Broken
                },
                error,
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use obsr_db::source::meta::FlagSpec;
    use obsr_model::types::{Arch, BlockMode, RepoName, RepoStateCode};

    use super::*;
    use crate::core::Dependency;

    #[test]
    fn missing_multibuild_base_spec_preserves_gate_precedence() -> anyhow::Result<()> {
        let name = "container".parse::<MultibuildName>()?;
        let arch = "x86_64".parse()?;
        let repository = "standard".parse()?;
        let lock = [FlagSpec {
            kind: FlagKind::Lock,
            state: FlagState::Enable,
            arch: None,
            repository: None,
        }];
        let no_build = [FlagSpec {
            kind: FlagKind::Build,
            state: FlagState::Disable,
            arch: None,
            repository: None,
        }];
        let mut input = PrpaInput {
            arch: &arch,
            repository: &repository,
            project_kind: ProjectKind::Standard,
            flags: &[],
            block: BlockMode::All,
            rebuild: RebuildMode::Transitive,
            linked_build: LinkedBuildMode::Off,
            now: 0,
            packages: BTreeMap::new(),
            order: std::slice::from_ref(&name),
            cycles: &[],
            excludebuild: &BTreeSet::new(),
            onlybuild: None,
        };
        for (flags, source_error, recipe, expected) in [
            (
                &[][..],
                None,
                Recipe::MissingBaseSpec,
                status(PackageCode::Excluded),
            ),
            (
                &lock,
                None,
                Recipe::MissingBaseSpec,
                status(PackageCode::Locked),
            ),
            (
                &no_build,
                None,
                Recipe::MissingBaseSpec,
                status(PackageCode::Disabled),
            ),
            (
                &[],
                Some("broken link"),
                Recipe::MissingBaseSpec,
                status_with(PackageCode::Broken, "broken link"),
            ),
            (
                &[],
                Some("source update running"),
                Recipe::MissingBaseSpec,
                status_with(PackageCode::Blocked, "source update running"),
            ),
            (
                &[],
                Some("source update failed"),
                Recipe::MissingBaseSpec,
                status_with(PackageCode::Broken, "source update failed"),
            ),
            (
                &[],
                Some("excluded"),
                Recipe::Missing,
                status(PackageCode::Excluded),
            ),
            (
                &[],
                None,
                Recipe::Missing,
                status_with(PackageCode::Broken, "no recipe file"),
            ),
        ] {
            input.packages.insert(
                name.clone(),
                PackageInput {
                    flags,
                    source_error,
                    recipe,
                    ..PackageInput::default()
                },
            );
            assert_eq!(checkpkgs(&input).decisions[&name], expected);
        }
        Ok(())
    }

    #[test]
    fn cycles_advance_at_the_first_metadata_depth_before_propagating_to_consumers() {
        let [a, b, c] =
            ["a", "b", "c"].map(|name| MultibuildName::try_from(name).expect("valid package name"));
        let arch = Arch::try_from("x86_64").expect("valid architecture");
        let repo = RepoName::try_from("standard").expect("valid repository");
        let dependency = |source, binary| Dependency {
            binary,
            source,
            local: true,
            remote_notready: false,
        };
        let deps_a = [dependency(&b, "libb")];
        let deps_b = [dependency(&a, "liba")];
        let deps_c = [dependency(&b, "libb")];
        let make_package = |dependencies, depth| PackageInput {
            dependencies,
            recipe: Recipe::Rpm,
            meta: Some(MetaComparison::Changed {
                depth,
                packagechange: &[],
            }),
            ..PackageInput::default()
        };
        let mut input = PrpaInput {
            arch: &arch,
            repository: &repo,
            project_kind: ProjectKind::Standard,
            flags: &[],
            block: BlockMode::All,
            rebuild: RebuildMode::Transitive,
            linked_build: LinkedBuildMode::Off,
            now: 0,
            packages: BTreeMap::from([
                (a.clone(), make_package(&deps_a, 2)),
                (b.clone(), make_package(&deps_b, 3)),
                (c.clone(), make_package(&deps_c, 1)),
            ]),
            order: &[b.clone(), a.clone(), c.clone()],
            cycles: &[vec![b.clone(), a.clone()]],
            excludebuild: &BTreeSet::new(),
            onlybuild: None,
        };
        let (result, blockers) = checkpkgs_with_blockers(
            &input,
            BlockerSources {
                local_repository: 42,
                remote_producers: &HashMap::new(),
            },
        );
        assert!(matches!(&result.decisions[&a],
            Decision::Build(job) if job.reason == RebuildReason::MetaChange));
        assert_eq!(
            result.decisions[&b],
            status_with(PackageCode::Blocked, "liba")
        );
        assert_eq!(
            result.decisions[&c],
            status_with(PackageCode::Blocked, "libb")
        );
        assert_eq!(
            blockers[&c],
            [SchedulerReason::BlockedBy {
                repository_id: 42,
                package: b.clone(),
            }],
        );
        assert_eq!(result.state, RepoStateCode::Building);

        // Two members changed at the same depth may proceed together.
        input.packages.insert(b.clone(), make_package(&deps_b, 2));
        let result = checkpkgs(&input);
        assert!(matches!(&result.decisions[&b],
            Decision::Build(job) if job.reason == RebuildReason::MetaChange));
        assert_eq!(
            result.decisions[&c],
            status_with(PackageCode::Blocked, "libb")
        );

        // Even a settled cycle member can affect its consumers while a peer builds.
        input.packages.insert(
            b.clone(),
            PackageInput {
                meta: Some(MetaComparison::Unchanged),
                ..make_package(&deps_b, 0)
            },
        );
        let result = checkpkgs(&input);
        assert_eq!(result.decisions[&b], status(PackageCode::Succeeded));
        assert_eq!(
            result.decisions[&c],
            status_with(PackageCode::Blocked, "libb")
        );
    }

    #[test]
    fn local_rebuild_can_finish_despite_unready_dependencies_but_waits_for_new_builds() {
        let name = MultibuildName::try_from("a").expect("valid package name");
        let source = MultibuildName::try_from("producer").expect("valid package name");
        let arch = Arch::try_from("x86_64").expect("valid architecture");
        let repo = RepoName::try_from("standard").expect("valid repository");
        let dependency = Dependency {
            binary: "producer-bin",
            source: &source,
            local: false,
            remote_notready: true,
        };
        let flags = [FlagSpec {
            kind: FlagKind::Publish,
            state: FlagState::Disable,
            arch: None,
            repository: None,
        }];
        let mut input = PrpaInput {
            arch: &arch,
            repository: &repo,
            project_kind: ProjectKind::Standard,
            flags: &flags,
            block: BlockMode::All,
            rebuild: RebuildMode::Local,
            linked_build: LinkedBuildMode::Off,
            now: 0,
            packages: BTreeMap::from([(
                name.clone(),
                PackageInput {
                    recipe: Recipe::Rpm,
                    dependencies: std::slice::from_ref(&dependency),
                    meta: Some(MetaComparison::Unchanged),
                    ..PackageInput::default()
                },
            )]),
            order: std::slice::from_ref(&name),
            cycles: &[],
            excludebuild: &BTreeSet::new(),
            onlybuild: None,
        };
        let result = checkpkgs(&input);
        assert_eq!(result.decisions[&name], status(PackageCode::Succeeded));
        assert_eq!(result.state, RepoStateCode::Unpublished);

        input
            .packages
            .get_mut(&name)
            .expect("package in input")
            .meta = Some(MetaComparison::Missing);
        let result = checkpkgs(&input);
        assert_eq!(
            result.decisions[&name],
            status_with(PackageCode::Blocked, "producer-bin")
        );
        assert_eq!(result.state, RepoStateCode::Blocked);
    }
}
