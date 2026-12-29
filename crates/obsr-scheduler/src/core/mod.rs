//! I/O-free package and repository scheduling decisions.

pub mod block;
pub mod check;
pub mod critical_path;
pub mod flags;
pub mod lookat;
pub mod rebuild;
pub mod repo_state;
pub(crate) mod scc;
pub mod score;

use std::collections::{BTreeMap, BTreeSet};

use obsr_db::build::prpa_state::PackageStatus;
use obsr_db::source::meta::FlagSpec;
use obsr_model::types::{
    Arch, BlockMode, LinkedBuildMode, MultibuildName, ProjectKind, RebuildMode, RepoName,
    RepoStateCode,
};

use self::rebuild::{MetaComparison, PackageChange, RebuildReason};

/// Snapshot of everything needed to decide one repository for one architecture.
#[derive(Debug, Clone)]
pub struct PrpaInput<'a> {
    /// The architecture being scheduled.
    pub arch: &'a Arch,
    /// The repository name used by per-repository flags.
    pub repository: &'a RepoName,
    /// Project class, which supplies the default build policy.
    pub project_kind: ProjectKind,
    /// Ordered project flag rules.
    pub flags: &'a [FlagSpec],
    /// Which unavailable build dependencies can block the package.
    pub block: BlockMode,
    /// Which changes can trigger a rebuild.
    pub rebuild: RebuildMode,
    /// Which inherited packages this repository builds.
    pub linked_build: LinkedBuildMode,
    /// Database time in Unix seconds, on the same clock as stored metadata.
    pub now: i64,
    /// Packages in the checked repository.
    pub packages: BTreeMap<MultibuildName, PackageInput<'a>>,
    /// Dependency-first package order from the solver.
    pub order: &'a [MultibuildName],
    /// Nontrivial strongly connected components in the solver's package graph.
    pub cycles: &'a [Vec<MultibuildName>],
    /// Names excluded by `Excludebuild`.
    pub excludebuild: &'a BTreeSet<String>,
    /// Names allowed by `Onlybuild`, if present.
    pub onlybuild: Option<&'a BTreeSet<String>>,
}

/// A package's source, dependency and job facts within the check snapshot.
#[derive(Debug, Default, Clone, Copy)]
pub struct PackageInput<'a> {
    /// Source name from the recipe, if different from the package's lookup key.
    pub source_name: Option<&'a MultibuildName>,
    /// Optional release name used by the project configuration filters.
    pub release_name: Option<&'a str>,
    /// Whether and how this package was inherited through project links.
    pub origin: LinkOrigin,
    /// Ordered package flag rules.
    pub flags: &'a [FlagSpec],
    /// Source lookup, revision or source-link failure, if any.
    pub source_error: Option<&'a str>,
    /// Result of choosing a recipe and evaluating its architecture restrictions.
    pub recipe: Recipe<'a>,
    /// Whether a live job already builds the current source revision.
    pub current_job: bool,
    /// Failure to resolve the recipe's dependencies, if any.
    pub expansion_error: Option<&'a str>,
    /// Resolved recipe dependencies in expansion order.
    pub dependencies: &'a [Dependency<'a>],
    /// Metadata comparison, or `None` when the shell has not performed it yet.
    pub meta: Option<MetaComparison<'a>>,
    /// Whether the latest build result is a failure.
    pub last_failed: bool,
    /// Exhaustion time, if the exhausted job's source and meta still match this build.
    pub exhausted_at: Option<i64>,
    /// Build environment errors that matter only when a new job is needed.
    pub build_error: Option<&'a str>,
}

/// Whether a package was inherited via project links, and from how far away.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum LinkOrigin {
    /// A package owned by the scheduled project.
    #[default]
    Own,
    /// A package inherited directly from a linked project.
    Direct,
    /// A package inherited through more than one project link.
    Indirect,
}

/// Recipe availability and validation for this architecture.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Recipe<'a> {
    /// No applicable recipe file exists.
    #[default]
    Missing,
    /// An RPM multibuild base has flavors but no applicable spec.
    MissingBaseSpec,
    /// A usable RPM recipe.
    Rpm,
    /// An independently evaluated import, never a worker job.
    Import(&'a PackageStatus),
    /// Recipe parsing failed or the recipe type is unsupported.
    Broken(&'a str),
    /// The recipe does not build on this architecture.
    Excluded,
}

/// A resolved binary dependency and the readiness of its source package.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dependency<'a> {
    /// Binary name used in blocked details.
    pub binary: &'a str,
    /// Name of the source producing the binary.
    pub source: &'a MultibuildName,
    /// Whether the binary comes from the checked repository.
    pub local: bool,
    /// Whether the source is unfinished in its supplying repository, for remote dependencies.
    pub remote_notready: bool,
}

/// Pure package decision. The shell resolves `NeedsMeta` and reruns the check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Current status when no new job should be queued.
    Status(PackageStatus),
    /// The source and dependency gates passed; compare metadata to decide the build.
    NeedsMeta,
    /// A job should be queued; the package becomes scheduled.
    Build(JobRequest),
}

/// Reason and changed inputs for a job selected by the scheduler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobRequest {
    /// Why this package needs a build.
    pub reason: RebuildReason,
    /// Dependency differences for a metadata-triggered build.
    pub packagechange: Vec<PackageChange>,
}

/// Decisions and repository state computed from a single check snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckResult {
    /// Decisions by package, ordered by name for stable snapshots.
    pub decisions: BTreeMap<MultibuildName, Decision>,
    /// Source names still being built or blocked with `useforbuild` enabled.
    pub notready: BTreeSet<MultibuildName>,
    /// The resulting repository state, before the publisher overlay.
    pub state: RepoStateCode,
}
