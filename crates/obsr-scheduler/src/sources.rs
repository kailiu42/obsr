//! Search path setup, source resolution, and cached recipe parsing.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result, bail, ensure};
use bstr::BString;
use futures_util::future::BoxFuture;
use moka::future::Cache;
use obsr_buildrecipe::expand::{IntrepoOptions, MemRepo};
use obsr_buildrecipe::findfile::find_recipe;
use obsr_buildrecipe::prjconf::{
    BuildConfig, RepositoryFormat, effective_format, merged_config, read_obsr_config,
};
use obsr_buildrecipe::recipe::{
    PackageIncludes, RecipeContext, RecipeInfo, RecipeParser, RecipeType,
};
use obsr_buildrecipe::spec::MAX_INPUT_BYTES;
use obsr_db::advisory;
use obsr_db::build::scheduling::{
    PackageBuildInput, PackageBuildRevision, ProjectBuildInputs, SchedulingTarget,
    SourceUpdateState, load_check_rules, load_project_build_inputs,
};
use obsr_db::source::meta::{FlagSpec, RepositoryPathKind};
use obsr_db::source::packages::{PackageRepository as _, PgPackages};
use obsr_db::source::prjconf::{PgProjectConfigs, ProjectConfigRepository as _};
use obsr_db::source::projects::{
    LinkRevisionMode, PgProjects, ProjectError, ProjectRepository as _,
};
use obsr_db::source::revisions::{
    PgSources, PseudoEntry, SourceError as RevisionError, SourceRepository as _, TreeEntry,
};
use obsr_model::service::MAX_SERVICE_BYTES;
use obsr_model::types::{
    Arch, FileName, KNOWN_ARCHS, LinkedBuildMode, Md5, MultibuildName, PackageName, ProjectName,
    Prp, Prpa, RebuildMode, RepoName, Rev, Sha256, SrcMd5, VRev,
};
use obsr_model::xml::{self, Link};
use obsr_storage_client::{
    StorageClient,
    v1::{ExpandRequest, ExpandResponse, ExpandServiceState, LinkHop},
};
use sha2::{Digest as _, Sha256 as HashSha256};
use sqlx::{PgPool, PgTransaction};
use tonic::Status;

use crate::aggregate::{Definition, MAX_BYTES};
use crate::buildtime;
use crate::conflict::{CheckConflict, ConflictCause};
use crate::core::LinkOrigin;
use crate::multibuild::{self, Flavors};
use crate::ondemand::upload::Upload;
use crate::solv::{CachedSolv, RepositorySolv, SolvProvider};

const RECIPES: u64 = 4096;
const LINK_EXPANSIONS: u64 = 4096;
// Expiry is a backstop for changes that did not trigger event invalidation.
const LINK_LIFETIME: Duration = Duration::from_secs(60);
const BLOB_CACHE_BYTES: u64 = 64 * 1024 * 1024;

/// Scheduler inputs prepared for one target and its ordered search path.
#[derive(Debug)]
pub struct Prepared {
    /// Destination architecture, repository and project.
    pub target: Prpa,
    /// Effective parsed project configuration.
    pub config: BuildConfig,
    /// Effective configurations for the other architectures in the same repository.
    pub(crate) other_configs: BTreeMap<Arch, BuildConfig>,
    /// Snapshot text by project, shared by all its repository layers.
    pub(crate) configs: BTreeMap<i64, Option<String>>,
    /// Destination project's flag rules in declaration order.
    pub project_flags: Vec<FlagSpec>,
    /// Policy for building packages from project links.
    pub linked_build: Option<LinkedBuildMode>,
    /// Source packages whose changes must requeue this target.
    pub links: Vec<(ProjectName, PackageName)>,
    /// Projects that can contribute new packages through project links.
    pub link_projects: Vec<ProjectName>,
    /// Source facts and recipe, if present, keyed by build package name.
    pub packages: BTreeMap<MultibuildName, PreparedPackage>,
    /// Repostore snapshots in precedence order; the destination comes first.
    pub solv: Vec<RepositorySolv>,
}

/// Effective source inputs from a stored package or an uploaded recipe.
#[derive(Clone, Debug)]
pub struct PreparedPackage {
    /// Project that owns the source tree.
    pub origin_project: ProjectName,
    /// Whether the source project is the destination or a linked project.
    pub origin: LinkOrigin,
    /// Package flag rules in declaration order.
    pub flags: Vec<FlagSpec>,
    /// Latest original source revision, before expanding a source link.
    pub revision: Option<PackageBuildRevision>,
    /// Expanded source tree checksum when a source link was present.
    pub srcmd5: Option<SrcMd5>,
    /// Checksum of the real files when it differs from the expanded tree checksum.
    pub verifymd5: Option<SrcMd5>,
    /// Effective version revision after source and project link handling.
    pub vrev: Option<VRev>,
    /// Selected filename, even when parsing fails.
    pub selected_file: Option<FileName>,
    /// Selected recipe, after parsing against this target's project config.
    pub recipe: Option<PreparedRecipe>,
    pub(crate) aggregate: Option<Arc<Definition>>,
    source_ids: Option<SourceIds>,
    expansion: Option<Arc<ExpandResponse>>,
    source_error: Option<SourceError>,
    pub(crate) missing_base_spec: bool,
    /// Recipe failure, evaluated after the build flag.
    pub error: Option<String>,
}

impl PreparedPackage {
    /// Returns the scheduler diagnostic for a source or link failure.
    #[must_use]
    pub fn source_error(&self) -> Option<&str> {
        match self.source_error.as_ref()? {
            SourceError::Link(error) => Some(error),
            SourceError::ServicePending => Some("source update running"),
            SourceError::ServiceFailed => Some("source update failed"),
            SourceError::EmptyFlavor => Some("excluded"),
        }
    }

    pub(crate) fn service_unavailable(&self) -> bool {
        matches!(
            self.source_error,
            Some(SourceError::ServicePending | SourceError::ServiceFailed)
        )
    }

    pub(crate) fn producer_id(&self) -> Result<i64> {
        Ok(self.scheduled_source_ids()?.package)
    }

    fn scheduled_source_ids(&self) -> Result<SourceIds> {
        self.source_ids.context("missing scheduled source package")
    }

    pub(crate) fn has_expanded_service(&self) -> bool {
        self.expansion.as_ref().is_some_and(|expanded| {
            expanded
                .service
                .as_ref()
                .is_some_and(|service| service.state == ExpandServiceState::Succeeded)
        })
    }

    pub(crate) fn aggregate_links(&self) -> &[LinkHop] {
        self.expansion
            .as_ref()
            .map_or(&[], |response| &response.hops)
    }

    pub(crate) fn is_aggregate(&self) -> bool {
        self.selected_file.as_ref().is_some_and(|file| {
            let name = file.as_str();
            name == "_aggregate" || (name.starts_with("_service:") && name.ends_with(":_aggregate"))
        })
    }

    fn buildinfo_source_error(&self) -> Option<Status> {
        let message = match &self.source_error {
            Some(SourceError::Link(error)) => error.as_str(),
            Some(SourceError::ServicePending) => "source service in progress",
            Some(SourceError::ServiceFailed) => "source service failed",
            Some(SourceError::EmptyFlavor) => "excluded",
            None if self.revision.is_none() => "no source uploaded",
            None => return None,
        };
        Some(Status::invalid_argument(message))
    }

    /// Reports exclusion by the parsed recipe's architecture restrictions.
    #[must_use]
    pub fn recipe_excluded(&self, arch: &Arch, config: &BuildConfig) -> bool {
        self.recipe
            .as_ref()
            .is_some_and(|recipe| excludes_arch(&recipe.info, arch, config))
    }
}

#[derive(Clone, Debug)]
enum SourceError {
    Link(String),
    ServicePending,
    ServiceFailed,
    EmptyFlavor,
}

fn excludes_arch(recipe: &RecipeInfo, arch: &Arch, config: &BuildConfig) -> bool {
    let effective_arch = config
        .target
        .as_ref()
        .filter(|target| !target.is_empty())
        .and_then(|target| target.split(|&byte| byte == b'-').next())
        .unwrap_or_else(|| arch.as_str().as_bytes());
    let matches = |arches: &[BString]| {
        arches
            .iter()
            .any(|allowed| allowed.as_slice() == effective_arch)
    };
    recipe.exclarch.as_deref().is_some_and(|a| !matches(a))
        || recipe.badarch.as_deref().is_some_and(matches)
}

/// A parsed build recipe and the real manifest filename from which it was read.
#[derive(Clone, Debug)]
pub struct PreparedRecipe {
    /// Actual recipe type selected from the manifest or upload.
    pub kind: RecipeType,
    /// Name as materialized in the worker's source directory.
    pub file: FileName,
    /// Parser result shared by target checks with the same inputs.
    pub info: Arc<RecipeInfo>,
    pub(crate) buildtime: buildtime::Selected,
}

/// A target-wide input failure that should be reported as `broken`.
#[derive(Debug, thiserror::Error)]
pub enum SetupError {
    /// Target or one of its dependencies disappeared.
    #[error("repository {0} does not exist")]
    MissingRepository(Prp),
    /// None of the projects in the search path has a configuration.
    #[error("no config ({0})")]
    MissingConfig(ProjectName),
    /// The merged config failed preprocessing or directive validation.
    #[error("project config: {0}")]
    ProjectConfig(BString),
    /// No build type was explicitly set or could be inferred.
    #[error("no build type ({0})")]
    MissingBuildType(ProjectName),
    /// A declared architecture has an invalid recipe, binary or repository format.
    #[error("project config for {arch}: {detail}")]
    InvalidFormat {
        /// Architecture whose configuration failed.
        arch: Arch,
        /// The incompatible or unknown directives.
        detail: String,
    },
    /// Each architecture must build and publish the same format within one repository.
    #[error(
        "project config: Type/Binarytype/Repotype differ across architectures ({first}, {second})"
    )]
    MixedFormats {
        /// The first architecture and its effective format.
        first: String,
        /// The second architecture and its effective format.
        second: String,
    },
    /// Host architectures must be recognized by OBS.
    #[error("bad hostarch ({0})")]
    BadHostArch(BString),
    /// This scheduler does not handle cross builds yet.
    #[error("cross build is not supported yet")]
    CrossBuild,
    /// Cannot read the current authorized repostore snapshot.
    #[error("repository '{0}' is unavailable")]
    UnavailableRepository(Prp),
}

/// Reads manifests, expands source links, and opens immutable source blobs.
pub trait SourceProvider: Send + Sync {
    /// Loads the tree for a stable source package identity and checksum.
    fn tree<'a>(
        &'a self,
        pool: &'a PgPool,
        package_id: i64,
        srcmd5: &'a SrcMd5,
    ) -> BoxFuture<'a, Result<Vec<TreeEntry>>>;

    /// Resolves the linked source and reports all traversed link targets.
    fn expand<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        srcmd5: &'a SrcMd5,
    ) -> BoxFuture<'a, Result<ExpandResponse>>;

    /// Reads one recipe or include file from the source shard.
    fn blob<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        md5: &'a Md5,
        name: &'a FileName,
    ) -> BoxFuture<'a, Result<Vec<u8>>>;
}

impl SourceProvider for StorageClient {
    fn tree<'a>(
        &'a self,
        pool: &'a PgPool,
        package_id: i64,
        srcmd5: &'a SrcMd5,
    ) -> BoxFuture<'a, Result<Vec<TreeEntry>>> {
        Box::pin(async move {
            let mut conn = pool.acquire().await?;
            PgSources
                .get_tree(&mut conn, package_id, srcmd5)
                .await?
                .with_context(|| format!("source tree {srcmd5} does not exist"))
        })
    }

    fn expand<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        srcmd5: &'a SrcMd5,
    ) -> BoxFuture<'a, Result<ExpandResponse>> {
        Box::pin(async move {
            Ok(self
                .expand_package(
                    project,
                    package,
                    &ExpandRequest {
                        srcmd5: srcmd5.clone(),
                        linkrev: None,
                    },
                )
                .await?)
        })
    }

    fn blob<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        md5: &'a Md5,
        name: &'a FileName,
    ) -> BoxFuture<'a, Result<Vec<u8>>> {
        Box::pin(async move {
            let mut response = self
                .get_source_blob(project, package, md5, name, None)
                .await?;
            let max = u64::try_from(MAX_INPUT_BYTES)?;
            let size = response.content_length().unwrap_or_default();
            ensure!(size <= max, "recipe parsing resource limit exceeded");
            let mut bytes = Vec::with_capacity(usize::try_from(size)?);
            while let Some(chunk) = response.chunk().await? {
                ensure!(
                    chunk.len() <= MAX_INPUT_BYTES - bytes.len(),
                    "recipe parsing resource limit exceeded"
                );
                bytes.extend_from_slice(&chunk);
            }
            Ok(bytes)
        })
    }
}

/// Parses a selected recipe under the target's configuration.
pub trait RecipeSource: Send + Sync {
    /// Extracts metadata consumed by the scheduler's dependency bridge.
    ///
    /// # Errors
    ///
    /// Returns a diagnostic to use for a broken recipe.
    fn parse(
        &self,
        kind: RecipeType,
        config: &BuildConfig,
        input: &[u8],
        context: &RecipeContext<'_>,
    ) -> Result<RecipeInfo>;
}

struct ProductionRecipe;

impl RecipeSource for ProductionRecipe {
    fn parse(
        &self,
        kind: RecipeType,
        config: &BuildConfig,
        input: &[u8],
        context: &RecipeContext<'_>,
    ) -> Result<RecipeInfo> {
        RecipeParser::new(kind, config)?
            .parse(input, context)
            .context("parse error")
    }
}

pub(crate) fn recipe_format(kind: RecipeType) -> Option<RepositoryFormat> {
    match kind {
        RecipeType::Spec => Some(RepositoryFormat::Rpm),
        RecipeType::Dsc => Some(RepositoryFormat::Debian),
        RecipeType::Arch => Some(RepositoryFormat::Arch),
        RecipeType::Apk => Some(RepositoryFormat::Apk),
        _ => None,
    }
}

fn recipe_type(format: RepositoryFormat) -> RecipeType {
    match format {
        RepositoryFormat::Rpm => RecipeType::Spec,
        RepositoryFormat::Debian => RecipeType::Dsc,
        RepositoryFormat::Arch => RecipeType::Arch,
        RepositoryFormat::Apk => RecipeType::Apk,
    }
}

/// Collects source and solver inputs with replica-local caches.
#[derive(Clone)]
pub struct Sources {
    inner: Arc<Providers>,
}

impl fmt::Debug for Sources {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sources").finish_non_exhaustive()
    }
}

struct Providers {
    source: Box<dyn SourceProvider>,
    recipe: Box<dyn RecipeSource>,
    solv: Box<dyn SolvProvider>,
    expansions: Cache<LinkKey, Arc<ExpandResponse>>,
    blobs: Cache<(Md5, Sha256), Arc<Vec<u8>>>,
    recipes: Cache<RecipeKey, Arc<RecipeInfo>>,
}

#[derive(Hash, PartialEq, Eq)]
struct LinkKey {
    project: ProjectName,
    package: PackageName,
    srcmd5: SrcMd5,
}

#[derive(Hash, PartialEq, Eq)]
struct RecipeKey {
    project: ProjectName,
    srcmd5: SrcMd5,
    config_sha256: [u8; 32],
    arch: Arch,
    format: RepositoryFormat,
    // Identical files can expand @OBS_PACKAGE@ and @BUILD_FLAVOR@ differently.
    name: MultibuildName,
    file: FileName,
}

struct TargetContext<'a> {
    pool: &'a PgPool,
    target: &'a Prpa,
    config: Arc<BuildConfig>,
    config_sha256: [u8; 32],
    format: RepositoryFormat,
    leap_buildtime: bool,
}

struct ProjectSource<'a> {
    id: i64,
    project: &'a ProjectName,
    origin: LinkOrigin,
    modes: &'a [LinkRevisionMode],
}

#[derive(Clone, Copy, Debug)]
struct SourceIds {
    project: i64,
    package: i64,
}

struct ResolvedSource {
    base: PackageName,
    package: PreparedPackage,
    tree: Vec<TreeEntry>,
    flavors: Option<Flavors>,
}

pub(crate) struct AggregateSource {
    pub(crate) package: PreparedPackage,
    pub(crate) names: Vec<MultibuildName>,
}

/// Commit-time checks for the original revisions behind planned jobs.
#[derive(Default)]
pub(crate) struct JobSources<'a> {
    origin_projects: BTreeSet<i64>,
    heads: BTreeMap<i64, Option<(Rev, &'a SrcMd5)>>,
    targets: BTreeMap<&'a ProjectName, BTreeMap<&'a PackageName, Option<i64>>>,
}

impl<'a> JobSources<'a> {
    pub(crate) fn promotion_heads(&self) -> BTreeMap<i64, (Rev, SrcMd5)> {
        self.heads
            .iter()
            .filter_map(|(&id, head)| head.map(|(rev, digest)| (id, (rev, digest.clone()))))
            .collect()
    }

    fn expect_head(&mut self, id: i64, rev: Option<(Rev, &'a SrcMd5)>) -> Result<()> {
        if self.heads.insert(id, rev).is_some_and(|old| old != rev) {
            return Err(CheckConflict::new(ConflictCause::Source).into());
        }
        Ok(())
    }

    pub(crate) fn expect_target(&mut self, hop: &'a LinkHop) -> Result<()> {
        if self
            .targets
            .entry(&hop.project)
            .or_default()
            .insert(&hop.package, hop.package_id)
            .is_some_and(|old| old != hop.package_id)
        {
            return Err(CheckConflict::new(ConflictCause::Source).into());
        }
        if let Some(id) = hop.package_id {
            self.expect_head(id, hop.rev.map(|rev| (rev, &hop.srcmd5)))?;
        }
        Ok(())
    }

    pub(crate) async fn lock(self, tx: &mut PgTransaction<'_>) -> Result<()> {
        let mut projects = self.origin_projects;
        let mut missing = Vec::new();
        for (name, packages) in self.targets {
            let mut project = PgProjects.get_by_name(tx, name).await?;
            if project.is_none() && packages.values().any(Option::is_none) {
                // No row to lock: serialize with creation and restore by
                // project name, before taking any project or package row locks.
                advisory::xact_lock(tx, "source-project-name", name.as_str()).await?;
                project = PgProjects.get_by_name(tx, name).await?;
            }
            let Some(project) = project else {
                if packages.values().any(Option::is_some) {
                    return Err(CheckConflict::new(ConflictCause::Source).into());
                }
                continue;
            };
            projects.insert(project.id);
            for (name, id) in packages {
                if let Some(id) = id {
                    // Tie the expected package ID to this project incarnation
                    // before locking projects in ID order.
                    if PgPackages
                        .get_by_name(tx, project.id, name)
                        .await?
                        .is_none_or(|package| package.id != id)
                    {
                        return Err(CheckConflict::new(ConflictCause::Source).into());
                    }
                } else {
                    missing.push((project.id, name));
                }
            }
        }
        if projects.len() > 1 || !missing.is_empty() {
            // Package writes acquire the parent first. Lock all parents in
            // order before any package; the stronger project lock also
            // conflicts with the parent share lock used by create and restore.
            for id in projects {
                match PgProjects.lock(tx, id).await {
                    Ok(_) => {}
                    Err(ProjectError::NotFound) => {
                        return Err(CheckConflict::new(ConflictCause::Source).into());
                    }
                    Err(error) => return Err(error.into()),
                }
            }
        }
        for (project_id, name) in missing {
            if PgPackages
                .get_by_name(tx, project_id, name)
                .await?
                .is_some()
            {
                return Err(CheckConflict::new(ConflictCause::Source).into());
            }
        }
        // Source commits and service settlement use the same package lock.
        // Acquire in stable order when independent targets share sources.
        for (id, expected) in self.heads {
            let live = match PgSources.lock_for_commit(tx, id).await {
                Err(RevisionError::NotFound) => {
                    return Err(CheckConflict::new(ConflictCause::Source).into());
                }
                result => result?,
            };
            if live.as_ref().map(|rev| (rev.rev, &rev.srcmd5)) != expected {
                return Err(CheckConflict::new(ConflictCause::Source).into());
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum PackageSelection<'a> {
    All,
    One(&'a str),
    ProjectOnly,
}

impl<'a> PackageSelection<'a> {
    fn base(package: &'a MultibuildName) -> Result<Self> {
        Ok(Self::One(base_name(package)?))
    }
}

pub(crate) fn base_name(package: &MultibuildName) -> Result<&str> {
    let context = RecipeContext::for_package(package.as_str().as_bytes());
    let base = context
        .obs_package
        .context("expected a base package name")?;
    Ok(str::from_utf8(base)?)
}

impl Sources {
    /// Creates production providers. `cache` must be private to the scheduler.
    #[must_use]
    pub fn new(storage: StorageClient, cache: PathBuf) -> Self {
        let solv = CachedSolv::new(storage.clone(), cache);
        Self::with_providers(storage, ProductionRecipe, solv)
    }

    /// Injects independently implemented source, recipe, and repository readers.
    #[must_use]
    pub fn with_providers(
        source: impl SourceProvider + 'static,
        recipe: impl RecipeSource + 'static,
        solv: impl SolvProvider + 'static,
    ) -> Self {
        Self {
            inner: Arc::new(Providers {
                source: Box::new(source),
                recipe: Box::new(recipe),
                solv: Box::new(solv),
                expansions: Cache::builder()
                    .max_capacity(LINK_EXPANSIONS)
                    .time_to_live(LINK_LIFETIME)
                    .build(),
                blobs: Cache::builder()
                    .max_capacity(BLOB_CACHE_BYTES)
                    .weigher(|_, bytes: &Arc<Vec<u8>>| {
                        u32::try_from(bytes.len().max(1)).unwrap_or(u32::MAX)
                    })
                    .build(),
                recipes: Cache::new(RECIPES),
            }),
        }
    }

    /// Invalidates floating source link expansions after a source or project event.
    pub fn invalidate_links(&self) {
        self.inner.expansions.invalidate_all();
    }

    /// Prepares configuration, source packages and repository snapshots.
    ///
    /// The caller supplies a resolved search path beginning with `target`.
    /// Returns no inputs while a local-rebuild SCM project has a pending package update.
    ///
    /// # Errors
    ///
    /// Returns a [`SetupError`] for a target-wide input failure or a database
    /// error if the source snapshot could not be read.
    pub async fn prepare(
        &self,
        pool: &PgPool,
        target: &SchedulingTarget,
        path: &[SchedulingTarget],
    ) -> Result<Option<Prepared>> {
        check_target(target)?;
        let tx = pool
            .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .await?;
        let snapshot = ProjectSnapshot::load(tx, target, path, PackageSelection::All).await?;
        // Decide from the same snapshot as package revisions and SCM state,
        // before any access to source trees or solver repositories.
        let project = snapshot.projects.get(&target.project_id);
        if target.rebuild == Some(RebuildMode::Local)
            && project.is_some_and(|project| {
                project.project_scmsync
                    && project
                        .packages
                        .iter()
                        .any(|package| package.source_update == Some(SourceUpdateState::Pending))
            })
        {
            return Ok(None);
        }
        self.prepare_stored(pool, target, path, snapshot, None)
            .await
            .map(Some)
    }

    /// Prepares only the requested package, using scheduling's project-link precedence.
    ///
    /// `tx` is the read-only snapshot in which the caller discovered the search path.
    pub(crate) async fn prepare_one(
        &self,
        pool: &PgPool,
        tx: PgTransaction<'_>,
        target: &SchedulingTarget,
        path: &[SchedulingTarget],
        package: &MultibuildName,
    ) -> Result<Prepared> {
        check_package_name(package)?;
        check_target(target)?;
        let snapshot =
            ProjectSnapshot::load(tx, target, path, PackageSelection::base(package)?).await?;
        if !snapshot
            .projects
            .values()
            .any(|project| !project.packages.is_empty())
        {
            return Err(Status::invalid_argument("no such package").into());
        }
        self.prepare_stored(pool, target, path, snapshot, Some(package))
            .await
    }

    /// Prepares an uploaded recipe and its optional local dependency repository without caching them.
    pub(crate) async fn prepare_upload(
        &self,
        tx: PgTransaction<'_>,
        target: &SchedulingTarget,
        path: &[SchedulingTarget],
        package: MultibuildName,
        upload: Vec<u8>,
        repository_upload: bool,
    ) -> Result<(Prepared, Option<MemRepo>)> {
        check_package_name(&package)?;
        check_target(target)?;
        let selection = if repository_upload {
            PackageSelection::ProjectOnly
        } else {
            PackageSelection::base(&package)?
        };
        let mut snapshot = ProjectSnapshot::load(tx, target, path, selection).await?;
        let prpa = to_prpa(target);
        let RepositoryConfigs {
            current: config,
            others: other_configs,
            format,
            ..
        } = repository_configs(target, path, &snapshot.configs)?;
        let project_flags = snapshot.take_project_flags(target.project_id)?;
        let flags = snapshot
            .projects
            .into_values()
            .find_map(|project| project.packages.into_iter().next().map(|pkg| pkg.flags))
            .unwrap_or_default();

        let sources = self.clone();
        let origin_project = target.project.clone();
        let (config, name, prepared, deps) = tokio::task::spawn_blocking(move || {
            let upload = Upload::parse(&upload, format)?;
            let kind = recipe_type(upload.format);
            let type_name = upload.format.recipe();
            let includes = PackageIncludes::new(
                upload
                    .files
                    .iter()
                    .map(|(file, data)| (file.as_str().as_bytes(), data.len() as u64)),
                |name| {
                    upload
                        .files
                        .get(str::from_utf8(name).ok()?)
                        .map(|data| BString::from(*data))
                },
            );
            let mut context = RecipeContext::for_package(package.as_str().as_bytes());
            if repository_upload {
                context.obs_package = None;
            }
            context.recipe_name = Some(upload.filename.as_str().as_bytes());
            context.includes = Some(&includes);
            let info = sources
                .inner
                .recipe
                .parse(kind, &config, upload.recipe, &context)
                .map_err(|error| {
                    Status::invalid_argument(format!(
                        "could not parse build description ({type_name}): {error:#}"
                    ))
                })?;
            if info.name.is_none() {
                return Err(Status::invalid_argument(format!(
                    "could not parse name in build description ({type_name})"
                )));
            }
            let deps = upload.files.get("deps").map(|data| {
                MemRepo::parse(
                    data,
                    IntrepoOptions {
                        testcase_format: true,
                        no_file_deps: config.fileprovides.is_empty(),
                    },
                )
            });
            let prepared = PreparedPackage {
                origin_project,
                origin: LinkOrigin::Own,
                flags,
                revision: None,
                srcmd5: None,
                verifymd5: None,
                vrev: None,
                selected_file: None,
                recipe: Some(PreparedRecipe {
                    kind,
                    file: upload.filename,
                    info: Arc::new(info),
                    buildtime: buildtime::Selected::default(),
                }),
                aggregate: None,
                source_ids: None,
                expansion: None,
                source_error: None,
                missing_base_spec: false,
                error: None,
            };
            Ok((config, package, prepared, deps))
        })
        .await??;
        let solv = self.load_solv(path).await?;
        Ok((
            Prepared {
                target: prpa,
                config,
                other_configs,
                configs: snapshot.configs,
                project_flags,
                linked_build: target.linked_build,
                links: Vec::new(),
                link_projects: Vec::new(),
                packages: BTreeMap::from([(name, prepared)]),
                solv,
            },
            deps,
        ))
    }

    async fn load_solv(&self, path: &[SchedulingTarget]) -> Result<Vec<RepositorySolv>> {
        let mut solv = Vec::with_capacity(path.len());
        for repo in path {
            let key = to_prpa(repo);
            let data = self.inner.solv.load(&key, repo.target.repository_id).await.map_err(|error| {
                tracing::warn!(repository = %key, %error, "could not load scheduler repository");
                SetupError::UnavailableRepository(key.prp().clone())
            })?;
            solv.push(data);
        }
        Ok(solv)
    }

    async fn prepare_stored(
        &self,
        pool: &PgPool,
        target: &SchedulingTarget,
        path: &[SchedulingTarget],
        mut snapshot: ProjectSnapshot,
        requested: Option<&MultibuildName>,
    ) -> Result<Prepared> {
        let prpa = to_prpa(target);
        let RepositoryConfigs {
            current: config,
            others: other_configs,
            format,
            text,
        } = repository_configs(target, path, &snapshot.configs)?;
        // Preserve the scheduler's fail-fast behavior on missing solver data.
        // On demand, validate source errors before doing repository I/O.
        let solv = if requested.is_none() {
            Some(self.load_solv(path).await?)
        } else {
            None
        };

        let context = TargetContext {
            pool,
            target: &prpa,
            config: Arc::new(config),
            config_sha256: HashSha256::digest(text).into(),
            format,
            leap_buildtime: format == RepositoryFormat::Rpm
                && prpa.arch().as_str() == "x86_64"
                && path.iter().any(|repo| {
                    repo.project.as_str() == "openSUSE:Leap:16.0"
                        && repo.repository.as_str() == "standard"
                }),
        };
        let project_flags = snapshot.take_project_flags(target.project_id)?;
        let mut packages = BTreeMap::new();
        let mut links = BTreeSet::new();
        for (project_id, modes) in snapshot.order {
            let project = snapshot
                .projects
                .remove(&project_id)
                .context("linked project missing from source snapshot")?;
            let origin = if project_id == target.project_id {
                LinkOrigin::Own
            } else if snapshot.direct.contains(&project_id) {
                LinkOrigin::Direct
            } else {
                LinkOrigin::Indirect
            };
            let origin = ProjectSource {
                id: project_id,
                project: &project.project,
                origin,
                modes: &modes,
            };
            for package in project.packages {
                let name = match requested {
                    Some(name) => name.clone(),
                    None => package.package.as_str().parse::<MultibuildName>()?,
                };
                if packages.contains_key(&name) {
                    continue;
                }
                let ResolvedSource {
                    base,
                    package: mut prepared,
                    tree,
                    flavors,
                } = self
                    .resolve_source(
                        context.pool,
                        &origin,
                        package,
                        requested.is_none().then_some(&mut links),
                    )
                    .await?;
                let tree = Arc::new(tree);
                // A service decides which flavors exist. Don't return the
                // flavors of an older tree when the requested run cannot build.
                if requested.is_some()
                    && prepared.service_unavailable()
                    && let Some(error) = prepared.buildinfo_source_error()
                {
                    return Err(error.into());
                }
                let mut multibuild_base = false;
                if name.as_str() != base.as_str() {
                    if !flavors.is_some_and(|flavors| flavors.names.contains(&name)) {
                        return Err(Status::invalid_argument("no such package").into());
                    }
                } else if let Some(flavors) = flavors {
                    multibuild_base = !flavors.names.is_empty();
                    if requested.is_none() {
                        for flavor in flavors.names {
                            let mut variant = prepared.clone();
                            self.select_recipe(
                                &context,
                                &base,
                                &flavor,
                                &tree,
                                &mut variant,
                                false,
                            )
                            .await;
                            packages.insert(flavor, variant);
                        }
                    }
                    if !flavors.build_empty {
                        prepared.source_error = Some(SourceError::EmptyFlavor);
                    }
                }
                if requested.is_some()
                    && let Some(error) = prepared.buildinfo_source_error()
                {
                    return Err(error.into());
                }
                self.select_recipe(
                    &context,
                    &base,
                    &name,
                    &tree,
                    &mut prepared,
                    multibuild_base,
                )
                .await;
                packages.insert(name, prepared);
            }
        }

        let solv = match solv {
            Some(solv) => solv,
            None => self.load_solv(path).await?,
        };
        let config = Arc::unwrap_or_clone(context.config);
        Ok(Prepared {
            target: prpa,
            config,
            other_configs,
            configs: snapshot.configs,
            project_flags,
            linked_build: target.linked_build,
            links: links.into_iter().collect(),
            link_projects: snapshot.link_projects.into_iter().collect(),
            packages,
            solv,
        })
    }

    async fn resolve_source(
        &self,
        pool: &PgPool,
        origin: &ProjectSource<'_>,
        package: PackageBuildInput,
        mut links: Option<&mut BTreeSet<(ProjectName, PackageName)>>,
    ) -> Result<ResolvedSource> {
        let package_id = package.package_id;
        let source_error = package.source_update.map(|state| match state {
            SourceUpdateState::Pending => SourceError::ServicePending,
            SourceUpdateState::Failed => SourceError::ServiceFailed,
        });
        let mut resolved = ResolvedSource {
            base: package.package,
            tree: Vec::new(),
            flavors: None,
            package: PreparedPackage {
                origin_project: origin.project.clone(),
                origin: origin.origin,
                flags: package.flags,
                // An SCM update controls buildability even before the first
                // revision exists. Never resolve an earlier tree while stale.
                revision: if source_error.is_none() {
                    package.revision
                } else {
                    None
                },
                srcmd5: None,
                verifymd5: None,
                vrev: None,
                selected_file: None,
                recipe: None,
                aggregate: None,
                source_ids: Some(SourceIds {
                    project: origin.id,
                    package: package_id,
                }),
                expansion: None,
                source_error,
                missing_base_spec: false,
                error: None,
            },
        };
        let output = &mut resolved.package;
        let name = &resolved.base;
        if origin.origin != LinkOrigin::Own
            && let Some(links) = &mut links
        {
            links.insert((origin.project.clone(), name.clone()));
        }
        let Some(revision) = &output.revision else {
            return Ok(resolved);
        };

        let mut srcmd5 = revision.srcmd5.clone();
        let mut vrev = revision.vrev.clone();
        // Only linked/marked revisions need a srcstore expansion; the normal
        // package path reads its manifest once directly from the database.
        let mut original = if revision.has_link {
            None
        } else {
            Some(self.inner.source.tree(pool, package_id, &srcmd5).await?)
        };
        if revision.has_link
            || original.as_ref().is_some_and(|tree| {
                tree.iter().any(|entry| {
                    matches!(
                        entry,
                        TreeEntry::Pseudo {
                            kind: PseudoEntry::Service | PseudoEntry::LService,
                            ..
                        }
                    )
                })
            })
        {
            let expanded = match self
                .expand_link(origin.project, name, &srcmd5, links.is_some())
                .await
            {
                Ok(expanded) => expanded,
                Err(error) => {
                    if let Some(links) = links {
                        if revision.has_link {
                            self.index_broken_link(
                                pool,
                                origin.project,
                                name,
                                package_id,
                                &srcmd5,
                                links,
                            )
                            .await;
                        }
                    } else {
                        // The RPC maps provider failures to a generic UNAVAILABLE.
                        // Only the scheduler records diagnostics in packstatus.
                        return Err(error);
                    }
                    output.source_error = Some(SourceError::Link(error.to_string()));
                    return Ok(resolved);
                }
            };
            if let Some(links) = links {
                links.extend(
                    expanded
                        .hops
                        .iter()
                        .map(|hop| (hop.project.clone(), hop.package.clone())),
                );
                if revision.has_link && expanded.error.is_some() && expanded.hops.is_empty() {
                    self.index_broken_link(pool, origin.project, name, package_id, &srcmd5, links)
                        .await;
                }
            }
            if let Some(service) = &expanded.service {
                output.source_error = match service.state {
                    ExpandServiceState::Pending | ExpandServiceState::Running => {
                        Some(SourceError::ServicePending)
                    }
                    ExpandServiceState::Failed => Some(SourceError::ServiceFailed),
                    ExpandServiceState::Succeeded => None,
                };
                if output.source_error.is_some() {
                    return Ok(resolved);
                }
            }
            if let Some(error) = &expanded.error {
                output.source_error = Some(SourceError::Link(error.clone()));
                return Ok(resolved);
            }
            if srcmd5 != expanded.xsrcmd5 {
                original = None;
            }
            srcmd5 = expanded.xsrcmd5.clone();
            output.verifymd5.clone_from(&expanded.verifymd5);
            vrev = expanded.vrev.clone().or(vrev);
            output.expansion = Some(expanded);
        }
        output.vrev = match apply_revision_modes(vrev, origin.modes) {
            Ok(vrev) => vrev,
            Err(error) => {
                output.source_error = Some(SourceError::Link(error.to_string()));
                return Ok(resolved);
            }
        };
        let tree = match original {
            Some(tree) => tree,
            None => self.inner.source.tree(pool, package_id, &srcmd5).await?,
        };
        if tree.iter().any(|file| file.name() == "_serviceerror") {
            output.source_error = Some(SourceError::ServiceFailed);
        } else if let Some(TreeEntry::File {
            name: file,
            md5,
            sha256,
            size,
        }) = multibuild::find_file(&tree, output.has_expanded_service())
        {
            if *size > multibuild::MAX_MULTIBUILD_BYTES as u64 {
                tracing::warn!(package = %name, size, "ignoring oversized _multibuild");
            } else {
                let bytes = self.blob(origin.project, name, md5, sha256, file).await?;
                resolved.flavors = multibuild::parse(name, &bytes);
            }
        }
        output.srcmd5 = Some(srcmd5);
        resolved.tree = tree;
        Ok(resolved)
    }

    pub(crate) async fn aggregate_source(
        &self,
        pool: &PgPool,
        target: &SchedulingTarget,
        package: PackageBuildInput,
    ) -> Result<AggregateSource> {
        let origin = ProjectSource {
            id: target.project_id,
            project: &target.project,
            origin: LinkOrigin::Own,
            modes: &[],
        };
        let ResolvedSource {
            base,
            mut package,
            tree,
            flavors,
        } = self.resolve_source(pool, &origin, package, None).await?;
        let mut names = Vec::new();
        if flavors.as_ref().is_none_or(|flavors| flavors.build_empty) {
            names.push(base.as_str().parse()?);
        }
        if let Some(flavors) = flavors {
            names.extend(flavors.names);
        }
        self.read_aggregate(&base, &tree, &mut package).await;
        Ok(AggregateSource { package, names })
    }

    async fn read_aggregate(
        &self,
        base: &PackageName,
        tree: &[TreeEntry],
        output: &mut PreparedPackage,
    ) -> bool {
        let Some(TreeEntry::File {
            name: file,
            md5,
            sha256,
            size,
        }) = multibuild::service_file(tree, "_aggregate", output.has_expanded_service())
        else {
            return false;
        };
        output.selected_file = Some(file.clone());
        if *size > MAX_BYTES as u64 {
            output.error = Some(format!("_aggregate exceeds {MAX_BYTES} bytes"));
            return true;
        }
        let bytes = match self
            .blob(&output.origin_project, base, md5, sha256, file)
            .await
        {
            Ok(bytes) => bytes,
            Err(error) => {
                tracing::warn!(package = %base, %error, "could not load aggregate definition");
                output.error = Some("could not read _aggregate".into());
                return true;
            }
        };
        let definition = Definition::parse(&bytes);
        match definition {
            Ok(definition) => output.aggregate = Some(Arc::new(definition)),
            Err(error) => output.error = Some(format!("{error:#}")),
        }
        true
    }

    async fn select_recipe(
        &self,
        context: &TargetContext<'_>,
        base: &PackageName,
        name: &MultibuildName,
        tree: &Arc<Vec<TreeEntry>>,
        output: &mut PreparedPackage,
        multibuild_base: bool,
    ) {
        if output.srcmd5.is_none() || output.source_error.is_some() {
            return;
        }
        if self.read_aggregate(base, tree, output).await {
            return;
        }
        let Some(srcmd5) = &output.srcmd5 else {
            return;
        };
        if tree.iter().any(|entry| entry.name() == "_patchinfo") {
            output.error = Some("package type patchinfo is not supported yet".into());
            return;
        }
        let recipe_context = RecipeContext::for_package(name.as_str().as_bytes());
        let stem = recipe_context
            .build_flavor
            .unwrap_or(base.as_str().as_bytes());
        let kind = recipe_type(context.format);
        let Some(TreeEntry::File {
            name: file,
            md5,
            sha256,
            ..
        }) = select_recipe_file(
            stem,
            context.target.repository(),
            kind,
            tree,
            output.has_expanded_service(),
        )
        else {
            output.missing_base_spec = multibuild_base && kind == RecipeType::Spec;
            return;
        };
        output.selected_file = Some(file.clone());
        // findfile also recognizes image recipes, which this scheduler does not support.
        if RecipeType::from_recipe_name(file.as_str().as_bytes()) != Some(kind) {
            output.error = Some(format!("unsupported build recipe: {file}"));
            return;
        }
        let key = RecipeKey {
            project: output.origin_project.clone(),
            srcmd5: srcmd5.clone(),
            config_sha256: context.config_sha256,
            arch: context.target.arch().clone(),
            format: context.format,
            name: name.clone(),
            file: file.clone(),
        };
        match self
            .parse_recipe(context, key, base, tree, (md5, sha256))
            .await
        {
            // bs_srcserver:1959-1963 checks the name before architecture exclusions.
            Ok(info) if info.name.is_none() => {
                output.error = Some(format!("can not parse name from {file}"));
            }
            Ok(info) => {
                let buildtime = if context.leap_buildtime && kind == RecipeType::Spec {
                    match self
                        .read_buildtime(&output.origin_project, base, tree)
                        .await
                    {
                        Ok(selected) => selected,
                        Err(error) => {
                            output.error =
                                Some(format!("could not read buildtime _service: {error:#}"));
                            return;
                        }
                    }
                } else {
                    buildtime::Selected::default()
                };
                output.recipe = Some(PreparedRecipe {
                    kind,
                    file: file.clone(),
                    info,
                    buildtime,
                });
            }
            Err(error) => output.error = Some(format!("{error:#}")),
        }
    }

    async fn read_buildtime(
        &self,
        project: &ProjectName,
        package: &PackageName,
        tree: &[TreeEntry],
    ) -> Result<buildtime::Selected> {
        // The effective expanded tree has one plain _service containing its
        // filtered buildtime definition. Never merge it with the original.
        let Some(TreeEntry::File {
            name,
            md5,
            sha256,
            size,
        }) = tree.iter().find(|entry| entry.name() == "_service")
        else {
            return Ok(buildtime::Selected::default());
        };
        ensure!(
            *size <= MAX_SERVICE_BYTES as u64,
            "definition exceeds {MAX_SERVICE_BYTES} bytes"
        );
        let bytes = self.blob(project, package, md5, sha256, name).await?;
        Ok(buildtime::Selected::parse(&bytes)?)
    }

    async fn index_broken_link(
        &self,
        pool: &PgPool,
        project: &ProjectName,
        package: &PackageName,
        package_id: i64,
        srcmd5: &SrcMd5,
        links: &mut BTreeSet<(ProjectName, PackageName)>,
    ) {
        // Repostore does not supply a resolved hop for a missing first target.
        // Record its declaration so creating that package wakes this build immediately.
        let target = async {
            let tree = self.inner.source.tree(pool, package_id, srcmd5).await?;
            let TreeEntry::File {
                name, md5, sha256, ..
            } = tree
                .iter()
                .find(|entry| entry.name() == "_link")
                .context("link declaration missing from manifest")?
            else {
                bail!("link declaration is not a file");
            };
            let bytes = self.blob(project, package, md5, sha256, name).await?;
            let link: Link = xml::from_str(str::from_utf8(&bytes)?)?;
            let target_project = link.project.unwrap_or_else(|| project.clone());
            let target_package = match link.package {
                Some(package) => package.as_str().parse()?,
                None => package.clone(),
            };
            Ok::<_, anyhow::Error>((target_project, target_package))
        }
        .await;
        match target {
            Ok(target) => {
                links.insert(target);
            }
            Err(error) => {
                tracing::debug!(%project, %package, %error, "could not index broken source link")
            }
        }
    }

    async fn expand_link(
        &self,
        project: &ProjectName,
        package: &PackageName,
        srcmd5: &SrcMd5,
        populate_cache: bool,
    ) -> Result<Arc<ExpandResponse>> {
        if !populate_cache {
            // Independent buildinfo requests must not rely on the leader's
            // event cursor to observe a floating source change.
            return Ok(Arc::new(
                self.inner.source.expand(project, package, srcmd5).await?,
            ));
        }
        let key = LinkKey {
            project: project.clone(),
            package: package.clone(),
            srcmd5: srcmd5.clone(),
        };
        if let Some(expanded) = self.inner.expansions.get(&key).await {
            return Ok(expanded);
        }
        let expanded = Arc::new(self.inner.source.expand(project, package, srcmd5).await?);
        // Only leader checks run serially with event invalidation. A concurrent
        // RPC could otherwise repopulate the cache with a pre-event expansion.
        // Missing targets may have no useful hop to index for invalidation.
        if expanded.error.is_none()
            && expanded
                .service
                .as_ref()
                .is_none_or(|service| service.state == ExpandServiceState::Succeeded)
        {
            self.inner
                .expansions
                .insert(key, Arc::clone(&expanded))
                .await;
        }
        Ok(expanded)
    }

    pub(crate) async fn job_sources<'a>(
        &self,
        jobs: impl Iterator<Item = (&'a MultibuildName, &'a PreparedPackage)>,
    ) -> Result<JobSources<'a>> {
        let mut sources = JobSources::default();
        let mut seen = BTreeSet::new();
        for (name, package) in jobs {
            let ids = package.scheduled_source_ids()?;
            if !seen.insert(ids.package) {
                continue;
            }
            sources.origin_projects.insert(ids.project);
            let revision = package
                .revision
                .as_ref()
                .context("missing scheduled source revision")?;
            // The original tree digest includes its service mark; a
            // successful result for that mark is immutable.
            sources.expect_head(ids.package, Some((revision.rev, &revision.srcmd5)))?;
            let Some(expansion) = &package.expansion else {
                continue;
            };
            if !revision.has_link && expansion.hops.is_empty() {
                continue;
            }
            // Repeat on the source shard without the event-driven cache. Do
            // not hold any database connection or locks during the request.
            let package_name = base_name(name)?.parse()?;
            let live = self
                .inner
                .source
                .expand(&package.origin_project, &package_name, &revision.srcmd5)
                .await?;
            if live != **expansion {
                self.invalidate_links();
                return Err(CheckConflict::new(ConflictCause::Source).into());
            }
            for hop in expansion
                .hops
                .iter()
                .filter(|hop| hop.floating || hop.package_id.is_none())
            {
                sources.expect_target(hop)?;
            }
        }
        Ok(sources)
    }

    async fn parse_recipe(
        &self,
        context: &TargetContext<'_>,
        key: RecipeKey,
        base: &PackageName,
        tree: &Arc<Vec<TreeEntry>>,
        (md5, sha256): (&Md5, &Sha256),
    ) -> Result<Arc<RecipeInfo>> {
        if let Some(info) = self.inner.recipes.get(&key).await {
            return Ok(info);
        }
        let input = self
            .blob(&key.project, base, md5, sha256, &key.file)
            .await?;
        let cfg = Arc::clone(&context.config);
        let kind = recipe_type(context.format);
        let sources = self.clone();
        let project = key.project.clone();
        let package = base.clone();
        let name = key.name.clone();
        let tree = Arc::clone(tree);
        let handle = tokio::runtime::Handle::current();
        let parsed = tokio::task::spawn_blocking(move || {
            // Only read files that the parser actually includes. The parser's
            // resolver expects a synchronous interface and runs off the async executor.
            let read_error = RefCell::new(None);
            let includes = PackageIncludes::new(
                tree.iter().filter_map(|entry| match entry {
                    TreeEntry::File { name, size, .. } => Some((name.as_str().as_bytes(), *size)),
                    _ => None,
                }),
                |file| {
                    let file = str::from_utf8(file).ok()?;
                    let TreeEntry::File {
                        name, md5, sha256, ..
                    } = tree.iter().find(|entry| entry.name() == file)?
                    else {
                        return None;
                    };
                    match handle.block_on(sources.blob(&project, &package, md5, sha256, name)) {
                        Ok(bytes) => Some(BString::from(bytes.as_ref().clone())),
                        Err(error) => {
                            read_error.borrow_mut().get_or_insert(error);
                            None
                        }
                    }
                },
            );
            // A filename fallback would hide a missing Name from select_recipe.
            let mut context = RecipeContext::for_package(name.as_str().as_bytes());
            context.includes = Some(&includes);
            let result = sources.inner.recipe.parse(kind, &cfg, &input, &context);
            match read_error.into_inner() {
                Some(error) => Err(error),
                None => result,
            }
        })
        .await??;
        let parsed = Arc::new(parsed);
        self.inner.recipes.insert(key, Arc::clone(&parsed)).await;
        Ok(parsed)
    }

    async fn blob(
        &self,
        project: &ProjectName,
        package: &PackageName,
        md5: &Md5,
        sha256: &Sha256,
        file: &FileName,
    ) -> Result<Arc<Vec<u8>>> {
        // The SHA-256 distinguishes same-MD5 blobs belonging to different packages.
        let key = (md5.clone(), sha256.clone());
        if let Some(bytes) = self.inner.blobs.get(&key).await {
            return Ok(bytes);
        }
        let bytes = Arc::new(self.inner.source.blob(project, package, md5, file).await?);
        self.inner.blobs.insert(key, Arc::clone(&bytes)).await;
        Ok(bytes)
    }
}

#[derive(Default)]
struct ProjectSnapshot {
    projects: BTreeMap<i64, ProjectBuildInputs>,
    configs: BTreeMap<i64, Option<String>>,
    order: Vec<(i64, Vec<LinkRevisionMode>)>,
    direct: BTreeSet<i64>,
    link_projects: BTreeSet<ProjectName>,
}

impl ProjectSnapshot {
    async fn load(
        mut tx: PgTransaction<'_>,
        target: &SchedulingTarget,
        path: &[SchedulingTarget],
        selection: PackageSelection<'_>,
    ) -> Result<Self> {
        let mut snapshot = Self::default();
        let mut pending = vec![(target.project_id, Vec::new())];
        let mut seen = BTreeSet::new();
        while let Some((id, modes)) = pending.pop() {
            if !seen.insert(id) {
                continue;
            }
            let Some(mut project) = load_project_build_inputs(&mut tx, id).await? else {
                if id == target.project_id {
                    return Err(SetupError::MissingRepository(Prp::new(
                        target.project.clone(),
                        target.repository.clone(),
                    ))
                    .into());
                }
                continue;
            };
            if id == target.project_id {
                snapshot
                    .direct
                    .extend(project.links.iter().map(|link| link.project_id));
            }
            let complete = match selection {
                PackageSelection::All => false,
                PackageSelection::One(name) => {
                    project
                        .packages
                        .retain(|package| package.package.as_str() == name);
                    !project.packages.is_empty()
                }
                PackageSelection::ProjectOnly => {
                    project.packages.clear();
                    true
                }
            };
            // Depth first in declaration order: the first package of a given name wins.
            if !complete {
                for link in project.links.iter().rev() {
                    if link.project_id != target.project_id {
                        snapshot.link_projects.insert(link.project.clone());
                    }
                    let mut modes = modes.clone();
                    if link.vrevmode != LinkRevisionMode::Standard {
                        modes.push(link.vrevmode);
                    }
                    pending.push((link.project_id, modes));
                }
            }
            snapshot.order.push((id, modes));
            snapshot.projects.insert(id, project);
            if complete {
                break;
            }
        }
        for repo in path {
            if let std::collections::btree_map::Entry::Vacant(entry) =
                snapshot.configs.entry(repo.project_id)
            {
                // A path-only project needs its config, not its package inventory.
                let config = match snapshot.projects.get_mut(&repo.project_id) {
                    Some(project) => project.prjconf.take(),
                    None => PgProjectConfigs.get(&mut tx, repo.project_id, None).await?,
                };
                entry.insert(
                    config
                        .map(|config| config.content)
                        .filter(|text| !text.is_empty()),
                );
            }
        }
        if !matches!(selection, PackageSelection::All) {
            // A named preview stops at the first project containing the source
            // mother, in link order. An anonymous upload has no source mother.
            let source = snapshot
                .order
                .last()
                .and_then(|(id, _)| snapshot.projects.get_mut(id))
                .and_then(|project| project.packages.first_mut());
            let rules = load_check_rules(
                &mut tx,
                target.project_id,
                source.as_ref().map(|package| package.package_id),
            )
            .await?;
            if let Some(package) = source {
                package.flags.extend(rules.package);
            }
            snapshot
                .projects
                .get_mut(&target.project_id)
                .context("target project missing from source snapshot")?
                .flags
                .extend(rules.project);
        }
        tx.commit().await?;
        Ok(snapshot)
    }

    fn take_project_flags(&mut self, project_id: i64) -> Result<Vec<FlagSpec>> {
        let project = self
            .projects
            .get_mut(&project_id)
            .context("target project missing from source snapshot")?;
        Ok(std::mem::take(&mut project.flags))
    }
}

struct RepositoryConfigs {
    current: BuildConfig,
    others: BTreeMap<Arch, BuildConfig>,
    format: RepositoryFormat,
    text: String,
}

fn repository_configs(
    target: &SchedulingTarget,
    path: &[SchedulingTarget],
    configs: &BTreeMap<i64, Option<String>>,
) -> Result<RepositoryConfigs> {
    let last_project = &path
        .last()
        .context("search path must include its destination")?
        .project;
    let layers = path.iter().rev().filter_map(|repo| {
        let config = configs.get(&repo.project_id)?.as_deref()?;
        Some((repo.project.as_str(), repo.repository.as_str(), config))
    });
    let text = merged_config(target.project.as_str(), layers)
        .ok_or_else(|| SetupError::MissingConfig(last_project.clone()))?;
    Ok(validate_architectures(
        &target.target.arch,
        &target.architectures,
        text,
        last_project,
    )?)
}

fn validate_architectures(
    requested: &Arch,
    architectures: &[Arch],
    text: String,
    last_project: &ProjectName,
) -> Result<RepositoryConfigs, SetupError> {
    let parse = |arch: &Arch| {
        let config = read_obsr_config(arch.as_str().as_bytes(), text.as_bytes());
        if let Some(error) = config.parse_error {
            return Err(SetupError::ProjectConfig(error));
        }
        if let Some(hostarch) = &config.hostarch
            && !KNOWN_ARCHS
                .iter()
                .any(|arch| arch.as_bytes() == hostarch.as_slice())
        {
            return Err(SetupError::BadHostArch(hostarch.clone()));
        }
        if config.recipe_type.as_slice() == b"UNDEFINED" {
            return Err(SetupError::MissingBuildType(last_project.clone()));
        }
        let format = effective_format(&config).map_err(|detail| SetupError::InvalidFormat {
            arch: arch.clone(),
            detail,
        })?;
        Ok((config, format))
    };
    let (current, format) = parse(requested)?;
    let mut others = BTreeMap::new();
    for arch in architectures.iter().filter(|arch| *arch != requested) {
        let (config, other_format) = parse(arch)?;
        if format != other_format {
            let describe = |arch: &Arch, format: RepositoryFormat| {
                format!(
                    "{arch}: {}/{}/{}",
                    format.recipe(),
                    format.binary(),
                    format.repository()
                )
            };
            return Err(SetupError::MixedFormats {
                first: describe(requested, format),
                second: describe(arch, other_format),
            });
        }
        others.insert(arch.clone(), config);
    }
    Ok(RepositoryConfigs {
        current,
        others,
        format,
        text,
    })
}

fn check_target(target: &SchedulingTarget) -> Result<()> {
    if target
        .paths
        .iter()
        .any(|entry| entry.kind == RepositoryPathKind::HostSystem)
    {
        return Err(SetupError::CrossBuild.into());
    }
    Ok(())
}

fn check_package_name(package: &MultibuildName) -> Result<()> {
    if package.as_str() == "_pattern" {
        return Err(Status::invalid_argument("excluded").into());
    }
    Ok(())
}

fn to_prpa(target: &SchedulingTarget) -> Prpa {
    Prpa::new(
        target.project.clone(),
        target.repository.clone(),
        target.target.arch.clone(),
    )
}

fn apply_revision_modes(
    mut vrev: Option<VRev>,
    modes: &[LinkRevisionMode],
) -> Result<Option<VRev>> {
    for mode in modes.iter().rev() {
        if *mode == LinkRevisionMode::Standard {
            continue;
        }
        let text = vrev.as_ref().map_or("0", VRev::as_str);
        let text = if text.is_empty() { "0" } else { text };
        let width = text.bytes().take_while(u8::is_ascii_digit).count();
        let prefix = &text[..width];
        let next = prefix
            .parse::<u64>()
            .ok()
            .and_then(|vrev| vrev.checked_add(1))
            .with_context(|| format!("vrevmode error for {text}"))?;
        let mut revision = next.to_string();
        if *mode == LinkRevisionMode::Extend {
            revision.push_str(".1");
        }
        vrev = Some(revision.into());
    }
    Ok(vrev)
}

fn select_recipe_file<'a>(
    package: &[u8],
    repository: &RepoName,
    kind: RecipeType,
    tree: &'a [TreeEntry],
    has_expanded_service: bool,
) -> Option<&'a TreeEntry> {
    let names = tree
        .iter()
        .filter_map(|entry| match entry {
            TreeEntry::File { name, .. } => Some(name.as_str().as_bytes()),
            _ => None,
        })
        .chain(has_expanded_service.then_some(b"_service".as_slice()));
    let selected = find_recipe(names, package, Some(repository.as_str().as_bytes()), kind)?;
    tree.iter().find(|entry| {
        matches!(entry, TreeEntry::File { name, .. } if name.as_str().as_bytes() == selected)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(name: &str) -> TreeEntry {
        TreeEntry::File {
            name: name.parse().expect("fixture filename"),
            md5: "00000000000000000000000000000000"
                .parse()
                .expect("fixture md5"),
            sha256: "0000000000000000000000000000000000000000000000000000000000000000"
                .parse()
                .expect("fixture sha256"),
            size: 10,
        }
    }

    #[tokio::test]
    async fn multibuild_base_is_missing_only_when_no_spec_can_be_selected() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let sources = Sources::new(
            crate::runtime::fixtures::empty_storage(temp.path())?,
            temp.path().to_path_buf(),
        );
        let base: PackageName = "000release-packages".parse()?;
        let name = base.as_str().parse()?;
        let target = Prpa::new("Example".parse()?, "standard".parse()?, "x86_64".parse()?);
        let pool = PgPool::connect_lazy("postgresql://localhost/unused")?;
        let mut context = TargetContext {
            pool: &pool,
            target: &target,
            config: Arc::new(read_obsr_config(b"x86_64", b"")),
            config_sha256: [0; 32],
            format: RepositoryFormat::Rpm,
            leap_buildtime: false,
        };
        let package = PreparedPackage {
            origin_project: target.project().clone(),
            origin: LinkOrigin::Own,
            flags: Vec::new(),
            revision: None,
            srcmd5: Some("00000000000000000000000000000000".parse()?),
            verifymd5: None,
            vrev: None,
            selected_file: None,
            recipe: None,
            aggregate: None,
            source_ids: None,
            expansion: None,
            source_error: None,
            missing_base_spec: false,
            error: None,
        };
        let tree = Arc::new(vec![
            file("Leap-Addon-NonOss-release.spec"),
            file("Leap-release.spec"),
        ]);
        for (manifest, add_stub, expected) in [
            (
                Some(
                    "<multibuild><package>Leap-Addon-NonOss-release</package><package>Leap-release</package></multibuild>",
                ),
                true,
                true,
            ),
            (
                Some(
                    "<multibuild><package>Leap-Addon-NonOss-release</package><package>Leap-release</package></multibuild>",
                ),
                false,
                true,
            ),
            (
                Some(
                    "<multibuild><flavor>Leap-Addon-NonOss-release</flavor><flavor>Leap-release</flavor></multibuild>",
                ),
                true,
                true,
            ),
            (None, true, false),
            (Some("<multibuild/>"), true, false),
            (
                Some("<multibuild><flavor>bad:name</flavor></multibuild>"),
                true,
                false,
            ),
        ] {
            let mut tree = Arc::clone(&tree);
            if add_stub {
                Arc::make_mut(&mut tree).push(file("stub.spec"));
            }
            let multibuild_base = manifest
                .and_then(|manifest| multibuild::parse(&base, manifest.as_bytes()))
                .is_some_and(|flavors| !flavors.names.is_empty());
            let mut output = package.clone();
            sources
                .select_recipe(&context, &base, &name, &tree, &mut output, multibuild_base)
                .await;
            assert_eq!(
                output.missing_base_spec, expected,
                "{manifest:?}; stub={add_stub}"
            );
            assert!(output.selected_file.is_none());
        }

        let mut output = package.clone();
        sources
            .select_recipe(
                &context,
                &base,
                &"000release-packages:missing".parse()?,
                &tree,
                &mut output,
                false,
            )
            .await;
        assert!(!output.missing_base_spec);
        assert!(output.selected_file.is_none());

        context.format = RepositoryFormat::Debian;
        let mut output = package.clone();
        sources
            .select_recipe(&context, &base, &name, &tree, &mut output, true)
            .await;
        assert!(!output.missing_base_spec);
        assert!(output.selected_file.is_none());

        // All matching files below use the same cached content. A selected
        // file with no Name must surface the parse failure, not be excluded.
        context.format = RepositoryFormat::Rpm;
        for (filename, extras) in [
            ("000release-packages.spec", tree.as_slice()),
            ("000release-packages-standard.spec", tree.as_slice()),
            ("fallback.spec", &[]),
        ] {
            let candidate = file(filename);
            if let TreeEntry::File { md5, sha256, .. } = &candidate {
                sources
                    .inner
                    .blobs
                    .insert(
                        (md5.clone(), sha256.clone()),
                        Arc::new(b"# no Name\n".to_vec()),
                    )
                    .await;
            }
            let mut tree = extras.to_vec();
            tree.push(candidate);
            let mut output = package.clone();
            sources
                .select_recipe(&context, &base, &name, &Arc::new(tree), &mut output, true)
                .await;
            assert_eq!(
                output.selected_file.as_ref().map(FileName::as_str),
                Some(filename)
            );
            assert_eq!(
                output.error,
                Some(format!("can not parse name from {filename}"))
            );
            assert!(!output.missing_base_spec);
        }
        Ok(())
    }

    #[test]
    fn repository_spec_prefers_the_real_service_output() -> Result<()> {
        let tree = [
            file("widget.spec"),
            file("_service"),
            file("_service:a:widget-standard.spec"),
            file("_service:z:widget-standard.spec"),
            file("widget-standard.spec"),
        ];
        let selected = select_recipe_file(
            b"widget",
            &"standard".parse()?,
            RecipeType::Spec,
            &tree,
            false,
        );
        assert_eq!(
            selected.map(TreeEntry::name),
            Some("_service:z:widget-standard.spec")
        );
        Ok(())
    }

    #[test]
    fn multiple_specs_require_a_unique_package_or_repository_match() -> Result<()> {
        let package = b"Widget";
        let repository = "standard".parse()?;
        let dotted = [file("Widget.spec"), file("related.spec")];
        assert_eq!(
            select_recipe_file(
                b"Widget.variant.debug",
                &repository,
                RecipeType::Spec,
                &dotted,
                false,
            )
            .map(TreeEntry::name),
            Some("Widget.spec")
        );
        let tree = [
            file("other.spec"),
            file("widget-standard-extra.spec"),
            file("Widget-test.spec"),
        ];
        assert_eq!(
            select_recipe_file(package, &repository, RecipeType::Spec, &tree, false)
                .map(TreeEntry::name),
            Some("widget-standard-extra.spec")
        );
        assert!(
            select_recipe_file(package, &"other".parse()?, RecipeType::Spec, &tree, false)
                .is_none()
        );
        Ok(())
    }

    #[test]
    fn flavor_prefers_repository_then_flavor_then_single_spec() -> Result<()> {
        let repository = "standard".parse()?;
        let tree = [
            file("pkg.spec"),
            file("extra.spec"),
            file("extra-standard.spec"),
        ];
        for (index, entry) in tree.iter().enumerate() {
            assert_eq!(
                select_recipe_file(
                    b"extra",
                    &repository,
                    RecipeType::Spec,
                    &tree[..=index],
                    false
                )
                .map(TreeEntry::name),
                Some(entry.name())
            );
        }
        Ok(())
    }

    #[test]
    fn native_recipes_include_service_aliases_and_debian_control_fallback() -> Result<()> {
        let tree = [
            file("pkg-one.dsc"),
            file("pkg-two.dsc"),
            file("pkg.spec"),
            file("_service"),
            file("_service:generated:debian.control"),
            file("_service:generated:PKGBUILD"),
            file("PKGBUILD"),
            file("_service:generated:APKBUILD"),
            file("APKBUILD"),
        ];
        let repository = "standard".parse()?;
        for (kind, expected) in [
            (RecipeType::Dsc, "_service:generated:debian.control"),
            (RecipeType::Arch, "_service:generated:PKGBUILD"),
            (RecipeType::Apk, "_service:generated:APKBUILD"),
        ] {
            assert_eq!(
                select_recipe_file(b"pkg", &repository, kind, &tree, false).map(TreeEntry::name),
                Some(expected)
            );
        }
        Ok(())
    }

    #[test]
    fn architecture_validation_keeps_conditional_configs_but_rejects_mixed_formats() -> Result<()> {
        let x86: Arch = "x86_64".parse()?;
        let arm: Arch = "aarch64".parse()?;
        let architectures = [x86.clone(), arm.clone()];
        let project = "Main".parse()?;
        let debian = "Type: dsc\n%ifarch aarch64\nPreinstall: arm-tool\n%endif\n";
        let config = validate_architectures(&x86, &architectures, debian.into(), &project)?;
        assert_eq!(config.format, RepositoryFormat::Debian);
        assert!(config.current.preinstall.is_empty());
        assert_eq!(config.others[&arm].preinstall, [BString::from("arm-tool")]);

        for format in ["Type: arch\n", "Type: apk\nRepotype: apk\n"] {
            let mixed = format!("Type: dsc\n%ifarch aarch64\n{format}%endif\n");
            for requested in [&x86, &arm] {
                assert!(matches!(
                    validate_architectures(requested, &architectures, mixed.clone(), &project),
                    Err(SetupError::MixedFormats { .. })
                ));
            }
        }
        let bad = "Type: dsc\n%ifarch aarch64\nBinarytype: rpm\n%endif\n";
        assert!(matches!(
            validate_architectures(&x86, &architectures, bad.into(), &project),
            Err(SetupError::InvalidFormat { arch, detail })
                if arch == arm && detail.contains("Binarytype")
        ));
        Ok(())
    }

    #[test]
    fn project_link_revision_modes_apply_from_the_source_back_to_the_target() -> Result<()> {
        let actual = apply_revision_modes(
            Some(VRev::from("8.4")),
            &[LinkRevisionMode::Extend, LinkRevisionMode::Unextend],
        )?;
        assert_eq!(actual.as_ref().map(VRev::as_str), Some("10.1"));
        Ok(())
    }

    #[test]
    fn exclusive_arch_uses_the_configured_target_architecture() -> Result<()> {
        let arch = "x86_64".parse()?;
        let config = read_obsr_config(b"x86_64", b"Target: aarch64-linux");
        let mut recipe = RecipeInfo::default();
        recipe.exclarch = Some(vec![BString::from("aarch64")]);
        assert!(!excludes_arch(&recipe, &arch, &config));
        recipe.badarch = recipe.exclarch.take();
        assert!(excludes_arch(&recipe, &arch, &config));
        Ok(())
    }

    #[test]
    fn debian_and_arch_recipes_exclude_foreign_architectures() -> Result<()> {
        let native: Arch = "x86_64".parse()?;
        let foreign: Arch = "aarch64".parse()?;
        for (kind, recipe) in [
            (
                RecipeType::Dsc,
                b"Source: widget\nArchitecture: amd64\n".as_slice(),
            ),
            (
                RecipeType::Arch,
                b"pkgname=widget\npkgver=1\narch=(x86_64)\n".as_slice(),
            ),
        ] {
            for (arch, excluded) in [(&native, false), (&foreign, true)] {
                let config = read_obsr_config(arch.as_str().as_bytes(), b"");
                let info =
                    ProductionRecipe.parse(kind, &config, recipe, &RecipeContext::default())?;
                assert_eq!(
                    excludes_arch(&info, arch, &config),
                    excluded,
                    "{kind:?}: {arch}"
                );
            }
        }
        Ok(())
    }
}
