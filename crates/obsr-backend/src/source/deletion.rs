use std::fmt::Write as _;

use obsr_db::pool::Db;
use obsr_db::source::Visibility;
use obsr_db::source::meta_revisions::MetaOwner;
use obsr_db::source::packages::{
    Package, PackageError, PackageMetaSpec, PackageRepository, PgPackages,
};
use obsr_db::source::projects::{
    PgProjects, Project, ProjectError, ProjectMetaSpec, ProjectRepository,
};
use obsr_db::source::references::PackageRef;
use obsr_model::events::{ProjectChange, ProjectChangedV1, SourceChange};
use obsr_model::types::{Login, PackageName, ProjectName};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, PgTransaction};

use super::metadata::{
    append_meta_revision, delete_locked_empty_project, emit, emit_package, package, project,
};
use super::{MetaUpdate, SourceErrorKind, SourceServiceError};

/// Policy for references to an archive target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeleteMode {
    /// Reject blocking references.
    Normal,
    /// Allow repository dependencies or, when deleting a package, development dependencies.
    Force,
}

/// Policy and audit data shared by all revisions in a checked deletion.
#[derive(Debug, Clone, Copy)]
pub struct DeleteOptions<'a> {
    /// How to handle incoming references.
    pub mode: DeleteMode,
    /// Authorized caller.
    pub user: &'a Login,
    /// Original deletion message.
    pub comment: Option<&'a str>,
}

/// Renders canonical `_meta` XML from normalized metadata while deletion locks are held.
/// Implementations must not perform I/O. Rendering errors abort the transaction.
pub trait MetaRenderer: Sync {
    /// Renders a project or returns an error if serialization fails.
    fn project(
        &self,
        name: &ProjectName,
        spec: &ProjectMetaSpec,
    ) -> Result<String, SourceServiceError>;

    /// Renders a package or returns an error if serialization fails.
    fn package(
        &self,
        project: &ProjectName,
        name: &PackageName,
        spec: &PackageMetaSpec,
    ) -> Result<String, SourceServiceError>;
}

/// SHA-256 of the canonical `_meta` XML bytes, before HTTP ETag encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetaVersion([u8; 32]);

impl MetaVersion {
    /// Computes the version of canonical `_meta` XML.
    #[must_use]
    pub fn of(xml: &str) -> Self {
        Self(Sha256::digest(xml.as_bytes()).into())
    }

    /// Returns the digest bytes for persistence or ETag encoding.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl From<[u8; 32]> for MetaVersion {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

/// Digest of the live local package identities affected by a project archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveImpact([u8; 32]);

impl ArchiveImpact {
    /// Returns the digest bytes for persistence.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    fn of(packages: &[Package]) -> Self {
        let mut hash = Sha256::new();
        let mut record = String::new();
        for package in packages {
            record.clear();
            // PackageName cannot contain the record delimiters.
            writeln!(record, "{}\0{}", package.id, package.name)
                .expect("writing to a String is infallible");
            hash.update(record.as_bytes());
        }
        Self(hash.finalize().into())
    }
}

impl From<[u8; 32]> for ArchiveImpact {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

/// Identity of a live local package affected by a project archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageIdentity {
    /// Package ID, which distinguishes same-name incarnations.
    pub id: i64,
    /// Live package name.
    pub name: PackageName,
}

/// Project archive target and impact captured in one database snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectArchivePreview {
    /// Live project ID.
    pub id: i64,
    /// Live project name.
    pub name: ProjectName,
    /// Canonical project metadata version.
    pub meta: MetaVersion,
    /// Live local package identities, sorted by ID.
    pub packages: Vec<PackageIdentity>,
    /// Digest of `packages`.
    pub impact: ArchiveImpact,
}

/// Package archive target captured in one database snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageArchivePreview {
    /// Live owning project ID.
    pub project_id: i64,
    /// Live owning project name.
    pub project: ProjectName,
    /// Live package ID.
    pub id: i64,
    /// Live package name.
    pub name: PackageName,
    /// Canonical package metadata version.
    pub meta: MetaVersion,
}

/// Identity, metadata version and impact bound to a project archive confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProjectArchiveCondition {
    /// Confirmed project ID.
    pub id: i64,
    /// Confirmed metadata version.
    pub meta: MetaVersion,
    /// Confirmed live local package set.
    pub impact: ArchiveImpact,
}

/// Identity and metadata version bound to a package archive confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackageArchiveCondition {
    /// Confirmed owning project ID.
    pub project_id: i64,
    /// Confirmed package ID.
    pub id: i64,
    /// Confirmed metadata version.
    pub meta: MetaVersion,
}

const BEGIN: &str = "BEGIN ISOLATION LEVEL READ COMMITTED";
const PREVIEW: &str = "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY";

pub(super) async fn preview_project_archive(
    db: &Db,
    name: &ProjectName,
    renderer: &dyn MetaRenderer,
) -> Result<ProjectArchivePreview, SourceServiceError> {
    let mut tx = db.pool().begin_with(PREVIEW).await?;
    let target = project(&mut tx, name).await?;
    let meta = project_version(&mut tx, &target, renderer).await?;
    let packages = live_local_packages(&mut tx, target.id).await?;
    tx.commit().await?;
    Ok(ProjectArchivePreview {
        id: target.id,
        name: target.name,
        meta,
        impact: ArchiveImpact::of(&packages),
        packages: packages
            .into_iter()
            .map(|row| PackageIdentity {
                id: row.id,
                name: row.name,
            })
            .collect(),
    })
}

pub(super) async fn preview_package_archive(
    db: &Db,
    project_name: &ProjectName,
    name: &PackageName,
    renderer: &dyn MetaRenderer,
) -> Result<PackageArchivePreview, SourceServiceError> {
    let mut tx = db.pool().begin_with(PREVIEW).await?;
    let parent = project(&mut tx, project_name).await?;
    let target = local_package(&mut tx, parent.id, name).await?;
    let meta = package_version(&mut tx, project_name, &target, renderer).await?;
    tx.commit().await?;
    Ok(PackageArchivePreview {
        project_id: parent.id,
        project: parent.name,
        id: target.id,
        name: target.name,
        meta,
    })
}

pub(super) async fn delete_project_if_unchanged(
    db: &Db,
    name: &ProjectName,
    condition: &ProjectArchiveCondition,
    options: DeleteOptions<'_>,
    renderer: &dyn MetaRenderer,
) -> Result<(), SourceServiceError> {
    let mut tx = db.pool().begin_with(BEGIN).await?;
    let target = lock_project_condition(&mut tx, name, condition, renderer).await?;
    let packages = live_local_packages(&mut tx, target.id).await?;
    if ArchiveImpact::of(&packages) != condition.impact {
        return Err(archive_target_changed());
    }
    drop(packages);
    delete_locked_project(&mut tx, target, options, renderer).await?;
    tx.commit().await?;
    Ok(())
}

pub(super) async fn delete_empty_project_if_unchanged(
    db: &Db,
    name: &ProjectName,
    condition: &ProjectArchiveCondition,
    renderer: &dyn MetaRenderer,
) -> Result<(), SourceServiceError> {
    let mut tx = db.pool().begin_with(BEGIN).await?;
    let target = lock_project_condition(&mut tx, name, condition, renderer).await?;
    delete_locked_empty_project(&mut tx, target).await?;
    tx.commit().await?;
    Ok(())
}

pub(super) async fn delete_package_if_unchanged(
    db: &Db,
    project_name: &ProjectName,
    name: &PackageName,
    condition: &PackageArchiveCondition,
    options: DeleteOptions<'_>,
    renderer: &dyn MetaRenderer,
) -> Result<(), SourceServiceError> {
    let mut tx = db.pool().begin_with(BEGIN).await?;
    // The parent SHARE lock fences project archive; the package NO KEY UPDATE
    // lock fences metadata writes. Checked deletion then takes its usual referrer locks.
    let target = match PgPackages.lock(&mut tx, condition.id).await {
        Err(PackageError::NotFound) => return Err(archive_target_changed()),
        result => result?,
    };
    if target.project_id != condition.project_id
        || target.name != *name
        || !PgProjects
            .get_by_name(&mut tx, project_name)
            .await?
            .is_some_and(|parent| parent.id == target.project_id)
        || package_version(&mut tx, project_name, &target, renderer).await? != condition.meta
    {
        return Err(archive_target_changed());
    }
    delete_locked_package(&mut tx, project_name, target, options, renderer).await?;
    tx.commit().await?;
    Ok(())
}

async fn lock_project_condition(
    tx: &mut PgTransaction<'_>,
    name: &ProjectName,
    condition: &ProjectArchiveCondition,
    renderer: &dyn MetaRenderer,
) -> Result<Project, SourceServiceError> {
    // NO KEY UPDATE conflicts with both metadata writers and membership writers'
    // parent SHARE locks. Compare in new statements after acquiring the lock.
    let target = match PgProjects.lock(tx, condition.id).await {
        Err(ProjectError::NotFound) => return Err(archive_target_changed()),
        result => result?,
    };
    if target.name != *name || project_version(tx, &target, renderer).await? != condition.meta {
        return Err(archive_target_changed());
    }
    Ok(target)
}

fn archive_target_changed() -> SourceServiceError {
    SourceServiceError::new(
        SourceErrorKind::Conflict,
        "archive_target_changed",
        "Archive target changed since confirmation",
    )
}

async fn live_local_packages(
    conn: &mut PgConnection,
    id: i64,
) -> Result<Vec<Package>, SourceServiceError> {
    let mut packages = PgPackages.list(conn, id, Visibility::Live).await?;
    packages.sort_unstable_by_key(|row| row.id);
    Ok(packages)
}

async fn project_version(
    conn: &mut PgConnection,
    target: &Project,
    renderer: &dyn MetaRenderer,
) -> Result<MetaVersion, SourceServiceError> {
    let spec = PgProjects.load_meta(conn, target.id).await?;
    Ok(MetaVersion::of(&renderer.project(&target.name, &spec)?))
}

async fn package_version(
    conn: &mut PgConnection,
    project: &ProjectName,
    target: &Package,
    renderer: &dyn MetaRenderer,
) -> Result<MetaVersion, SourceServiceError> {
    let spec = PgPackages.load_meta(conn, target.id).await?;
    Ok(MetaVersion::of(&renderer.package(
        project,
        &target.name,
        &spec,
    )?))
}

async fn local_package(
    conn: &mut PgConnection,
    project_id: i64,
    name: &PackageName,
) -> Result<Package, SourceServiceError> {
    PgPackages
        .get_by_name(conn, project_id, name)
        .await?
        .ok_or_else(|| SourceServiceError::unknown_package(name))
}

pub(super) async fn delete_project(
    db: &Db,
    name: &ProjectName,
    options: DeleteOptions<'_>,
    renderer: &dyn MetaRenderer,
) -> Result<(), SourceServiceError> {
    let mut tx = db.pool().begin_with(BEGIN).await?;
    let target = project(&mut tx, name).await?;
    delete_locked_project(&mut tx, target, options, renderer).await?;
    tx.commit().await?;
    Ok(())
}

async fn delete_locked_project(
    tx: &mut PgTransaction<'_>,
    target: Project,
    options: DeleteOptions<'_>,
    renderer: &dyn MetaRenderer,
) -> Result<(), SourceServiceError> {
    let refs = PgProjects.deletion_referrers(tx, target.id).await?;
    if !refs.devel_packages.is_empty() {
        return Err(SourceServiceError::devel_dependency());
    }
    if options.mode == DeleteMode::Normal && !refs.repository_paths.is_empty() {
        return Err(SourceServiceError::repo_dependency());
    }
    drop(refs);

    // Links and archived owners require cleanup even when no live dependency blocks deletion.
    let changes = PgProjects.detach_referrers(tx, target.id).await?;
    let audit = Audit { options, renderer };
    for owner in changes.projects {
        // Adding a missing repository to the placeholder can touch the target itself.
        if owner != target.name {
            audit
                .changed_project(tx, owner, ProjectChange::Meta)
                .await?;
        }
    }
    if changes.created_placeholder {
        let placeholder = ProjectName::try_from("deleted").map_err(SourceServiceError::internal)?;
        audit
            .changed_project(tx, placeholder, ProjectChange::Created)
            .await?;
    }
    audit.changed_packages(tx, changes.packages).await?;

    // Revision owners must still be live. The target gets only a Deleted event.
    audit.project_snapshot(tx, target.id, &target.name).await?;
    PgProjects.soft_delete(tx, target.id).await?;
    emit(
        tx,
        &ProjectChangedV1::new(target.name, ProjectChange::Deleted),
    )
    .await
}

pub(super) async fn delete_package(
    db: &Db,
    project_name: &ProjectName,
    name: &PackageName,
    options: DeleteOptions<'_>,
    renderer: &dyn MetaRenderer,
) -> Result<(), SourceServiceError> {
    let mut tx = db.pool().begin_with(BEGIN).await?;
    let parent = project(&mut tx, project_name).await?;
    let target = local_package(&mut tx, parent.id, name).await?;
    delete_locked_package(&mut tx, project_name, target, options, renderer).await?;
    tx.commit().await?;
    Ok(())
}

async fn delete_locked_package(
    tx: &mut PgTransaction<'_>,
    project_name: &ProjectName,
    target: Package,
    options: DeleteOptions<'_>,
    renderer: &dyn MetaRenderer,
) -> Result<(), SourceServiceError> {
    let referenced = !PgPackages.devel_referrers(tx, target.id).await?.is_empty();
    if options.mode == DeleteMode::Normal && referenced {
        return Err(SourceServiceError::devel_dependency());
    }
    let changes = PgPackages.detach_devel_referrers(tx, target.id).await?;
    let audit = Audit { options, renderer };
    audit.changed_packages(tx, changes).await?;
    audit
        .package_snapshot(tx, target.id, project_name, &target.name)
        .await?;
    PgPackages.soft_delete(tx, target.id).await?;
    emit_package(tx, project_name, &target.name, SourceChange::Deleted).await
}

struct Audit<'a> {
    options: DeleteOptions<'a>,
    renderer: &'a dyn MetaRenderer,
}

impl Audit<'_> {
    async fn changed_project(
        &self,
        tx: &mut PgTransaction<'_>,
        name: ProjectName,
        change: ProjectChange,
    ) -> Result<(), SourceServiceError> {
        let owner = project(tx, &name).await?;
        self.project_snapshot(tx, owner.id, &name).await?;
        emit(tx, &ProjectChangedV1::new(name, change)).await
    }

    async fn changed_packages(
        &self,
        tx: &mut PgTransaction<'_>,
        changes: Vec<PackageRef>,
    ) -> Result<(), SourceServiceError> {
        for owner in changes {
            let parent = project(tx, &owner.project).await?;
            let row = package(tx, parent.id, &owner.package).await?;
            self.package_snapshot(tx, row.id, &owner.project, &owner.package)
                .await?;
            emit_package(tx, &owner.project, &owner.package, SourceChange::Meta).await?;
        }
        Ok(())
    }

    async fn project_snapshot(
        &self,
        tx: &mut PgTransaction<'_>,
        id: i64,
        name: &ProjectName,
    ) -> Result<(), SourceServiceError> {
        let spec = PgProjects.load_meta(tx, id).await?;
        let xml = self
            .renderer
            .project(name, &spec)
            .map_err(SourceServiceError::internal)?;
        append_meta_revision(tx, MetaOwner::Project(id), self.update(&spec, &xml)).await
    }

    async fn package_snapshot(
        &self,
        tx: &mut PgTransaction<'_>,
        id: i64,
        project: &ProjectName,
        name: &PackageName,
    ) -> Result<(), SourceServiceError> {
        let spec = PgPackages.load_meta(tx, id).await?;
        let xml = self
            .renderer
            .package(project, name, &spec)
            .map_err(SourceServiceError::internal)?;
        append_meta_revision(tx, MetaOwner::Package(id), self.update(&spec, &xml)).await
    }

    fn update<'a, T>(&'a self, spec: &'a T, xml: &'a str) -> MetaUpdate<'a, T> {
        MetaUpdate {
            spec,
            xml: xml.as_bytes(),
            user: self.options.user,
            comment: self.options.comment,
            request_id: None,
        }
    }
}
