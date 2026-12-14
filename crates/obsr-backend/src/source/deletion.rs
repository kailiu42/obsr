use obsr_db::pool::Db;
use obsr_db::source::meta_revisions::MetaOwner;
use obsr_db::source::packages::{PackageMetaSpec, PackageRepository, PgPackages};
use obsr_db::source::projects::{PgProjects, ProjectMetaSpec, ProjectRepository};
use obsr_db::source::references::PackageRef;
use obsr_model::events::{ProjectChange, ProjectChangedV1, SourceChange};
use obsr_model::types::{Login, PackageName, ProjectName};
use sqlx::PgTransaction;

use super::metadata::{append_meta_revision, emit, emit_package, package, project};
use super::{MetaUpdate, SourceServiceError};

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

const BEGIN: &str = "BEGIN ISOLATION LEVEL READ COMMITTED";

pub(super) async fn delete_project(
    db: &Db,
    name: &ProjectName,
    options: DeleteOptions<'_>,
    renderer: &dyn MetaRenderer,
) -> Result<(), SourceServiceError> {
    let mut tx = db.pool().begin_with(BEGIN).await?;
    let target = project(&mut tx, name).await?;
    let refs = PgProjects.deletion_referrers(&mut tx, target.id).await?;
    if !refs.devel_packages.is_empty() {
        return Err(SourceServiceError::devel_dependency());
    }
    if options.mode == DeleteMode::Normal && !refs.repository_paths.is_empty() {
        return Err(SourceServiceError::repo_dependency());
    }
    drop(refs);

    // Links and archived owners require cleanup even when no live dependency blocks deletion.
    let changes = PgProjects.detach_referrers(&mut tx, target.id).await?;
    let audit = Audit { options, renderer };
    for owner in changes.projects {
        // Adding a missing repository to the placeholder can touch the target itself.
        if owner != *name {
            audit
                .changed_project(&mut tx, owner, ProjectChange::Meta)
                .await?;
        }
    }
    if changes.created_placeholder {
        let placeholder = ProjectName::try_from("deleted").map_err(SourceServiceError::internal)?;
        audit
            .changed_project(&mut tx, placeholder, ProjectChange::Created)
            .await?;
    }
    audit.changed_packages(&mut tx, changes.packages).await?;

    // Revision owners must still be live. The target gets only a Deleted event.
    audit.project_snapshot(&mut tx, target.id, name).await?;
    PgProjects.soft_delete(&mut tx, target.id).await?;
    emit(
        &mut tx,
        &ProjectChangedV1::new(target.name, ProjectChange::Deleted),
    )
    .await?;
    tx.commit().await?;
    Ok(())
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
    // Deletion only addresses local packages, never inherited ones from project links.
    let target = PgPackages
        .get_by_name(&mut tx, parent.id, name)
        .await?
        .ok_or_else(|| SourceServiceError::unknown_package(name))?;
    let referenced = !PgPackages
        .devel_referrers(&mut tx, target.id)
        .await?
        .is_empty();
    if options.mode == DeleteMode::Normal && referenced {
        return Err(SourceServiceError::devel_dependency());
    }
    let changes = PgPackages
        .detach_devel_referrers(&mut tx, target.id)
        .await?;
    let audit = Audit { options, renderer };
    audit.changed_packages(&mut tx, changes).await?;
    audit
        .package_snapshot(&mut tx, target.id, project_name, name)
        .await?;
    PgPackages.soft_delete(&mut tx, target.id).await?;
    emit_package(&mut tx, project_name, name, SourceChange::Deleted).await?;
    tx.commit().await?;
    Ok(())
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
