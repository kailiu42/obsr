use obsr_db::events::{self, NewEvent};
use obsr_db::pool::Db;
use obsr_db::source::Visibility;
use obsr_db::source::meta_revisions::{
    MetaOwner, MetaRevisionRepository, NewMetaRevision, PgMetaRevisions,
};
use obsr_db::source::packages::{Package, PackageMetaSpec, PackageRepository, PgPackages};
use obsr_db::source::prjconf::{
    NewProjectConfig, PgProjectConfigs, ProjectConfigRepository, ProjectConfigRevision,
};
use obsr_db::source::projects::{PgProjects, Project, ProjectMetaSpec, ProjectRepository};
use obsr_model::events::{
    EventPayload, ProjectChange, ProjectChangedV1, SourceChange, SourceChangedV1,
};
use obsr_model::types::{PackageName, ProjectName, Rev};
use sqlx::{PgConnection, PgTransaction};

use super::{MetaUpdate, SourceServiceError};

/// Renders canonical OBS Package `_meta` XML from normalized metadata.
///
/// # Errors
///
/// Returns an internal source service error if the metadata cannot be serialized.
pub fn render_package_meta(
    project: &ProjectName,
    package: &PackageName,
    spec: &PackageMetaSpec,
) -> Result<String, SourceServiceError> {
    obsr_source::package_meta::render(project, package, spec).map_err(SourceServiceError::internal)
}

pub(super) async fn project(
    conn: &mut PgConnection,
    name: &ProjectName,
) -> Result<Project, SourceServiceError> {
    PgProjects
        .get_by_name(conn, name)
        .await?
        .ok_or_else(|| SourceServiceError::unknown_project(name))
}

pub(super) async fn package(
    conn: &mut PgConnection,
    project_id: i64,
    name: &PackageName,
) -> Result<Package, SourceServiceError> {
    if let Some(package) = PgPackages.get_by_name(conn, project_id, name).await? {
        return Ok(package);
    }
    if !PgProjects
        .load_meta(conn, project_id)
        .await?
        .links
        .is_empty()
    {
        return Err(SourceServiceError::unsupported("following project links"));
    }
    Err(SourceServiceError::unknown_package(name))
}

pub(super) async fn list_projects(
    db: &Db,
    visibility: Visibility,
) -> Result<Vec<Project>, SourceServiceError> {
    let mut conn = db.pool().acquire().await?;
    Ok(PgProjects.list(&mut conn, visibility).await?)
}

pub(super) async fn create_project(
    db: &Db,
    name: &ProjectName,
    update: MetaUpdate<'_, ProjectMetaSpec>,
) -> Result<Project, SourceServiceError> {
    let mut tx = db.pool().begin().await?;
    // Missing service/link targets have no project row to lock yet. Match
    // srcstore and scheduler's name-before-row ordering until publication.
    obsr_db::advisory::xact_lock(&mut tx, "source-project-name", name.as_str()).await?;
    let project = PgProjects.create(&mut tx, name).await?;
    replace_project_meta(&mut tx, project.id, update).await?;
    emit(
        &mut tx,
        &ProjectChangedV1::new(name.clone(), ProjectChange::Created),
    )
    .await?;
    tx.commit().await?;
    Ok(project)
}

pub(super) async fn project_meta(
    db: &Db,
    name: &ProjectName,
) -> Result<ProjectMetaSpec, SourceServiceError> {
    let mut tx = db
        .pool()
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await?;
    let project = project(&mut tx, name).await?;
    let spec = PgProjects.load_meta(&mut tx, project.id).await?;
    tx.commit().await?;
    Ok(spec)
}

pub(super) async fn put_project_meta(
    db: &Db,
    name: &ProjectName,
    update: MetaUpdate<'_, ProjectMetaSpec>,
) -> Result<(), SourceServiceError> {
    let mut tx = db.pool().begin().await?;
    let project = project(&mut tx, name).await?;
    replace_project_meta(&mut tx, project.id, update).await?;
    emit(
        &mut tx,
        &ProjectChangedV1::new(name.clone(), ProjectChange::Meta),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

async fn replace_project_meta(
    tx: &mut PgTransaction<'_>,
    project_id: i64,
    update: MetaUpdate<'_, ProjectMetaSpec>,
) -> Result<(), SourceServiceError> {
    PgProjects.replace_meta(tx, project_id, update.spec).await?;
    append_meta_revision(tx, MetaOwner::Project(project_id), update).await
}

pub(super) async fn project_config(
    db: &Db,
    name: &ProjectName,
    rev: Option<Rev>,
) -> Result<Option<ProjectConfigRevision>, SourceServiceError> {
    let mut conn = db.pool().acquire().await?;
    let project = project(&mut conn, name).await?;
    Ok(PgProjectConfigs.get(&mut conn, project.id, rev).await?)
}

pub(super) async fn put_project_config(
    db: &Db,
    name: &ProjectName,
    config: NewProjectConfig<'_>,
) -> Result<ProjectConfigRevision, SourceServiceError> {
    let mut tx = db.pool().begin().await?;
    let project = project(&mut tx, name).await?;
    let revision = PgProjectConfigs.commit(&mut tx, project.id, config).await?;
    emit(
        &mut tx,
        &ProjectChangedV1::new(name.clone(), ProjectChange::Config),
    )
    .await?;
    tx.commit().await?;
    Ok(revision)
}

pub(super) async fn delete_project(db: &Db, name: &ProjectName) -> Result<(), SourceServiceError> {
    let mut tx = db.pool().begin().await?;
    let project = project(&mut tx, name).await?;
    PgProjects.soft_delete(&mut tx, project.id).await?;
    emit(
        &mut tx,
        &ProjectChangedV1::new(name.clone(), ProjectChange::Deleted),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

pub(super) async fn delete_project_if_empty(
    db: &Db,
    project_id: i64,
    name: &ProjectName,
) -> Result<(), SourceServiceError> {
    let mut tx = db
        .pool()
        .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
        .await?;
    let target = PgProjects.lock(&mut tx, project_id).await?;
    if target.name != *name {
        return Err(SourceServiceError::unknown_project(name));
    }
    delete_locked_empty_project(&mut tx, target).await?;
    tx.commit().await?;
    Ok(())
}

pub(super) async fn delete_locked_empty_project(
    tx: &mut PgTransaction<'_>,
    target: Project,
) -> Result<(), SourceServiceError> {
    PgProjects.soft_delete_if_empty(tx, target.id).await?;
    emit(
        tx,
        &ProjectChangedV1::new(target.name, ProjectChange::Deleted),
    )
    .await
}

pub(super) async fn undelete_project(
    db: &Db,
    name: &ProjectName,
) -> Result<(), SourceServiceError> {
    let mut tx = db.pool().begin().await?;
    obsr_db::advisory::xact_lock(&mut tx, "source-project-name", name.as_str()).await?;
    let archived = PgProjects
        .list(&mut tx, Visibility::IncludeDeleted)
        .await?
        .into_iter()
        .filter(|row| row.name == *name && row.deleted_at.is_some())
        .max_by_key(|row| (row.deleted_at, row.id))
        .ok_or_else(|| SourceServiceError::unknown_project(name))?;
    PgProjects.undelete(&mut tx, archived.id).await?;
    emit(
        &mut tx,
        &ProjectChangedV1::new(name.clone(), ProjectChange::Created),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

pub(super) async fn list_packages(
    db: &Db,
    project_name: &ProjectName,
    visibility: Visibility,
) -> Result<Vec<Package>, SourceServiceError> {
    let mut conn = db.pool().acquire().await?;
    let project = project(&mut conn, project_name).await?;
    Ok(PgPackages.list(&mut conn, project.id, visibility).await?)
}

pub(super) async fn create_package(
    db: &Db,
    project_name: &ProjectName,
    name: &PackageName,
    update: MetaUpdate<'_, PackageMetaSpec>,
) -> Result<Package, SourceServiceError> {
    let mut tx = db.pool().begin().await?;
    let project = project(&mut tx, project_name).await?;
    let package = PgPackages.create(&mut tx, project.id, name).await?;
    replace_package_meta(&mut tx, package.id, update).await?;
    emit_package(&mut tx, project_name, name, SourceChange::Meta).await?;
    tx.commit().await?;
    Ok(package)
}

pub(super) async fn package_meta(
    db: &Db,
    project_name: &ProjectName,
    name: &PackageName,
) -> Result<PackageMetaSpec, SourceServiceError> {
    let mut tx = db
        .pool()
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await?;
    let project = project(&mut tx, project_name).await?;
    let package = package(&mut tx, project.id, name).await?;
    let spec = PgPackages.load_meta(&mut tx, package.id).await?;
    tx.commit().await?;
    Ok(spec)
}

pub(super) async fn put_package_meta(
    db: &Db,
    project_name: &ProjectName,
    name: &PackageName,
    update: MetaUpdate<'_, PackageMetaSpec>,
) -> Result<(), SourceServiceError> {
    let mut tx = db.pool().begin().await?;
    let project = project(&mut tx, project_name).await?;
    let package = package(&mut tx, project.id, name).await?;
    replace_package_meta(&mut tx, package.id, update).await?;
    emit_package(&mut tx, project_name, name, SourceChange::Meta).await?;
    tx.commit().await?;
    Ok(())
}

async fn replace_package_meta(
    tx: &mut PgTransaction<'_>,
    package_id: i64,
    update: MetaUpdate<'_, PackageMetaSpec>,
) -> Result<(), SourceServiceError> {
    PgPackages.replace_meta(tx, package_id, update.spec).await?;
    append_meta_revision(tx, MetaOwner::Package(package_id), update).await
}

pub(super) async fn append_meta_revision<T>(
    tx: &mut PgTransaction<'_>,
    owner: MetaOwner,
    update: MetaUpdate<'_, T>,
) -> Result<(), SourceServiceError> {
    PgMetaRevisions
        .commit(
            tx,
            owner,
            NewMetaRevision {
                meta: update.xml,
                user_login: update.user,
                comment: update.comment,
                request_id: update.request_id,
            },
        )
        .await?;
    Ok(())
}

pub(super) async fn delete_package(
    db: &Db,
    project_name: &ProjectName,
    name: &PackageName,
) -> Result<(), SourceServiceError> {
    let mut tx = db.pool().begin().await?;
    let project = project(&mut tx, project_name).await?;
    let package = package(&mut tx, project.id, name).await?;
    PgPackages.soft_delete(&mut tx, package.id).await?;
    emit_package(&mut tx, project_name, name, SourceChange::Deleted).await?;
    tx.commit().await?;
    Ok(())
}

pub(super) async fn undelete_package(
    db: &Db,
    project_name: &ProjectName,
    name: &PackageName,
) -> Result<(), SourceServiceError> {
    let mut tx = db.pool().begin().await?;
    let project = project(&mut tx, project_name).await?;
    let archived = PgPackages
        .list(&mut tx, project.id, Visibility::IncludeDeleted)
        .await?
        .into_iter()
        .filter(|row| row.name == *name && row.deleted_at.is_some())
        .max_by_key(|row| (row.deleted_at, row.id))
        .ok_or_else(|| SourceServiceError::unknown_package(name))?;
    PgPackages.undelete(&mut tx, archived.id).await?;
    emit_package(&mut tx, project_name, name, SourceChange::Meta).await?;
    tx.commit().await?;
    Ok(())
}

pub(super) async fn emit_package(
    conn: &mut PgConnection,
    project: &ProjectName,
    package: &PackageName,
    change: SourceChange,
) -> Result<(), SourceServiceError> {
    emit(
        conn,
        &SourceChangedV1::new(project.clone(), package.clone(), change),
    )
    .await
}

pub(super) async fn emit<T: EventPayload>(
    conn: &mut PgConnection,
    event: &T,
) -> Result<(), SourceServiceError> {
    let payload = serde_json::to_value(event).map_err(SourceServiceError::internal)?;
    let version = i16::try_from(T::VERSION).map_err(SourceServiceError::internal)?;
    events::append(
        conn,
        &NewEvent {
            kind: T::TYPE,
            version,
            payload: &payload,
        },
    )
    .await?;
    Ok(())
}
