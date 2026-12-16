use obsr_db::{
    auth::{
        groups::{GroupRepository, PgGroups},
        users::{PgUsers, User, UserRepository},
    },
    source::{
        meta::ProjectMetaChildren,
        packages::{Package, PackageError, PackageRepository, PgPackages},
        projects::{PgProjects, Project, ProjectError, ProjectRepository},
    },
};
use obsr_model::types::{Login, PackageName, ProjectName};
use sqlx::{PgConnection, PgPool, PgTransaction};

use super::facts::{PackageFacts, ProjectFacts, SubjectFacts};
use crate::error::ApiError;

pub(super) async fn subject(
    pool: &PgPool,
    login: &Login,
) -> Result<Option<SubjectFacts>, ApiError> {
    let mut conn = pool.acquire().await.map_err(ApiError::internal)?;
    let Some(user) = PgUsers
        .get_by_login(&mut conn, login)
        .await
        .map_err(ApiError::internal)?
    else {
        return Ok(None);
    };
    subject_facts(&mut conn, user).await.map(Some)
}

pub(super) async fn subject_by_id(
    conn: &mut PgConnection,
    id: i64,
) -> Result<Option<SubjectFacts>, ApiError> {
    let Some(user) = PgUsers
        .get_by_id(conn, id)
        .await
        .map_err(ApiError::internal)?
    else {
        return Ok(None);
    };
    subject_facts(conn, user).await.map(Some)
}

async fn subject_facts(conn: &mut PgConnection, user: User) -> Result<SubjectFacts, ApiError> {
    let global_roles = PgUsers
        .global_roles(conn, user.id)
        .await
        .map_err(ApiError::internal)?;
    let groups = PgGroups
        .groups_of(conn, user.id)
        .await
        .map_err(ApiError::internal)?
        .into_iter()
        .map(|group| group.title)
        .collect();
    Ok(SubjectFacts {
        user_id: user.id,
        login: user.login,
        global_roles,
        groups,
        suspended: user.suspended_at.is_some(),
    })
}

pub(super) async fn project(
    pool: &PgPool,
    name: &ProjectName,
) -> Result<Option<ProjectFacts>, ApiError> {
    let mut conn = pool.acquire().await.map_err(ApiError::internal)?;
    project_on_connection(&mut conn, name).await
}

pub(super) async fn project_on_connection(
    conn: &mut PgConnection,
    name: &ProjectName,
) -> Result<Option<ProjectFacts>, ApiError> {
    let Some(project) = PgProjects
        .get_by_name(conn, name)
        .await
        .map_err(ApiError::internal)?
    else {
        return Ok(None);
    };
    load_project(conn, project).await
}

pub(super) async fn locked_ancestor(
    tx: &mut PgTransaction<'_>,
    name: &ProjectName,
) -> Result<Option<ProjectFacts>, ApiError> {
    let Some(project) = PgProjects
        .get_by_name(tx, name)
        .await
        .map_err(ApiError::internal)?
    else {
        return Ok(None);
    };
    let project = match PgProjects.lock(tx, project.id).await {
        Ok(project) => project,
        Err(ProjectError::NotFound) => return Ok(None),
        Err(error) => return Err(ApiError::internal(error)),
    };
    load_project(tx, project).await
}

async fn load_project(
    conn: &mut PgConnection,
    project: Project,
) -> Result<Option<ProjectFacts>, ApiError> {
    let meta = match PgProjects.load_meta(conn, project.id).await {
        Ok(meta) => meta.children,
        Err(ProjectError::NotFound) => return Ok(None),
        Err(error) => return Err(ApiError::internal(error)),
    };
    Ok(Some(project_facts(project, meta)))
}

pub(super) fn project_facts(project: Project, meta: ProjectMetaChildren) -> ProjectFacts {
    ProjectFacts {
        id: project.id,
        name: project.name,
        flags: meta.flags,
        people: meta.people,
        groups: meta.groups,
    }
}

pub(super) async fn package(
    pool: &PgPool,
    project_id: i64,
    name: &PackageName,
) -> Result<Option<PackageFacts>, ApiError> {
    let mut conn = pool.acquire().await.map_err(ApiError::internal)?;
    let Some(package) = PgPackages
        .get_by_name(&mut conn, project_id, name)
        .await
        .map_err(ApiError::internal)?
    else {
        return Ok(None);
    };
    match load_package(&mut conn, package).await {
        Ok(facts) => Ok(Some(facts)),
        Err(PackageError::NotFound) => Ok(None),
        Err(error) => Err(ApiError::internal(error)),
    }
}

pub(super) async fn load_package(
    conn: &mut PgConnection,
    package: Package,
) -> Result<PackageFacts, PackageError> {
    let meta = PgPackages.load_meta(conn, package.id).await?.children;
    Ok(PackageFacts {
        id: package.id,
        name: package.name,
        flags: meta.flags,
        people: meta.people,
        groups: meta.groups,
    })
}
