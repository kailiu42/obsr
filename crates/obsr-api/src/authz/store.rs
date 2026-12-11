use obsr_db::{
    auth::{
        groups::{GroupRepository, PgGroups},
        users::{PgUsers, UserRepository},
    },
    source::{
        packages::{PackageError, PackageRepository, PgPackages},
        projects::{PgProjects, ProjectError, ProjectRepository},
    },
};
use obsr_model::types::{Login, PackageName, ProjectName};
use sqlx::PgPool;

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
    let global_roles = PgUsers
        .global_roles(&mut conn, user.id)
        .await
        .map_err(ApiError::internal)?;
    let groups = PgGroups
        .groups_of(&mut conn, user.id)
        .await
        .map_err(ApiError::internal)?
        .into_iter()
        .map(|group| group.title)
        .collect();
    Ok(Some(SubjectFacts {
        user_id: user.id,
        login: user.login,
        global_roles,
        groups,
        suspended: user.suspended_at.is_some(),
    }))
}

pub(super) async fn project(
    pool: &PgPool,
    name: &ProjectName,
) -> Result<Option<ProjectFacts>, ApiError> {
    let mut conn = pool.acquire().await.map_err(ApiError::internal)?;
    let Some(project) = PgProjects
        .get_by_name(&mut conn, name)
        .await
        .map_err(ApiError::internal)?
    else {
        return Ok(None);
    };
    let meta = match PgProjects.load_meta(&mut conn, project.id).await {
        Ok(meta) => meta.children,
        Err(ProjectError::NotFound) => return Ok(None),
        Err(error) => return Err(ApiError::internal(error)),
    };
    Ok(Some(ProjectFacts {
        id: project.id,
        name: project.name,
        flags: meta.flags,
        people: meta.people,
        groups: meta.groups,
    }))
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
    let meta = match PgPackages.load_meta(&mut conn, package.id).await {
        Ok(meta) => meta.children,
        Err(PackageError::NotFound) => return Ok(None),
        Err(error) => return Err(ApiError::internal(error)),
    };
    Ok(Some(PackageFacts {
        id: package.id,
        name: package.name,
        flags: meta.flags,
        people: meta.people,
        groups: meta.groups,
    }))
}
