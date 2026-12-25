//! Structured project, package, and repository writes.

use axum::{
    Extension, Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
};
use obsr_backend::source::render_package_meta;
use obsr_db::source::{
    meta::{RepositoryPathKind, RepositoryPathSpec, RepositorySpec},
    packages::{PackageFields, PackageMetaSpec},
    projects::{ProjectFields, ProjectMetaSpec},
};
use obsr_model::types::{Arch, PackageName, ProjectName, Prp, RepoName};
use serde::Deserialize;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::{
    app::AppState,
    auth::Principal,
    source::meta::{self, Edit, Precondition, render},
    ui::{UiError, problem::Problem},
};

use super::{
    meta::required_if_match,
    sources::{self, PackageDetail, ProjectDetail},
};

pub(crate) fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(create_project))
        .routes(routes!(put_project_repositories))
        .routes(routes!(create_package))
}

#[derive(Debug, Deserialize, ToSchema)]
struct CreateProject {
    #[schema(value_type = String)]
    name: ProjectName,
    title: String,
    description: String,
    url: Option<String>,
    repositories: Vec<RepositoryInput>,
}

#[derive(Debug, Deserialize, ToSchema)]
struct CreatePackage {
    #[schema(value_type = String)]
    name: PackageName,
    title: String,
    description: String,
    url: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
struct ReplaceRepositories {
    repositories: Vec<RepositoryInput>,
}

#[derive(Debug, Deserialize, ToSchema)]
struct RepositoryInput {
    #[schema(value_type = String)]
    name: RepoName,
    #[schema(value_type = Vec<String>)]
    archs: Vec<Arch>,
    paths: Vec<RepositoryPathInput>,
}

#[derive(Debug, Deserialize, ToSchema)]
struct RepositoryPathInput {
    #[schema(value_type = String)]
    project: ProjectName,
    #[schema(value_type = String)]
    repository: RepoName,
}

impl From<RepositoryInput> for RepositorySpec {
    fn from(repo: RepositoryInput) -> Self {
        Self {
            name: repo.name,
            rebuild: None,
            block: None,
            linked_build: None,
            paths: repo
                .paths
                .into_iter()
                .map(|path| RepositoryPathSpec {
                    kind: RepositoryPathKind::Path,
                    target: Prp::new(path.project, path.repository),
                })
                .collect(),
            architectures: repo.archs,
        }
    }
}

/// Create a project with its initial build repositories.
#[utoipa::path(
    post, path = "/ui-api/v1/projects", operation_id = "createProject",
    security(("sessionCookie" = [])),
    params(("X-CSRF-Token" = String, Header)),
    request_body = CreateProject,
    responses(
        (status = 201, description = "Project created", body = ProjectDetail),
        (status = 400, description = "Invalid project metadata", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 403, description = "Project creation is not permitted", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 409, description = "The project already exists", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn create_project(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Json(CreateProject {
        name,
        title,
        description,
        url,
        repositories,
    }): Json<CreateProject>,
) -> Result<(StatusCode, Json<ProjectDetail>), UiError> {
    let mut spec = ProjectMetaSpec {
        fields: ProjectFields {
            title,
            description,
            url,
            ..Default::default()
        },
        ..Default::default()
    };
    spec.children.repositories = repositories.into_iter().map(Into::into).collect();
    let body = render::project(&name, &spec)?;
    meta::write_project_meta(
        &state,
        &principal,
        &name,
        Edit {
            body: body.as_bytes(),
            comment: None,
            precondition: Precondition::CreateOnly,
        },
    )
    .await?;
    let detail = sources::project(State(state), Extension(principal), Path(name)).await?;
    Ok((StatusCode::CREATED, detail))
}

/// Replace repository names, architecture lists, and dependency paths.
#[utoipa::path(
    put, path = "/ui-api/v1/projects/{project}/repositories", operation_id = "putProjectRepositories",
    security(("sessionCookie" = [])),
    params(
        ("project" = String, Path),
        ("If-Match" = String, Header, description = "The strong ETag from the last project metadata read"),
        ("X-CSRF-Token" = String, Header)
    ),
    request_body = ReplaceRepositories,
    responses(
        (status = 200, body = ProjectDetail),
        (status = 400, description = "Invalid repository metadata", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 403, description = "Project modification is not permitted", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 412, description = "Stale ETag", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 428, description = "Missing If-Match", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn put_project_repositories(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(project): Path<ProjectName>,
    headers: HeaderMap,
    Json(request): Json<ReplaceRepositories>,
) -> Result<Json<ProjectDetail>, UiError> {
    let expected = required_if_match(&headers)?;
    let repositories = request.repositories.into_iter().map(Into::into).collect();
    meta::replace_project_repositories(&state, &principal, &project, expected, repositories)
        .await?;
    sources::project(State(state), Extension(principal), Path(project)).await
}

/// Create a package in an existing project.
#[utoipa::path(
    post, path = "/ui-api/v1/projects/{project}/packages", operation_id = "createPackage",
    security(("sessionCookie" = [])),
    params(("project" = String, Path), ("X-CSRF-Token" = String, Header)),
    request_body = CreatePackage,
    responses(
        (status = 201, description = "Package created", body = PackageDetail),
        (status = 400, description = "Invalid package metadata", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 403, description = "Package creation is not permitted, including in SCM-managed projects", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 409, description = "The package already exists", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn create_package(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(project): Path<ProjectName>,
    Json(CreatePackage {
        name,
        title,
        description,
        url,
    }): Json<CreatePackage>,
) -> Result<(StatusCode, Json<PackageDetail>), UiError> {
    let spec = PackageMetaSpec {
        fields: PackageFields {
            title,
            description,
            url,
            ..Default::default()
        },
        ..Default::default()
    };
    let body = render_package_meta(&project, &name, &spec).map_err(crate::error::ApiError::from)?;
    meta::write_package_meta(
        &state,
        &principal,
        &project,
        &name,
        Edit {
            body: body.as_bytes(),
            comment: None,
            precondition: Precondition::CreateOnly,
        },
    )
    .await?;
    let detail = sources::package(
        State(state),
        Extension(principal),
        Path((project, name)),
        None,
    )
    .await?;
    Ok((StatusCode::CREATED, detail))
}
