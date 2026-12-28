//! Browser rebuild requests and the repository editor's architecture catalog.

use std::slice;

use axum::{
    Extension, Json,
    extract::{Path, State},
    http::StatusCode,
};
use obsr_backend::{BuildControlAction, BuildControlQuery};
use obsr_model::types::{Arch, MultibuildName, ProjectName, RepoName};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::{
    app::AppState,
    architecture_readiness::scheduler_arches,
    auth::Principal,
    authz::{Denial, LockMode, Subject},
    build::{access::authorize_package_commands, control::commands},
    error::ApiError,
    routes::{
        architecture_catalog,
        build::command::{check_packages, validate_control_packages},
    },
    ui::{UiError, events, problem::Problem},
};

pub(crate) fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(rebuild_packages))
        .routes(routes!(list_architectures))
}

/// Filters for a rebuild within a single project.
#[derive(Debug, Deserialize, ToSchema)]
pub(crate) struct RebuildRequest {
    /// Package names or flavors. Omit or leave empty to rebuild the whole selection.
    #[serde(default)]
    #[schema(value_type = Vec<String>)]
    packages: Vec<MultibuildName>,
    /// Limit the rebuild to this configured repository.
    #[schema(value_type = Option<String>)]
    repository: Option<RepoName>,
    /// Limit the rebuild to this configured architecture.
    #[schema(value_type = Option<String>)]
    arch: Option<Arch>,
}

impl RebuildRequest {
    pub(super) fn single_package(
        package: MultibuildName,
        repository: Option<RepoName>,
        arch: Option<Arch>,
    ) -> Self {
        Self {
            packages: vec![package],
            repository,
            arch,
        }
    }
}

/// A catalog entry and its current scheduler availability.
#[derive(Debug, Serialize, ToSchema)]
struct Architecture {
    name: String,
    available: bool,
}

/// Schedule a rebuild and notify project result subscribers.
#[utoipa::path(
    post, path = "/ui-api/v1/projects/{project}/rebuild", operation_id = "rebuildPackages",
    security(("sessionCookie" = [])),
    params(("project" = String, Path), ("X-CSRF-Token" = String, Header)),
    request_body = RebuildRequest,
    responses(
        (status = 202, description = "Rebuild accepted"),
        (status = 400, description = "Invalid request or unknown architecture", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 401, description = "Session required", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 403, description = "Rebuild or CSRF authorization failed", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 404, description = "Unknown project, repository or package", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 503, description = "Build service unavailable", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn rebuild_packages(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(project): Path<ProjectName>,
    Json(request): Json<RebuildRequest>,
) -> Result<StatusCode, UiError> {
    let subject = state.authz.subject(&principal).await?;
    let (_, selection) = prepare_rebuild(&state, &subject, project, request).await?;
    commands(&state)?
        .rebuild(&selection)
        .await
        .map_err(ApiError::from)?;
    events::results_changed(&state, selection.project.as_str()).await;
    Ok(StatusCode::ACCEPTED)
}

pub(crate) async fn prepare_rebuild(
    state: &AppState,
    subject: &Subject,
    project: ProjectName,
    request: RebuildRequest,
) -> Result<(i64, BuildControlQuery), ApiError> {
    let (project_id, selection, _) = prepare_selection(
        state,
        subject,
        project,
        request,
        BuildControlAction::Rebuild,
    )
    .await?;
    Ok((project_id, selection))
}

pub(super) async fn prepare_selection(
    state: &AppState,
    subject: &Subject,
    project: ProjectName,
    request: RebuildRequest,
    action: BuildControlAction,
) -> Result<(i64, BuildControlQuery, bool), ApiError> {
    let scope = state.authz.project(subject, &project).await?;
    let project_id = match scope.modify(LockMode::Enforce) {
        Ok(authorized) => authorized.target().id,
        Err(Denial::Forbidden) if !request.packages.is_empty() => {
            authorize_package_commands(state, subject, &project, &request.packages)
                .await
                .map_err(|error| ApiError::from(error.denial))?;
            scope.id()
        }
        Err(denial) => return Err(denial.into()),
    };

    if request.repository.is_some() || request.arch.is_some() {
        validate_target(state, &project, &request).await?;
    }
    let composition = if matches!(
        action,
        BuildControlAction::Rebuild | BuildControlAction::Abort
    ) {
        validate_control_packages(
            state,
            subject,
            project_id,
            &project,
            request.repository.as_slice(),
            request.arch.as_slice(),
            &request.packages,
        )
        .await?
    } else {
        check_packages(state, project_id, &request.packages).await?;
        false
    };

    let mut selection = BuildControlQuery::new(project);
    selection.packages = request.packages;
    selection.repository = request.repository;
    selection.arch = request.arch;
    Ok((project_id, selection, composition))
}

async fn validate_target(
    state: &AppState,
    project: &ProjectName,
    request: &RebuildRequest,
) -> Result<(), ApiError> {
    let meta = state.sources.project_meta(project).await?;
    let configured = &meta.children.repositories;
    let repositories = match &request.repository {
        Some(repository) => slice::from_ref(
            configured
                .iter()
                .find(|entry| &entry.name == repository)
                .ok_or_else(|| {
                    ApiError::new(
                        StatusCode::NOT_FOUND,
                        "unknown_repository",
                        format!("unknown repository '{repository}'"),
                    )
                })?,
        ),
        None => configured.as_slice(),
    };
    if let Some(arch) = &request.arch
        && !repositories
            .iter()
            .any(|repository| repository.architectures.contains(arch))
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "unknown_arch",
            format!("architecture '{arch}' is not configured for this selection"),
        ));
    }
    Ok(())
}

/// List the instance's architecture catalog for repository configuration.
#[utoipa::path(
    get, path = "/ui-api/v1/architectures", operation_id = "listArchitectures",
    security(("sessionCookie" = [])),
    responses((status = 200, body = [Architecture]))
)]
async fn list_architectures(
    State(state): State<AppState>,
) -> Result<Json<Vec<Architecture>>, UiError> {
    let architectures = architecture_catalog(&state).await?;
    let schedulers = scheduler_arches(&state).await;
    Ok(Json(
        architectures
            .into_iter()
            .map(|entry| Architecture {
                available: schedulers.binary_search(&entry.name).is_ok(),
                name: entry.name.into(),
            })
            .collect(),
    ))
}
