//! Browser rebuild requests and the repository editor's architecture catalog.

use std::{collections::HashSet, slice};

use axum::{
    Extension, Json,
    extract::{Path, State},
    http::StatusCode,
};
use obsr_backend::BuildControlQuery;
use obsr_model::types::{Arch, MultibuildName, ProjectName, RepoName};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::{
    app::AppState,
    auth::Principal,
    authz::{Denial, LockMode, Subject},
    build::access::source_package,
    error::ApiError,
    routes::{architecture_catalog, build::rebuild_selection},
    ui::{UiError, events, problem::Problem},
};

pub(crate) fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(rebuild_packages))
        .routes(routes!(list_architectures))
}

/// Filters for a rebuild within a single project.
#[derive(Debug, Deserialize, ToSchema)]
struct RebuildRequest {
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
    let scope = state.authz.project(&subject, &project).await?;
    let project_id = match scope.modify(LockMode::Enforce) {
        Ok(authorized) => authorized.target().id,
        Err(Denial::Forbidden) if !request.packages.is_empty() => {
            authorize_packages(&state, &subject, &project, &request.packages).await?;
            scope.id()
        }
        Err(denial) => return Err(denial.into()),
    };

    if request.repository.is_some() || request.arch.is_some() {
        validate_target(&state, &project, &request).await?;
    }

    let mut selection = BuildControlQuery::new(project);
    selection.packages = request.packages;
    selection.repository = request.repository;
    selection.arch = request.arch;
    rebuild_selection(&state, project_id, &selection).await?;
    events::results_changed(&state, selection.project.as_str()).await;
    Ok(StatusCode::ACCEPTED)
}

async fn authorize_packages(
    state: &AppState,
    subject: &Subject,
    project: &ProjectName,
    packages: &[MultibuildName],
) -> Result<(), ApiError> {
    let mut checked = HashSet::new();
    for package in packages {
        let source = source_package(package)?;
        if checked.contains(&source) {
            continue;
        }
        let authorization = match state.authz.package(subject, project, &source).await {
            Ok(scope) => scope.modify(LockMode::Enforce),
            Err(denial) => Err(denial),
        };
        let _authorized = authorization.map_err(|denial| match denial {
            // A package that cannot be modified must not reveal whether it exists.
            Denial::UnknownPackage { .. } | Denial::Locked => Denial::Forbidden,
            other => other,
        })?;
        checked.insert(source);
    }
    Ok(())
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
    Ok(Json(
        architectures
            .into_iter()
            .map(|entry| Architecture {
                name: entry.name.into(),
                available: entry.available,
            })
            .collect(),
    ))
}
