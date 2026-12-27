//! Package-scoped build commands for browser sessions.

use std::fmt;

use axum::{
    Extension, Json,
    extract::{Path, State},
    http::StatusCode,
};
use obsr_backend::BuildControlAction;
use obsr_model::types::{Arch, MultibuildName, ProjectName, RepoName};
use serde::{Deserialize, Deserializer, de};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use super::rebuild::{RebuildRequest, prepare_selection};
use crate::{
    app::AppState,
    auth::Principal,
    build::control::commands,
    error::ApiError,
    ui::{UiError, events, problem::Problem},
};

pub(crate) fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(abort_package_build))
        .routes(routes!(restart_package_build))
        .routes(routes!(wipe_package_binaries))
}

/// Target filters for one package or flavor. Use `{}` to select all its targets.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct PackageBuildControlRequest {
    /// Limit the command to this configured repository.
    #[schema(value_type = Option<String>)]
    repository: Option<RepoName>,
    /// Limit the command to this configured architecture.
    #[schema(value_type = Option<String>)]
    arch: Option<Arch>,
}

#[derive(Deserialize)]
struct RequestBody(#[serde(deserialize_with = "deserialize_filters")] PackageBuildControlRequest);

fn deserialize_filters<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<PackageBuildControlRequest, D::Error> {
    struct FiltersVisitor;

    impl<'de> de::Visitor<'de> for FiltersVisitor {
        type Value = PackageBuildControlRequest;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a JSON object with build target filters")
        }

        fn visit_map<M: de::MapAccess<'de>>(self, map: M) -> Result<Self::Value, M::Error> {
            PackageBuildControlRequest::deserialize(de::value::MapAccessDeserializer::new(map))
        }
    }

    // Do not accept a positional array of filters as the object form.
    deserializer.deserialize_map(FiltersVisitor)
}

/// Cancel the selected package's running attempts or the Yocto job containing the selected unit.
#[utoipa::path(
    post, path = "/ui-api/v1/projects/{project}/packages/{package}/abortbuild",
    operation_id = "abortPackageBuild",
    security(("sessionCookie" = [])),
    params(("project" = String, Path), ("package" = String, Path, description = "Exact package or multibuild flavor"), ("X-CSRF-Token" = String, Header)),
    request_body = PackageBuildControlRequest,
    responses(
        (status = 202, description = "Cancellation accepted; it may not have completed. No matching attempt is a successful no-op. For Yocto, cancellation applies to the entire job containing the selected unit."),
        (status = 400, description = "Invalid request or unknown architecture", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 401, description = "Session required", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 403, description = "Build command or CSRF authorization failed", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 404, description = "Unknown project, repository or package", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 503, description = "Build service unavailable", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn abort_package_build(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path((project, package)): Path<(ProjectName, MultibuildName)>,
    Json(RequestBody(request)): Json<RequestBody>,
) -> Result<StatusCode, UiError> {
    apply(
        &state,
        &principal,
        project,
        package,
        request,
        BuildControlAction::Abort,
    )
    .await
}

/// Discard active builds so the scheduler can dispatch replacements.
#[utoipa::path(
    post, path = "/ui-api/v1/projects/{project}/packages/{package}/restartbuild",
    operation_id = "restartPackageBuild",
    security(("sessionCookie" = [])),
    params(("project" = String, Path), ("package" = String, Path, description = "Exact package or multibuild flavor"), ("X-CSRF-Token" = String, Header)),
    request_body = PackageBuildControlRequest,
    responses(
        (status = 202, description = "Restart accepted; it may not have completed. No active attempt is a successful no-op."),
        (status = 400, description = "Invalid request or unknown architecture", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 401, description = "Session required", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 403, description = "Build command or CSRF authorization failed", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 404, description = "Unknown project, repository or package", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 503, description = "Build service unavailable", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn restart_package_build(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path((project, package)): Path<(ProjectName, MultibuildName)>,
    Json(RequestBody(request)): Json<RequestBody>,
) -> Result<StatusCode, UiError> {
    apply(
        &state,
        &principal,
        project,
        package,
        request,
        BuildControlAction::Restart,
    )
    .await
}

/// Remove the selected binaries without cancelling builds.
#[utoipa::path(
    post, path = "/ui-api/v1/projects/{project}/packages/{package}/wipebinaries",
    operation_id = "wipePackageBinaries",
    security(("sessionCookie" = [])),
    params(("project" = String, Path), ("package" = String, Path, description = "Exact package or multibuild flavor"), ("X-CSRF-Token" = String, Header)),
    request_body = PackageBuildControlRequest,
    responses(
        (status = 202, description = "Binary wipe accepted; build jobs are not cancelled."),
        (status = 400, description = "Invalid request or unknown architecture", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 401, description = "Session required", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 403, description = "Build command or CSRF authorization failed", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 404, description = "Unknown project, repository or package", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 503, description = "Build service unavailable; some targets may already have been wiped", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn wipe_package_binaries(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path((project, package)): Path<(ProjectName, MultibuildName)>,
    Json(RequestBody(request)): Json<RequestBody>,
) -> Result<StatusCode, UiError> {
    apply(
        &state,
        &principal,
        project,
        package,
        request,
        BuildControlAction::Wipe,
    )
    .await
}

async fn apply(
    state: &AppState,
    principal: &Principal,
    project: ProjectName,
    package: MultibuildName,
    request: PackageBuildControlRequest,
    action: BuildControlAction,
) -> Result<StatusCode, UiError> {
    let subject = state.authz.subject(principal).await?;
    let selection = RebuildRequest::single_package(package, request.repository, request.arch);
    let (_, query, composition) =
        prepare_selection(state, &subject, project, selection, action).await?;
    let control = commands(state)?;
    match action {
        BuildControlAction::Abort if composition => control.abort(&query).await,
        BuildControlAction::Abort => control.abort_running(&query).await,
        BuildControlAction::Restart => control.restart(&query).await,
        BuildControlAction::Wipe => control.wipe(&query).await,
        _ => unreachable!("not a package build command"),
    }
    .map_err(ApiError::from)?;
    events::results_changed(state, query.project.as_str()).await;
    Ok(StatusCode::ACCEPTED)
}
