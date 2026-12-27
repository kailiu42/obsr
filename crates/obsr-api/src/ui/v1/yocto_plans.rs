//! Browser planning, dependency and attribution endpoints.

use axum::{
    Extension, Json,
    extract::{Path, Query, State, rejection::QueryRejection},
    http::StatusCode,
};
use obsr_model::types::{Arch, MultibuildName, PackageName, ProjectName, RepoName};
use serde::Deserialize;
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::{
    app::AppState,
    auth::Principal,
    source::{
        invalid,
        yocto_plan::{
            self, CompositionPage, CompositionQuery, Graph, GraphQuery, PlanDetail, PlanScope,
            RequestedPlan, SigDiff, TargetPlan, UnitDetail, UnitPage, UnitQuery,
        },
    },
    ui::{UiError, problem::Problem},
};

const PLANS: &str = "/ui-api/v1/projects/{project}/yocto/plans";
const PLAN: &str = "/ui-api/v1/projects/{project}/yocto/plans/{repo}/{arch}";
const UNITS: &str = "/ui-api/v1/projects/{project}/yocto/plans/{repo}/{arch}/units";
const UNIT: &str = "/ui-api/v1/projects/{project}/yocto/plans/{repo}/{arch}/units/{unit}";
const GRAPH: &str = "/ui-api/v1/projects/{project}/yocto/plans/{repo}/{arch}/units/{unit}/graph";
const SIGDIFF: &str =
    "/ui-api/v1/projects/{project}/yocto/plans/{repo}/{arch}/units/{unit}/sigdiff/{task}";
const COMPOSITIONS: &str = "/ui-api/v1/projects/{layer}/packages/{package}/yocto/compositions";

pub(in crate::ui) fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_plans, request_plans))
        .routes(routes!(get_plan))
        .routes(routes!(list_units))
        .routes(routes!(get_unit))
        .routes(routes!(get_graph))
        .routes(routes!(get_sigdiff))
        .routes(routes!(list_compositions))
}

#[derive(Deserialize)]
struct PlanQuery {
    plan: Option<i64>,
}

/// List planning targets and their requested and installed generations.
#[utoipa::path(
    get, path = PLANS, operation_id = "listYoctoPlans",
    security((), ("sessionCookie" = [])),
    params(("project" = String, Path)),
    responses(
        (status = 200, body = Vec<TargetPlan>),
        (status = 403, description = "A source or reference is not readable", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 404, description = "Composition not visible", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn list_plans(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(project): Path<ProjectName>,
) -> Result<Json<Vec<TargetPlan>>, UiError> {
    Ok(Json(
        yocto_plan::list(&state, &principal, &project, &PlanScope::default()).await?,
    ))
}

/// Request planning and return the new generation for each selected target.
#[utoipa::path(
    post, path = PLANS, operation_id = "requestYoctoPlans",
    security(("sessionCookie" = [])),
    params(("project" = String, Path), ("X-CSRF-Token" = String, Header)),
    request_body = PlanScope,
    responses(
        (status = 202, body = Vec<RequestedPlan>),
        (status = 400, description = "Invalid request, non-composition project or unknown target", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 401, description = "Session required", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 403, description = "Planning or CSRF authorization failed", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 404, description = "Project not visible", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn request_plans(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(project): Path<ProjectName>,
    Json(scope): Json<PlanScope>,
) -> Result<(StatusCode, Json<Vec<RequestedPlan>>), UiError> {
    let targets = yocto_plan::request(&state, &principal, &project, &scope).await?;
    Ok((StatusCode::ACCEPTED, Json(targets)))
}

/// Read the planning context, plan result and the leading groups of affected units.
#[utoipa::path(
    get, path = PLAN, operation_id = "getYoctoPlan",
    security((), ("sessionCookie" = [])),
    params(
        ("project" = String, Path), ("repo" = String, Path), ("arch" = String, Path),
        ("plan" = Option<i64>, Query, minimum = 1, description = "Plan ID; omit to read the installed plan")
    ),
    responses(
        (status = 200, body = PlanDetail),
        (status = 400, description = "Invalid plan query", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 403, description = "A source or reference is not readable", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 404, description = "Composition, target or plan not found", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn get_plan(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path((project, repo, arch)): Path<(ProjectName, RepoName, Arch)>,
    query: Result<Query<PlanQuery>, QueryRejection>,
) -> Result<Json<PlanDetail>, UiError> {
    let Query(query) = query.map_err(|_| invalid("query"))?;
    Ok(Json(
        yocto_plan::detail(&state, &principal, &project, &repo, &arch, query.plan).await?,
    ))
}

/// List units in the installed plan, ordered by unit name.
#[utoipa::path(
    get, path = UNITS, operation_id = "listYoctoPlanUnits",
    security((), ("sessionCookie" = [])),
    params(
        ("project" = String, Path), ("repo" = String, Path), ("arch" = String, Path),
        UnitQuery
    ),
    responses(
        (status = 200, body = UnitPage),
        (status = 400, description = "Invalid unit filter or pagination", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 403, description = "A source or reference is not readable", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 404, description = "Composition, target or plan not found", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn list_units(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path((project, repo, arch)): Path<(ProjectName, RepoName, Arch)>,
    query: Result<Query<UnitQuery>, QueryRejection>,
) -> Result<Json<UnitPage>, UiError> {
    let Query(query) = query.map_err(|_| invalid("query"))?;
    Ok(Json(
        yocto_plan::units(&state, &principal, &project, &repo, &arch, query).await?,
    ))
}

/// Read a unit's source, appends, status, attribution and immediate dependencies.
#[utoipa::path(
    get, path = UNIT, operation_id = "getYoctoPlanUnit",
    security((), ("sessionCookie" = [])),
    params(
        ("project" = String, Path), ("repo" = String, Path), ("arch" = String, Path),
        ("unit" = String, Path)
    ),
    responses(
        (status = 200, body = UnitDetail),
        (status = 403, description = "A source or reference is not readable", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 404, description = "Composition, target, plan or unit not found", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn get_unit(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path((project, repo, arch, unit)): Path<(ProjectName, RepoName, Arch, MultibuildName)>,
) -> Result<Json<UnitDetail>, UiError> {
    Ok(Json(
        yocto_plan::unit(&state, &principal, &project, &repo, &arch, &unit).await?,
    ))
}

/// Read a bounded dependency graph centered on a unit.
#[utoipa::path(
    get, path = GRAPH, operation_id = "getYoctoPlanUnitGraph",
    security((), ("sessionCookie" = [])),
    params(
        ("project" = String, Path), ("repo" = String, Path), ("arch" = String, Path),
        ("unit" = String, Path), GraphQuery
    ),
    responses(
        (status = 200, body = Graph),
        (status = 400, description = "Invalid graph query", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 403, description = "A source or reference is not readable", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 404, description = "Composition, target, plan or unit not found", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 503, description = "Dependency artifacts unavailable", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn get_graph(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path((project, repo, arch, unit)): Path<(ProjectName, RepoName, Arch, MultibuildName)>,
    query: Result<Query<GraphQuery>, QueryRejection>,
) -> Result<Json<Graph>, UiError> {
    let Query(query) = query.map_err(|_| invalid("query"))?;
    Ok(Json(
        yocto_plan::graph(&state, &principal, &project, &repo, &arch, &unit, query).await?,
    ))
}

/// Read BitBake's signature difference for one task, as bounded UTF-8 text.
#[utoipa::path(
    get, path = SIGDIFF, operation_id = "getYoctoPlanUnitSigDiff",
    security((), ("sessionCookie" = [])),
    params(
        ("project" = String, Path), ("repo" = String, Path), ("arch" = String, Path),
        ("unit" = String, Path), ("task" = String, Path, pattern = "^do_[a-z0-9_]+$")
    ),
    responses(
        (status = 200, body = SigDiff),
        (status = 400, description = "Invalid BitBake task name", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 403, description = "A source or reference is not readable", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 404, description = "Composition, target, plan, unit or difference not found", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 503, description = "Signature difference artifacts unavailable", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn get_sigdiff(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path((project, repo, arch, unit, task)): Path<(
        ProjectName,
        RepoName,
        Arch,
        MultibuildName,
        String,
    )>,
) -> Result<Json<SigDiff>, UiError> {
    Ok(Json(
        yocto_plan::sigdiff(&state, &principal, &project, &repo, &arch, &unit, &task).await?,
    ))
}

/// List visible installed plans that use this layer's recipe or append.
#[utoipa::path(
    get, path = COMPOSITIONS, operation_id = "listYoctoCompositions",
    security((), ("sessionCookie" = [])),
    params(
        ("layer" = String, Path), ("package" = String, Path), CompositionQuery
    ),
    responses(
        (status = 200, body = CompositionPage),
        (status = 400, description = "Invalid pagination query", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 403, description = "Layer package source is not readable", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 404, description = "Layer or package not found", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn list_compositions(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path((layer, package)): Path<(ProjectName, PackageName)>,
    query: Result<Query<CompositionQuery>, QueryRejection>,
) -> Result<Json<CompositionPage>, UiError> {
    let Query(query) = query.map_err(|_| invalid("query"))?;
    Ok(Json(
        yocto_plan::compositions(&state, &principal, &layer, &package, query).await?,
    ))
}
