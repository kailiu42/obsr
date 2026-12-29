//! OBS XML endpoints for Yocto configuration, synchronization, planning, and attribution.

use axum::{
    Extension, Router,
    body::Bytes,
    extract::{
        DefaultBodyLimit, FromRequest, Path, Query, Request, State,
        rejection::{PathRejection, QueryRejection},
    },
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use obsr_model::{
    types::{Arch, Login, MultibuildName, PackageName, ProjectName, RepoName, Sha256},
    xml::{
        ApiStatus,
        status::{StatusData, StatusItem},
    },
};
use serde::{Deserialize, Serialize};

use crate::{
    app::AppState,
    auth::Principal,
    error::{ApiError, XML_CONTENT_TYPE},
    mcp::conditional::Condition,
    source::{api_ok, invalid, scm, unsupported, xml, yocto, yocto_plan},
};

use super::projects::query_params;

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/source/{project}/_yocto",
            get(read).put(write).post(command),
        )
        .route("/source/{project}/_yocto/history", get(history))
        .route("/source/{project}/_yocto/plan", get(plan_status))
        .route("/source/{project}/_yocto/sync", get(sync_status))
        .route("/source/{project}/_yocto/why", get(why))
        .route(
            "/source/{project}/_yocto/check/{package}",
            get(read_check).put(write_check),
        )
}

#[derive(Deserialize)]
struct CommandQuery {
    cmd: Option<String>,
    role: Option<String>,
    repository: Option<RepoName>,
    arch: Option<Arch>,
}

#[derive(Deserialize)]
struct ReadQuery {
    rev: Option<i64>,
}

#[derive(Deserialize)]
struct WriteQuery {
    comment: Option<String>,
}

#[derive(Serialize)]
#[serde(rename = "history")]
struct History {
    #[serde(rename = "@next_before", skip_serializing_if = "Option::is_none")]
    next_before: Option<i64>,
    #[serde(rename = "revision")]
    revisions: Vec<Revision>,
}

#[derive(Serialize)]
struct Revision {
    #[serde(rename = "@rev")]
    rev: i64,
    #[serde(rename = "@sha256")]
    sha256: Sha256,
    time: i64,
    user: Login,
    #[serde(skip_serializing_if = "Option::is_none")]
    comment: Option<String>,
}

async fn command(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    path: Result<Path<ProjectName>, PathRejection>,
    query: Result<Query<CommandQuery>, QueryRejection>,
    condition: Condition,
) -> Result<Response, ApiError> {
    let Path(project) = path.map_err(|_| invalid("project"))?;
    let query = query_params(query)?;
    match query.cmd.as_deref() {
        Some("setrole") => {
            let role = query
                .role
                .as_deref()
                .and_then(|role| role.parse().ok())
                .ok_or_else(|| invalid("role"))?;
            yocto::set_role(&state, &principal, &project, role, condition).await?;
        }
        Some("sync") => scm::sync_project(&state, &principal, &project).await?,
        Some("plan") => {
            let requested = yocto_plan::request(
                &state,
                &principal,
                &project,
                &yocto_plan::PlanScope {
                    repository: query.repository,
                    arch: query.arch,
                },
            )
            .await?;
            let items = std::iter::once(StatusItem::Summary("Ok".to_owned()))
                .chain(requested.into_iter().map(|row| {
                    StatusItem::Data(StatusData {
                        name: format!("{}/{}", row.repository, row.arch),
                        value: row.generation.to_string(),
                    })
                }))
                .collect();
            return xml(&ApiStatus {
                code: "ok".to_owned(),
                origin: None,
                items,
            });
        }
        Some(_) => return Err(unsupported("cmd")),
        None => return Err(invalid("cmd")),
    }
    Ok(api_ok())
}

#[derive(Serialize)]
#[serde(rename = "sync")]
struct SyncStatus {
    #[serde(rename = "@state")]
    state: &'static str,
    #[serde(rename = "@code", skip_serializing_if = "Option::is_none")]
    code: Option<&'static str>,
}

async fn sync_status(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    path: Result<Path<ProjectName>, PathRejection>,
) -> impl IntoResponse {
    let response = async {
        let Path(project) = path.map_err(|_| invalid("project"))?;
        let status = scm::project_sync_status(&state, &principal, &project).await?;
        xml(&SyncStatus {
            state: status.state,
            code: status.code,
        })
    }
    .await;
    ([(header::CACHE_CONTROL, "no-store")], response)
}

#[derive(Serialize)]
#[serde(rename = "yoctoplans")]
struct PlanStatus {
    #[serde(rename = "target")]
    targets: Vec<PlanTarget>,
}

#[derive(Serialize)]
struct PlanTarget {
    #[serde(rename = "@repository")]
    repository: String,
    #[serde(rename = "@arch")]
    arch: String,
    #[serde(rename = "@requested")]
    requested: i64,
    #[serde(rename = "@installed", skip_serializing_if = "Option::is_none")]
    installed: Option<i64>,
    #[serde(rename = "@id", skip_serializing_if = "Option::is_none")]
    id: Option<i64>,
    #[serde(rename = "@created_at", skip_serializing_if = "Option::is_none")]
    created_at: Option<String>,
    #[serde(rename = "@phase")]
    phase: &'static str,
    #[serde(rename = "@state", skip_serializing_if = "Option::is_none")]
    state: Option<String>,
}

async fn plan_status(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    path: Result<Path<ProjectName>, PathRejection>,
    query: Result<Query<yocto_plan::PlanScope>, QueryRejection>,
) -> Result<Response, ApiError> {
    let Path(project) = path.map_err(|_| invalid("project"))?;
    let rows = yocto_plan::list(&state, &principal, &project, &query_params(query)?).await?;
    xml(&PlanStatus {
        targets: rows
            .into_iter()
            .map(|row| PlanTarget {
                repository: row.repository,
                arch: row.arch,
                requested: row.requested_generation,
                installed: row.installed.as_ref().map(|plan| plan.generation),
                id: row.installed.as_ref().map(|plan| plan.id),
                created_at: row.installed.map(|plan| plan.created_at),
                phase: row.phase.as_str(),
                state: row.state,
            })
            .collect(),
    })
}

#[derive(Deserialize)]
struct WhyQuery {
    repository: RepoName,
    arch: Arch,
    package: MultibuildName,
    task: Option<String>,
}

#[derive(Serialize)]
#[serde(rename = "why")]
struct Why<'a> {
    #[serde(rename = "direct", skip_serializing_if = "Vec::is_empty")]
    direct: Vec<WhyDirectCause<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    root: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    origin: Option<&'a str>,
    appends: WhyAppends,
}

#[derive(Serialize)]
struct WhyDirectCause<'a> {
    #[serde(rename = "@kind")]
    kind: &'static str,
    #[serde(rename = "@name", skip_serializing_if = "Option::is_none")]
    name: Option<&'a str>,
    #[serde(rename = "@layer", skip_serializing_if = "Option::is_none")]
    layer: Option<&'a str>,
    #[serde(rename = "@path", skip_serializing_if = "Option::is_none")]
    path: Option<&'a str>,
    #[serde(rename = "@unit", skip_serializing_if = "Option::is_none")]
    unit: Option<&'a str>,
}

impl<'a> From<&'a yocto_plan::DirectCause> for WhyDirectCause<'a> {
    fn from(cause: &'a yocto_plan::DirectCause) -> Self {
        use yocto_plan::DirectCause;

        let (kind, name, layer, path, unit) = match cause {
            DirectCause::Variable { name } => ("variable", Some(name.as_str()), None, None, None),
            DirectCause::File { layer, path } => (
                "file",
                None,
                Some(layer.as_str()),
                Some(path.as_str()),
                None,
            ),
            DirectCause::Dependency { unit } => {
                ("dependency", None, None, None, Some(unit.as_str()))
            }
        };
        Self {
            kind,
            name,
            layer,
            path,
            unit,
        }
    }
}

#[derive(Serialize)]
struct WhyAppends {
    #[serde(rename = "append")]
    items: Vec<WhyAppend>,
}

#[derive(Serialize)]
struct WhyAppend {
    #[serde(rename = "@layer")]
    layer: String,
    #[serde(rename = "@path")]
    path: String,
    #[serde(rename = "@commit")]
    commit: String,
}

async fn why(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    path: Result<Path<ProjectName>, PathRejection>,
    query: Result<Query<WhyQuery>, QueryRejection>,
) -> Result<Response, ApiError> {
    let Path(project) = path.map_err(|_| invalid("project"))?;
    let query = query_params(query)?;
    if let Some(task) = &query.task {
        let diff = yocto_plan::sigdiff(
            &state,
            &principal,
            &project,
            &query.repository,
            &query.arch,
            &query.package,
            task,
        )
        .await?;
        return Ok((
            [
                (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            ],
            diff.text,
        )
            .into_response());
    }
    let unit = yocto_plan::unit_attribution(
        &state,
        &principal,
        &project,
        &query.repository,
        &query.arch,
        &query.package,
    )
    .await?;
    let reason = unit.reason.as_ref();
    xml(&Why {
        direct: reason
            .into_iter()
            .flat_map(|reason| &reason.direct)
            .map(WhyDirectCause::from)
            .collect(),
        root: reason.and_then(|reason| reason.root_unit.as_deref()),
        origin: reason.and_then(|reason| reason.origin.as_deref()),
        appends: WhyAppends {
            items: unit
                .appends
                .into_iter()
                .map(|append| WhyAppend {
                    layer: append.layer,
                    path: append.path,
                    commit: append.commit,
                })
                .collect(),
        },
    })
}

async fn read(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    path: Result<Path<ProjectName>, PathRejection>,
    query: Result<Query<ReadQuery>, QueryRejection>,
) -> Result<Response, ApiError> {
    let Path(project) = path.map_err(|_| invalid("project"))?;
    let revision =
        yocto::read_config(&state, &principal, &project, query_params(query)?.rev).await?;
    let tag = yocto::config_etag(&revision);
    Ok((
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        [(header::ETAG, tag)],
        revision.content,
    )
        .into_response())
}

async fn write(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    path: Result<Path<ProjectName>, PathRejection>,
    query: Result<Query<WriteQuery>, QueryRejection>,
    mut request: Request,
) -> Result<Response, ApiError> {
    let Path(project) = path.map_err(|_| invalid("project"))?;
    let query = query_params(query)?;
    DefaultBodyLimit::max(state.max_body_size.min(yocto::MAX_CONFIG_BYTES)).apply(&mut request);
    let body = Bytes::from_request(request, &state)
        .await
        .map_err(|error| {
            if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
                ApiError::body_too_large()
            } else {
                invalid("body")
            }
        })?;
    yocto::write_config(
        &state,
        &principal,
        &project,
        yocto::ConfigEdit {
            body: &body,
            comment: query.comment.as_deref(),
            if_match: None,
        },
    )
    .await?;
    Ok(api_ok())
}

async fn history(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    path: Result<Path<ProjectName>, PathRejection>,
    query: Result<Query<yocto::HistoryQuery>, QueryRejection>,
) -> Result<Response, ApiError> {
    let Path(project) = path.map_err(|_| invalid("project"))?;
    let page = yocto::history(&state, &principal, &project, query_params(query)?).await?;
    xml(&History {
        next_before: page.next_before,
        revisions: page
            .items
            .into_iter()
            .map(|item| Revision {
                rev: item.rev,
                sha256: item.sha256,
                time: item.time.unix_timestamp(),
                user: item.user_login,
                comment: item.comment,
            })
            .collect(),
    })
}

async fn read_check(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    path: Result<Path<(ProjectName, PackageName)>, PathRejection>,
) -> Result<Response, ApiError> {
    let Path((project, package)) = path.map_err(|_| invalid("project/package"))?;
    Ok(check_response(
        yocto::check::read(&state, &principal, &project, &package).await?,
    ))
}

async fn write_check(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    path: Result<Path<(ProjectName, PackageName)>, PathRejection>,
    mut request: Request,
) -> Result<Response, ApiError> {
    let Path((project, package)) = path.map_err(|_| invalid("project/package"))?;
    let expected = yocto::check::required_if_match(request.headers())?;
    DefaultBodyLimit::max(state.max_body_size).apply(&mut request);
    let body = Bytes::from_request(request, &state)
        .await
        .map_err(|error| {
            if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
                ApiError::body_too_large()
            } else {
                invalid("body")
            }
        })?;
    let flags = yocto::check::parse_xml(&body)?;
    Ok(check_response(
        yocto::check::write(&state, &principal, &project, &package, &expected, flags).await?,
    ))
}

fn check_response(document: yocto::check::Document) -> Response {
    (
        document.headers,
        [(header::CONTENT_TYPE, XML_CONTENT_TYPE)],
        document.xml,
    )
        .into_response()
}
