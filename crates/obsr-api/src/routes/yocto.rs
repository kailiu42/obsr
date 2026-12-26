//! OBS XML endpoints for Yocto project roles and composition history.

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
use obsr_model::types::{Login, ProjectName, Sha256};
use serde::{Deserialize, Serialize};

use crate::{
    app::AppState,
    auth::Principal,
    error::ApiError,
    mcp::conditional::Condition,
    source::{api_ok, invalid, scm, unsupported, xml, yocto},
};

use super::projects::query_params;

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/source/{project}/_yocto",
            get(read).put(write).post(command),
        )
        .route("/source/{project}/_yocto/history", get(history))
}

#[derive(Deserialize)]
struct CommandQuery {
    cmd: Option<String>,
    role: Option<String>,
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
        Some("plan") => return Err(unsupported("plan")),
        Some(_) => return Err(unsupported("cmd")),
        None => return Err(invalid("cmd")),
    }
    Ok(api_ok())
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
