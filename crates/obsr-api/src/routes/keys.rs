use axum::{
    Extension, Router,
    extract::{
        Path, Query, State,
        rejection::{PathRejection, QueryRejection},
    },
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use obsr_backend::SigningError;
use obsr_model::{types::ProjectName, xml::KeyInfo};
use serde::Deserialize;

use super::projects::{project_name, query_params};
use crate::{
    ProjectKeys,
    app::AppState,
    authz::{Denial, LockMode, Subject},
    error::{ApiError, XML_CONTENT_TYPE},
    signing,
    source::{BACKEND_OK_BODY, unsupported, xml},
};

pub(super) fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/source/{project}/_pubkey",
            get(pubkey).delete(delete_pubkey),
        )
        .route("/source/{project}/_keyinfo", get(keyinfo))
}

fn keys(state: &AppState) -> Result<&dyn ProjectKeys, ApiError> {
    state
        .signing_keys
        .as_deref()
        .ok_or_else(signing::unavailable)
}

async fn visible<'a>(
    state: &'a AppState,
    subject: &Subject,
    project: &ProjectName,
    missing: impl FnOnce() -> String,
) -> Result<&'a dyn ProjectKeys, ApiError> {
    match state.authz.project(subject, project).await {
        Ok(_) => keys(state),
        Err(Denial::UnknownProject(_)) => {
            Err(ApiError::new(StatusCode::NOT_FOUND, "not_found", missing()))
        }
        Err(other) => Err(other.into()),
    }
}

async fn pubkey_access<'a>(
    state: &'a AppState,
    subject: &Subject,
    project: &ProjectName,
) -> Result<&'a dyn ProjectKeys, ApiError> {
    visible(state, subject, project, || {
        format!("project '{project}' does not exist")
    })
    .await
}

#[derive(Deserialize)]
struct PubkeyQuery {
    rev: Option<String>,
}

async fn pubkey(
    State(state): State<AppState>,
    Extension(subject): Extension<Subject>,
    path: Result<Path<ProjectName>, PathRejection>,
    query: Result<Query<PubkeyQuery>, QueryRejection>,
) -> Result<Response, ApiError> {
    let project = project_name(path)?;
    let keys = pubkey_access(&state, &subject, &project).await?;
    if query_params(query)?.rev.is_some() {
        return Err(unsupported("rev"));
    }
    match keys.public_key(&project).await {
        Ok(key) if key.owner.project() == Some(&project) => {
            Ok(([(header::CONTENT_TYPE, "text/plain")], key.armored).into_response())
        }
        Ok(_) | Err(SigningError::NotFound) => Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            format!("{project}: no pubkey available"),
        )),
        Err(error) => Err(error.into()),
    }
}

async fn delete_pubkey(
    State(state): State<AppState>,
    Extension(subject): Extension<Subject>,
    path: Result<Path<ProjectName>, PathRejection>,
) -> Result<Response, ApiError> {
    let project = project_name(path)?;
    pubkey_access(&state, &subject, &project).await?;
    Err(unsupported("DELETE _pubkey"))
}

async fn keyinfo(
    State(state): State<AppState>,
    Extension(subject): Extension<Subject>,
    path: Result<Path<ProjectName>, PathRejection>,
) -> Result<Response, ApiError> {
    let project = project_name(path)?;
    let keys = visible(&state, &subject, &project, || {
        format!("Project not found: {project}")
    })
    .await?;
    let info = match keys.public_key(&project).await {
        Ok(key) => signing::key_info(key)?,
        Err(SigningError::NotFound) => KeyInfo::default(),
        Err(error) => return Err(error.into()),
    };
    xml(&info)
}

pub(super) enum KeyCommand<'a> {
    Create,
    Extend(Option<&'a str>),
}

impl KeyCommand<'_> {
    pub(super) async fn execute(
        self,
        state: &AppState,
        subject: &Subject,
        project: &ProjectName,
    ) -> Result<Response, ApiError> {
        let scope = state.authz.project(subject, project).await?;
        let authorized = match scope.modify(LockMode::Enforce) {
            Ok(authorized) => authorized,
            Err(denial) => {
                return Ok(denial.operation_response(
                    "cmd_execution_no_permission",
                    match self {
                        Self::Create => "no permission to execute command 'createkey'",
                        Self::Extend(_) => "no permission to execute command 'extendkey'",
                    },
                ));
            }
        };
        let project = &authorized.target().name;
        let keys = keys(state)?;
        match self {
            Self::Create => keys.create_key(project, None).await,
            Self::Extend(days) => keys.extend_key(project, parse_days(days)?).await,
        }
        .map_err(|error| match error {
            SigningError::NotFound => match self {
                Self::Create => ApiError::from(Denial::UnknownProject(project.clone())),
                Self::Extend(_) => bad_request("project does not have a key"),
            },
            other => other.into(),
        })?;
        // The frontend renders the backend receipt as application/xml.
        Ok(([(header::CONTENT_TYPE, XML_CONTENT_TYPE)], BACKEND_OK_BODY).into_response())
    }
}

fn bad_request(summary: &'static str) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, "400", summary)
}

fn parse_days(days: Option<&str>) -> Result<Option<u32>, ApiError> {
    let Some(value) = days else { return Ok(None) };
    if value.is_empty() {
        return Err(bad_request("number is empty"));
    }
    if !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "400",
            format!("not a number: '{value}'"),
        ));
    }
    match value.parse::<u32>() {
        Ok(0) => Ok(None),
        Ok(days @ 1..=99_999) => Ok(Some(days)),
        _ => Err(bad_request("too far in the future")),
    }
}
