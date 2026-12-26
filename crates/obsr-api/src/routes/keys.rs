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
use obsr_backend::{ProjectKey, SigningError};
use obsr_model::types::ProjectName;
use serde::Deserialize;
use utoipa::ToSchema;

use super::projects::{project_name, query_params};
use crate::{
    ProjectKeys,
    app::AppState,
    auth::Principal,
    authz::{Authorized, Denial, LockMode, ModifyProject, Subject},
    error::{ApiError, XML_CONTENT_TYPE},
    signing,
    source::{BACKEND_OK_BODY, meta::key_write_lock, unsupported, xml},
};

pub(super) fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/source/{project}/_pubkey",
            get(pubkey).delete(delete_pubkey),
        )
        .route("/source/{project}/_keyinfo", get(keyinfo))
}

pub(crate) fn service(state: &AppState) -> Result<&dyn ProjectKeys, ApiError> {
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
        Ok(_) => service(state),
        Err(Denial::UnknownProject(_)) => {
            Err(ApiError::new(StatusCode::NOT_FOUND, "not_found", missing()))
        }
        Err(other) => Err(other.into()),
    }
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
    let keys = visible(&state, &subject, &project, || {
        format!("project '{project}' does not exist")
    })
    .await?;
    if query_params(query)?.rev.is_some() {
        return Err(unsupported("rev"));
    }
    match effective_key(keys, &project).await? {
        Some(key) if key.owner.project() == Some(&project) => {
            Ok(([(header::CONTENT_TYPE, "text/plain")], key.armored).into_response())
        }
        _ => Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            format!("{project}: no pubkey available"),
        )),
    }
}

#[derive(Deserialize)]
struct DeleteQuery {
    comment: Option<String>,
    meta: Option<String>,
}

async fn delete_pubkey(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    path: Result<Path<ProjectName>, PathRejection>,
    query: Result<Query<DeleteQuery>, QueryRejection>,
) -> Result<Response, ApiError> {
    let project = project_name(path)?;
    let _lock = key_write_lock(&state, &project).await?;
    let subject = state.authz.subject_uncached(&principal).await?;
    let scope = state.authz.project(&subject, &project).await?;
    let authorized = match scope.delete_signing_key() {
        Ok(authorized) => authorized,
        Err(denial) => {
            return Ok(denial.operation_response(
                "delete_project_pubkey_no_permission",
                format!(
                    "No permission to delete public key for project '{project}'. \
                     Either maintainer permissions by upper project or admin permissions is needed."
                ),
            ));
        }
    };
    // Signing keys have no metadata revisions.
    let query = query_params(query)?;
    let _ = (query.comment, query.meta);
    let keys = service(&state)?;
    check_retirement(&state, keys, &authorized.target().name).await?;
    retire_key_locked(keys, &authorized.target().name).await?;
    Ok(([(header::CONTENT_TYPE, XML_CONTENT_TYPE)], BACKEND_OK_BODY).into_response())
}

pub(crate) async fn retirement_allowed(
    state: &AppState,
    keys: &dyn ProjectKeys,
    project: &ProjectName,
) -> Result<bool, ApiError> {
    if !state.authz.settings().await?.enforce_project_keys {
        return Ok(true);
    }
    let Some(parent) = project.parent() else {
        return Ok(false);
    };
    let parent = parent.parse().map_err(ApiError::internal)?;
    Ok(signing::project_chain_key(keys, &parent).await?)
}

pub(crate) async fn check_retirement(
    state: &AppState,
    keys: &dyn ProjectKeys,
    project: &ProjectName,
) -> Result<(), ApiError> {
    if !retirement_allowed(state, keys, project).await? {
        return Err(ApiError::rescued_backend(
            StatusCode::BAD_REQUEST,
            "must have a key for signing in this or upper project",
        ));
    }
    Ok(())
}

/// Retire only the named project's key, after checking policy under the metadata lock.
pub(crate) async fn retire_key_locked(
    keys: &dyn ProjectKeys,
    project: &ProjectName,
) -> Result<(), ApiError> {
    let retired = keys
        .delete_key(project)
        .await
        .map_err(|error| match error {
            SigningError::NotFound => ApiError::from(Denial::UnknownProject(project.clone())),
            other => other.into(),
        })?;
    tracing::info!(%project, retired, "processed project signing key deletion");
    Ok(())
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
    let info = effective_key(keys, &project)
        .await?
        .map(signing::key_info)
        .transpose()?
        .unwrap_or_default();
    xml(&info)
}

pub(crate) async fn effective_key(
    keys: &dyn ProjectKeys,
    project: &ProjectName,
) -> Result<Option<ProjectKey>, ApiError> {
    match keys.public_key(project).await {
        Ok(key) => Ok(Some(key)),
        Err(SigningError::NotFound) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

pub(crate) enum KeyCommand<Days> {
    Create,
    Extend(Option<Days>),
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum ProjectKeyEdit {
    Create {},
    Extend {
        /// Days to extend the key. Omit or supply zero for the signer's default.
        #[schema(maximum = 99999)]
        days: Option<u32>,
    },
}

impl From<ProjectKeyEdit> for KeyCommand<u32> {
    fn from(edit: ProjectKeyEdit) -> Self {
        match edit {
            ProjectKeyEdit::Create {} => Self::Create,
            ProjectKeyEdit::Extend { days } => Self::Extend(days),
        }
    }
}

impl KeyCommand<&str> {
    pub(crate) fn parse(self) -> Result<KeyCommand<u32>, ApiError> {
        Ok(match self {
            Self::Create => KeyCommand::Create,
            Self::Extend(days) => KeyCommand::Extend(days.map(parse_days).transpose()?),
        })
    }

    pub(super) async fn execute(
        self,
        state: &AppState,
        principal: &Principal,
        project: &ProjectName,
    ) -> Result<Response, ApiError> {
        let _lock = key_write_lock(state, project).await?;
        let subject = state.authz.subject_uncached(principal).await?;
        let scope = state.authz.project(&subject, project).await?;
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
        let keys = service(state)?;
        self.parse()?
            .validate()?
            .apply_locked(keys, &authorized)
            .await?;
        // The frontend renders the backend receipt as application/xml.
        Ok(([(header::CONTENT_TYPE, XML_CONTENT_TYPE)], BACKEND_OK_BODY).into_response())
    }
}

impl KeyCommand<u32> {
    pub(crate) fn validate(self) -> Result<Self, ApiError> {
        match self {
            Self::Extend(Some(100_000..)) => Err(bad_request("too far in the future")),
            Self::Extend(Some(0)) => Ok(Self::Extend(None)),
            command => Ok(command),
        }
    }

    /// Apply a key change while the caller holds the metadata lock.
    pub(crate) async fn apply_locked(
        self,
        keys: &dyn ProjectKeys,
        authorized: &Authorized<ModifyProject>,
    ) -> Result<(), ApiError> {
        let project = &authorized.target().name;
        match self {
            Self::Create => keys.create_key(project, None).await,
            Self::Extend(days) => keys.extend_key(project, days).await,
        }
        .map(|_| ())
        .map_err(|error| match error {
            SigningError::NotFound => match self {
                Self::Create => ApiError::from(Denial::UnknownProject(project.clone())),
                Self::Extend(_) => bad_request("project does not have a key"),
            },
            other => other.into(),
        })
    }
}

fn bad_request(summary: &'static str) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, "400", summary)
}

fn parse_days(value: &str) -> Result<u32, ApiError> {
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
    value
        .parse()
        .map_err(|_| bad_request("too far in the future"))
}
