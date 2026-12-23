//! Attempt-fenced submission of ordinary project and package SCM results.

mod commit;
mod package;
mod plan;
mod project;

use std::fmt::Display;

use axum::body::Body;
use axum::extract::rejection::{JsonRejection, PathRejection};
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::{post, put};
use axum::{Json, Router};
use obsr_db::lease::Attempt;
use obsr_db::source::projects::{PgProjects, ProjectError, ProjectRepository};
use obsr_db::source::scm::queue::{self, ActiveScmClaim, ScmError};
use obsr_db::yocto::projects::{self, YoctoProjectError};
use obsr_model::scm::CommitSha;
use obsr_model::types::{FileName, FlagKind, FlagState, Md5};
use obsr_model::yocto::YoctoRole;
use obsr_storage_client::routes::{
    SCMSYNC_FINISH_PATH, SCMSYNC_NEGOTIATE_PATH, SCMSYNC_PROJECT_PATH, SCMSYNC_UPLOAD_PATH,
};
use obsr_storage_client::server::auth::RunnerCaller;
use obsr_storage_client::server::response::ApiError;
use obsr_storage_client::v1::scmsync::{
    MAX_SCMSYNC_JSON_BYTES, ScmsyncManifest, ScmsyncMissing, ScmsyncPackage, ScmsyncProject,
    ScmsyncRejection, UNSAFE_FILENAME_MESSAGE,
};
use sqlx::{PgConnection, PgTransaction};

use super::SrcstoreState;

type AttemptPath = Result<Path<(i64, i32)>, PathRejection>;
type UploadPath = Result<Path<(i64, i32, Md5, String)>, PathRejection>;

#[derive(Clone, Copy)]
enum Scope {
    Package,
    Project,
}

pub(super) fn router() -> Router<SrcstoreState> {
    let limit = DefaultBodyLimit::max(MAX_SCMSYNC_JSON_BYTES);
    Router::new()
        .route(SCMSYNC_NEGOTIATE_PATH, post(negotiate).layer(limit))
        .route(SCMSYNC_UPLOAD_PATH, put(upload))
        .route(SCMSYNC_FINISH_PATH, post(finish).layer(limit))
        .route(SCMSYNC_PROJECT_PATH, post(finish_project).layer(limit))
}

async fn negotiate(
    caller: RunnerCaller,
    State(state): State<SrcstoreState>,
    path: AttemptPath,
    input: Result<Json<ScmsyncManifest>, JsonRejection>,
) -> Result<Json<ScmsyncMissing>, ApiError> {
    let Path((source, attempt)) = path.map_err(invalid_path)?;
    let active = claim(&state, source, attempt, caller.owner(), Scope::Package).await?;
    let Json(input) = input.map_err(invalid_json)?;
    package::negotiate(&state, &active, input).await.map(Json)
}

async fn upload(
    caller: RunnerCaller,
    State(state): State<SrcstoreState>,
    path: UploadPath,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, ApiError> {
    let Path((source, attempt, md5, name)) = path.map_err(invalid_path)?;
    let active = claim(&state, source, attempt, caller.owner(), Scope::Package).await?;
    let name = FileName::try_from(name).map_err(|_| reject(ScmsyncRejection::UnsafePath))?;
    package::upload(&state, &active, md5, name, headers, body).await
}

async fn finish(
    caller: RunnerCaller,
    State(state): State<SrcstoreState>,
    path: AttemptPath,
    input: Result<Json<ScmsyncPackage>, JsonRejection>,
) -> Result<Response, ApiError> {
    let Path((source, attempt)) = path.map_err(invalid_path)?;
    let active = claim(&state, source, attempt, caller.owner(), Scope::Package).await?;
    let Json(input) = input.map_err(invalid_json)?;
    check_commit(&active, &input.commit)?;
    package::finish(&state, &active, input).await
}

async fn finish_project(
    caller: RunnerCaller,
    State(state): State<SrcstoreState>,
    path: AttemptPath,
    input: Result<Json<ScmsyncProject>, JsonRejection>,
) -> Result<StatusCode, ApiError> {
    let Path((source, attempt)) = path.map_err(invalid_path)?;
    let active = claim(&state, source, attempt, caller.owner(), Scope::Project).await?;
    let Json(input) = input.map_err(invalid_json)?;
    check_commit(&active, &input.commit)?;
    project::finish(&state, &active, input).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn claim(
    state: &SrcstoreState,
    source: i64,
    attempt: i32,
    owner: &str,
    scope: Scope,
) -> Result<ActiveScmClaim, ApiError> {
    if source <= 0 || attempt <= 0 {
        return Err(reject(ScmsyncRejection::InvalidResult));
    }
    let mut conn = state.db().pool().acquire().await.map_err(storage)?;
    let active = queue::find_claim(&mut conn, source, Attempt::new(attempt), owner)
        .await
        .map_err(queue_error)?;
    if active.src_shard_id != state.shard().id.0 {
        return Err(misdirected());
    }
    if active.claim.item.package_id.is_some() != matches!(scope, Scope::Package) {
        return Err(reject(ScmsyncRejection::InvalidResult));
    }
    check_role(&mut conn, active.claim.item.project_id)
        .await
        .map_err(TxError::into_api)?;
    Ok(active)
}

fn check_commit(active: &ActiveScmClaim, commit: &CommitSha) -> Result<(), ApiError> {
    if active
        .claim
        .item
        .url
        .git_ref()
        .and_then(|git_ref| git_ref.as_str().parse::<CommitSha>().ok())
        .is_some_and(|fixed| &fixed != commit)
    {
        return Err(reject(ScmsyncRejection::InvalidResult));
    }
    Ok(())
}

async fn check_role(conn: &mut PgConnection, project_id: i64) -> Result<(), TxError> {
    let role = projects::by_project(conn, project_id)
        .await
        .map_err(|error| match error {
            YoctoProjectError::Database(error) => TxError::Database(error),
            other => TxError::Api(storage(other)),
        })?;
    if role.is_some_and(|project| matches!(project.role, YoctoRole::Layer | YoctoRole::Bitbake)) {
        return Err(reject(ScmsyncRejection::InvalidResult).into());
    }
    Ok(())
}

async fn recheck(conn: &mut PgConnection, active: &ActiveScmClaim) -> Result<(), ApiError> {
    check_attempt(conn, active).await.map_err(TxError::into_api)
}

async fn check_attempt(conn: &mut PgConnection, active: &ActiveScmClaim) -> Result<(), TxError> {
    let old = &active.claim;
    let current = queue::find_claim(conn, old.id, old.attempt, &old.item.owner).await?;
    if current.src_shard_id != active.src_shard_id {
        return Err(misdirected().into());
    }
    if current.claim.item.project_id != old.item.project_id
        || current.claim.item.package_id != old.item.package_id
        || current.claim.item.url != old.item.url
    {
        return Err(reject(ScmsyncRejection::LeaseLost).into());
    }
    Ok(())
}

async fn lock_project(tx: &mut PgTransaction<'_>, active: &ActiveScmClaim) -> Result<(), TxError> {
    let project_id = active.claim.item.project_id;
    PgProjects
        .lock(tx, project_id)
        .await
        .map_err(project_error)?;
    // The queue row is intentionally not locked here: renewals must continue
    // until the final mutation of the attempt at the end of the transaction.
    check_attempt(tx, active).await?;
    check_role(tx, project_id).await?;
    let meta = PgProjects
        .load_meta(tx, project_id)
        .await
        .map_err(project_error)?;
    if meta
        .children
        .flags
        .iter()
        .any(|flag| flag.kind == FlagKind::Lock && flag.state == FlagState::Enable)
    {
        return Err(reject(ScmsyncRejection::ProjectLocked).into());
    }
    Ok(())
}

fn project_error(error: ProjectError) -> TxError {
    match error {
        ProjectError::NotFound => reject(ScmsyncRejection::LeaseLost).into(),
        ProjectError::Database(error) => error.into(),
        other => storage(other).into(),
    }
}

#[derive(Debug, thiserror::Error)]
enum TxError {
    #[error("SCM synchronization was rejected")]
    Api(ApiError),
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

impl TxError {
    fn into_api(self) -> ApiError {
        match self {
            Self::Api(error) => error,
            Self::Database(error) => storage(error),
        }
    }

    fn is_deadlock(&self) -> bool {
        matches!(self, Self::Database(error)
            if error.as_database_error().is_some_and(|db| db.code().as_deref() == Some("40P01")))
    }
}

impl From<ScmError> for TxError {
    fn from(error: ScmError) -> Self {
        match error {
            ScmError::Database(error) => error.into(),
            other => queue_error(other).into(),
        }
    }
}

impl From<ApiError> for TxError {
    fn from(error: ApiError) -> Self {
        Self::Api(error)
    }
}

fn queue_error(error: ScmError) -> ApiError {
    match error {
        ScmError::LeaseLost(_) => reject(ScmsyncRejection::LeaseLost),
        ScmError::CommitMismatch => reject(ScmsyncRejection::InvalidResult),
        other => storage(other),
    }
}

fn misdirected() -> ApiError {
    ApiError::new(
        StatusCode::MISDIRECTED_REQUEST,
        "misdirected",
        "project belongs to a different source shard",
    )
}

fn invalid_path(_: PathRejection) -> ApiError {
    reject(ScmsyncRejection::InvalidResult)
}

fn invalid_json(error: JsonRejection) -> ApiError {
    reject(if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
        ScmsyncRejection::LimitExceeded
    } else if error.body_text().contains(UNSAFE_FILENAME_MESSAGE) {
        ScmsyncRejection::UnsafePath
    } else {
        ScmsyncRejection::InvalidResult
    })
}

fn storage(error: impl Display) -> ApiError {
    tracing::error!(%error, "SCM synchronization storage operation failed");
    reject(ScmsyncRejection::Storage)
}

fn reject(reason: ScmsyncRejection) -> ApiError {
    let status = match reason {
        ScmsyncRejection::LimitExceeded => StatusCode::PAYLOAD_TOO_LARGE,
        ScmsyncRejection::ProjectLocked
        | ScmsyncRejection::PackageLocked
        | ScmsyncRejection::LeaseLost => StatusCode::CONFLICT,
        ScmsyncRejection::Storage => StatusCode::INTERNAL_SERVER_ERROR,
        _ => StatusCode::UNPROCESSABLE_ENTITY,
    };
    ApiError::new(status, reason.code(), reason.to_string())
}
