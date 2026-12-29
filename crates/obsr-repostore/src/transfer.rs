//! Stages exact transfer inputs and publishes only the winning PostgreSQL receipt.

mod journal;
mod stage;

use anyhow::{Context, Result, ensure};
use axum::body::Body;
use axum::extract::{FromRef, Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use obsr_db::build::transfers::{Lease, PgTransfers, Receipt, Transfer, TransferError};
use obsr_db::build::{Target, describe_target};
use obsr_db::source::projects::{PgProjects, ProjectRepository};
use obsr_filestore::layout::RepoLayout;
use obsr_model::types::{Arch, MultibuildName, ProjectName, Prpa, RepoName, TransferState};
use obsr_storage_client::routes::{
    TRANSFER_FINALIZE_PATH, TRANSFER_INPUT_PATH, TRANSFER_PREPARE_PATH,
    TRANSFER_PREPARE_VIEWS_PATH, TRANSFER_VIEW_PATH,
};
use obsr_storage_client::server::auth::{CallerAuthenticator, ServiceCaller};
use obsr_storage_client::server::response::ApiError;
use obsr_storage_client::sign::SignClient;
use obsr_storage_client::v1::transfer::{TRANSFER_LEASE_SECONDS, TransferAttempt, TransferView};
use obsr_storage_client::{ClientError, ShardId, StorageClient};
use sqlx::PgConnection;

use crate::download::{local_target, read_view};
use crate::importer::recovery::repair_target;
use crate::state::{RepostoreHandle, RepostoreState};

pub(crate) use journal::release_staging_pin;
pub(crate) use journal::{Journal, Pending, read_marker, replay};

#[derive(Clone)]
struct TransferRouter {
    store: RepostoreHandle,
    storage: StorageClient,
    signer: SignClient,
}

impl FromRef<TransferRouter> for CallerAuthenticator {
    fn from_ref(state: &TransferRouter) -> Self {
        state.store.auth.clone()
    }
}

pub(super) fn router(store: RepostoreHandle, storage: StorageClient, signer: SignClient) -> Router {
    Router::new()
        .route(TRANSFER_PREPARE_PATH, post(prepare))
        .route(TRANSFER_PREPARE_VIEWS_PATH, post(prepare_views))
        .route(TRANSFER_FINALIZE_PATH, post(finalize))
        .route(TRANSFER_INPUT_PATH, post(input))
        .route(TRANSFER_VIEW_PATH, get(view))
        .with_state(TransferRouter {
            store,
            storage,
            signer,
        })
}

async fn prepare(
    _caller: ServiceCaller,
    State(state): State<TransferRouter>,
    Json(request): Json<TransferAttempt>,
) -> Result<Json<Vec<Receipt>>, ApiError> {
    stage::prepare(&state, &request)
        .await
        .map(|prepared| Json(prepared.receipts))
        .map_err(api_error)
}

async fn prepare_views(
    _caller: ServiceCaller,
    State(state): State<TransferRouter>,
    Json(request): Json<TransferAttempt>,
) -> Result<Json<stage::Prepared>, ApiError> {
    stage::prepare(&state, &request)
        .await
        .map(Json)
        .map_err(api_error)
}

async fn finalize(
    _caller: ServiceCaller,
    State(state): State<TransferRouter>,
    Path((id, attempt)): Path<(i64, i64)>,
) -> Result<StatusCode, ApiError> {
    finalize_inner(&state.store, id, attempt)
        .await
        .map_err(api_error)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn finalize_inner(state: &RepostoreState, id: i64, attempt: i64) -> Result<()> {
    ensure!(id > 0 && attempt > 0, TransferError::InvalidInput);
    let transfer = PgTransfers.get(state.db.pool(), id).await?;
    ensure!(
        transfer.state == TransferState::Committed && transfer.attempt == attempt,
        TransferError::Fenced
    );
    let mut local = false;
    for group in transfer.plan.targets.chunk_by(same_target) {
        let target = target_of(&group[0]);
        let placement = {
            let mut conn = state.db.pool().acquire().await?;
            placement(&mut conn, &target).await?
        };
        if placement.is_none_or(|p| p.shard != state.shard.id) {
            continue;
        }
        local = true;
        let _import = state.import_lock(&target).lock_owned().await;
        repair_target(state, &target).await?;
    }
    ensure!(local, Misdirected);
    Ok(())
}

async fn input(
    _caller: ServiceCaller,
    State(state): State<TransferRouter>,
    Path(binary_id): Path<i64>,
    Json(request): Json<TransferAttempt>,
) -> Result<Response, ApiError> {
    let (file, reader) = stage::open_input(&state.store, &request, binary_id)
        .await
        .map_err(api_error)?;
    let path = file.filename.as_str();
    let reader = stage::verified_reader(reader, &file.sha256, file.size)
        .await
        .with_context(|| format!("verifying transfer input {path}"))
        .map_err(api_error)?;
    let stream = reader
        .range(0, file.size)
        .await
        .map_err(|error| api_error(error.into()))?;
    Ok((
        [
            (header::CONTENT_LENGTH, HeaderValue::from(file.size)),
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            ),
        ],
        Body::from_stream(stream),
    )
        .into_response())
}

type ViewPath = Path<(ProjectName, RepoName, Arch, MultibuildName)>;

async fn view(
    _caller: ServiceCaller,
    State(state): State<TransferRouter>,
    Path((project, repository, arch, package)): ViewPath,
) -> axum::response::Result<Json<Option<TransferView>>> {
    let target = local_target(&state.store, &Prpa::new(project, repository, arch)).await?;
    let _view = read_view(&state.store, &target).await?;
    let path = RepoLayout::package(target.repository_id, &target.arch, &package)
        .map_err(crate::download::internal_error)?;
    Ok(Json(
        read_marker(&state.store.volume, &path)
            .await
            .map_err(api_error)?,
    ))
}

async fn owned_transfer(state: &RepostoreState, request: &TransferAttempt) -> Result<Transfer> {
    let lease = lease(request)?;
    PgTransfers
        .renew(state.db.pool(), &lease, TRANSFER_LEASE_SECONDS)
        .await?;
    let transfer = PgTransfers.get(state.db.pool(), lease.id).await?;
    ensure!(
        transfer.attempt == lease.attempt
            && matches!(
                transfer.state,
                TransferState::Preparing | TransferState::Verified
            ),
        TransferError::Fenced
    );
    Ok(transfer)
}

fn lease(request: &TransferAttempt) -> Result<Lease> {
    ensure!(
        request.transfer_id > 0 && request.attempt > 0 && !request.owner.is_empty(),
        TransferError::InvalidInput
    );
    Ok(Lease {
        id: request.transfer_id,
        attempt: request.attempt,
        owner: request.owner.clone(),
    })
}

fn same_target(
    a: &obsr_db::build::transfers::TransferTarget,
    b: &obsr_db::build::transfers::TransferTarget,
) -> bool {
    a.repository_id == b.repository_id && a.arch == b.arch
}

fn target_of(target: &obsr_db::build::transfers::TransferTarget) -> Target {
    Target {
        repository_id: target.repository_id,
        arch: target.arch.clone(),
    }
}

struct Placement {
    shard: ShardId,
    project: ProjectName,
}

async fn placement(conn: &mut PgConnection, target: &Target) -> Result<Option<Placement>> {
    let Some(info) = describe_target(conn, target).await? else {
        return Ok(None);
    };
    let project = info.prpa.into_parts().0;
    let owner = PgProjects
        .get_by_name(conn, &project)
        .await?
        .filter(|owner| owner.id == info.project_id)
        .context(TransferError::Conflict)?;
    Ok(Some(Placement {
        shard: ShardId(owner.repo_shard_id),
        project,
    }))
}

#[derive(Debug, thiserror::Error)]
#[error("transfer belongs to another repository shard")]
struct Misdirected;

fn api_error(error: anyhow::Error) -> ApiError {
    if error.is::<Misdirected>() {
        crate::download::misdirected()
    } else if error.is::<Pending>() || error.is::<crate::writer::WriterInFlight>() {
        transfer_busy()
    } else if matches!(
        error.downcast_ref::<crate::StepError>(),
        Some(crate::StepError::Permanent(_))
    ) {
        transfer_invalid()
    } else if let Some(ClientError::Http(peer)) = error.downcast_ref::<ClientError>() {
        match (peer.status(), peer.body().map(|body| body.error.as_str())) {
            (StatusCode::CONFLICT, Some("transfer_conflict")) => transfer_conflict(),
            (StatusCode::CONFLICT, Some("transfer_busy")) => transfer_busy(),
            (StatusCode::UNPROCESSABLE_ENTITY, Some("invalid_transfer")) => transfer_invalid(),
            _ => crate::download::internal_error(error),
        }
    } else if let Some(transfer) = error.downcast_ref::<TransferError>() {
        match transfer {
            TransferError::InvalidInput => transfer_invalid(),
            TransferError::Conflict => transfer_conflict(),
            TransferError::Fenced | TransferError::WriterBusy => transfer_busy(),
            TransferError::Database(sqlx::Error::RowNotFound) => crate::download::not_found(),
            _ => crate::download::internal_error(error),
        }
    } else {
        crate::download::internal_error(error)
    }
}

fn transfer_invalid() -> ApiError {
    ApiError::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "invalid_transfer",
        "invalid transfer request",
    )
}

fn transfer_conflict() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "transfer_conflict",
        "transfer precondition changed",
    )
}

fn transfer_busy() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "transfer_busy",
        "transfer lease or writer is busy",
    )
}
