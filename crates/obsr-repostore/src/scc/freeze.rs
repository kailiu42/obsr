//! Freeze exact legacy selections and verify immutable dependencies on their owners.

use anyhow::{Context, Result};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State, rejection::JsonRejection},
    http::StatusCode,
    routing::post,
};
use obsr_db::build::binaries::{BinaryRepository, PgBinaries};
use obsr_filestore::{StoreError, layout::RepoLayout};
use obsr_storage_client::{
    routes::{SCC_FREEZE_INPUT_PATH, SCC_VERIFY_INPUT_PATH},
    scc::{FixedInput, InputSelection, LegacyInput, MAX_INPUT_OPERATION_BYTES},
    server::{auth::ServiceCaller, response::ApiError},
};

use super::{open_input, prepare, store_binary};
use crate::{
    RepostoreHandle, RepostoreState,
    download::{local_target, misdirected, read_view},
};

pub(super) fn routes() -> Router<RepostoreHandle> {
    Router::new()
        .route(SCC_FREEZE_INPUT_PATH, post(serve_freeze))
        .route(SCC_VERIFY_INPUT_PATH, post(serve_verify))
        .layer(DefaultBodyLimit::max(MAX_INPUT_OPERATION_BYTES))
}

/// Resolve selections in solver order. The caller holds a preparation pin.
pub(super) async fn resolve(
    state: &RepostoreState,
    selections: Vec<InputSelection>,
) -> Result<Vec<FixedInput>> {
    let mut inputs = Vec::with_capacity(selections.len());
    for selection in selections {
        let input = match selection {
            InputSelection::Legacy(input) if input.shard == state.shard.id => {
                validate_legacy(&input).map_err(local_failure)?;
                freeze(state, input).await.map_err(local_failure)?
            }
            InputSelection::Legacy(input) => {
                state
                    .scc_storage
                    .get()
                    .context("repository peer client unavailable")?
                    .freeze_scc_input(&input)
                    .await?
            }
            InputSelection::Fixed(input) => {
                verify(state, &input).await?;
                input
            }
        };
        inputs.push(input);
    }
    Ok(inputs)
}

/// Verify a reused object after acquiring the preparation pin.
pub(super) async fn verify(state: &RepostoreState, input: &FixedInput) -> Result<()> {
    if input.shard == state.shard.id.0 {
        open_input(state, input).await?;
    } else {
        state
            .scc_storage
            .get()
            .context("repository peer client unavailable")?
            .verify_scc_input(input)
            .await?;
    }
    Ok(())
}

async fn serve_freeze(
    _caller: ServiceCaller,
    State(state): State<RepostoreHandle>,
    input: Result<Json<LegacyInput>, JsonRejection>,
) -> Result<Json<FixedInput>, ApiError> {
    let Json(input) = input.map_err(invalid_json)?;
    validate_legacy(&input)?;
    if input.shard != state.shard.id {
        return Err(misdirected());
    }
    // Source publication must remain pinned even if the consumer cancels its
    // request and releases its own prepare. The filestore commit is not cancelable.
    let fixed = tokio::spawn(async move {
        let _pin = prepare(&state).await.map_err(unavailable)?;
        freeze(&state, input).await
    })
    .await
    .map_err(unavailable)??;
    Ok(Json(fixed))
}

async fn serve_verify(
    _caller: ServiceCaller,
    State(state): State<RepostoreHandle>,
    input: Result<Json<FixedInput>, JsonRejection>,
) -> Result<StatusCode, ApiError> {
    let Json(input) = input.map_err(invalid_json)?;
    if !input.is_valid() {
        return Err(invalid_input());
    }
    if input.shard != state.shard.id.0 {
        return Err(misdirected());
    }
    open_input(&state, &input).await.map_err(|error| {
        if matches!(error.downcast_ref(), Some(StoreError::NotFound)) {
            missing()
        } else {
            unavailable(error)
        }
    })?;
    Ok(StatusCode::NO_CONTENT)
}

fn validate_legacy(input: &LegacyInput) -> Result<(), ApiError> {
    if !input.is_valid() {
        return Err(invalid_input());
    }
    Ok(())
}

async fn freeze(state: &RepostoreState, input: LegacyInput) -> Result<FixedInput, ApiError> {
    let target = local_target(state, &input.prpa).await?;
    let reader = {
        let _view = read_view(state, &target)
            .await
            .map_err(|_| unavailable("repository projection is not readable"))?;
        let mut conn = state.db.pool().acquire().await.map_err(unavailable)?;
        PgBinaries
            .find_file(&mut conn, &target, &input.producer, &input.filename)
            .await
            .map_err(unavailable)?
            .filter(|row| row.file.size == input.size && row.file.sha256 == input.sha256)
            .ok_or_else(missing)?;
        drop(conn);

        // Pin the producer inode while the catalog and its projection agree.
        // Neither the :full alias nor any other producer is a fallback.
        let path = RepoLayout::producer(target.repository_id, &target.arch, &input.producer)
            .and_then(|path| path.join(input.filename.as_str()))
            .map_err(unavailable)?;
        state.volume.open_object(&path).await.map_err(|error| {
            if matches!(error, StoreError::NotFound) {
                missing()
            } else {
                unavailable(error)
            }
        })?
    };
    let artifact = store_binary(&state.volume, reader, &input.sha256, input.size)
        .await
        .map_err(unavailable)?;
    Ok(FixedInput {
        name: input.name,
        prpa: input.prpa,
        producer: input.producer,
        filename: input.filename,
        sha256: input.sha256,
        size: input.size,
        artifact,
        shard: input.shard.0,
    })
}

fn local_failure(error: ApiError) -> anyhow::Error {
    let (status, body) = error.into_parts();
    LocalSelectionFailure {
        status,
        message: body.message,
    }
    .into()
}

#[derive(Debug)]
pub(super) struct LocalSelectionFailure {
    status: StatusCode,
    message: String,
}

impl LocalSelectionFailure {
    pub(super) fn status(&self) -> StatusCode {
        self.status
    }
}

impl std::fmt::Display for LocalSelectionFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.message, self.status)
    }
}

impl std::error::Error for LocalSelectionFailure {}

fn missing() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "scc_input_missing",
        "exact SCC input not found",
    )
}

fn unavailable(error: impl std::fmt::Display) -> ApiError {
    tracing::warn!(%error, "SCC input unavailable");
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "scc_input_unavailable",
        "unable to prepare exact SCC input",
    )
}

fn invalid_input() -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "invalid_scc_input",
        "invalid SCC input selection",
    )
}

fn invalid_json(error: JsonRejection) -> ApiError {
    ApiError::new(
        error.status(),
        "invalid_scc_input",
        "invalid SCC input request",
    )
}
