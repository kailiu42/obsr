use std::{convert::Infallible, time::Duration};

use anyhow::Context as _;
use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, State, rejection::JsonRejection},
    http::{StatusCode, header},
    response::{IntoResponse as _, Response},
    routing::post,
};
use futures_util::{StreamExt as _, stream};
use obsr_db::build::{
    BuildError, SchedulerEpoch, Target,
    binaries::{BinaryDeps, BinaryKind},
    meta::BuildMetaContents,
    scc::{SccError, ledger, roots::PreparePinId},
};
use obsr_filestore::StoreError;
use obsr_model::{
    scc::{ArtifactRef, ViewRevision},
    types::Prpa,
};
use obsr_storage_client::{
    ClientError,
    routes::{
        SCC_PREPARE_PATH, SCC_PROMOTE_PATH, SCC_REBASE_PATH, SCC_RECONCILE_PATH,
        SCC_RELEASE_PREPARE_PATH, SCC_ROLLBACK_PATH, SCC_SNAPSHOT_PATH,
    },
    scc::{self as wire, MAX_INPUT_OPERATION_BYTES, MAX_SCC_SCHEDULER_REQUEST_BYTES},
    server::{auth::ServiceCaller, response::ApiError},
};

use super::{
    PrepareOwner, prepare_marker, prepare_selections, promotion::snapshot_views, release_prepare,
};
use crate::{
    RepostoreHandle, RepostoreState, download::local_target, importer::journal::read_small,
};

pub(super) fn routes() -> Router<RepostoreHandle> {
    let small = Router::new()
        .route(SCC_SNAPSHOT_PATH, post(snapshot))
        .route(SCC_REBASE_PATH, post(rebase))
        .route(SCC_PROMOTE_PATH, post(promote))
        .route(SCC_ROLLBACK_PATH, post(rollback))
        .route(SCC_RELEASE_PREPARE_PATH, post(release))
        .layer(DefaultBodyLimit::max(MAX_INPUT_OPERATION_BYTES));
    let large = Router::new()
        .route(SCC_PREPARE_PATH, post(prepare))
        .route(SCC_RECONCILE_PATH, post(super::topology::reconcile))
        .layer(DefaultBodyLimit::max(MAX_SCC_SCHEDULER_REQUEST_BYTES));
    small.merge(large)
}

async fn snapshot(
    _caller: ServiceCaller,
    State(state): State<RepostoreHandle>,
    request: Result<Json<wire::SchedulerRequest<Option<wire::RunVersion>>>, JsonRejection>,
) -> Result<Json<wire::Snapshot>, ApiError> {
    let Json(request) = request.map_err(invalid_json)?;
    let target = target_for(&state, &request.prpa, &request.epoch).await?;
    let snapshot = snapshot_views(
        &state,
        &epoch(request.epoch),
        &target,
        request.operation.map(version),
    )
    .await
    .map_err(operation_error)?;
    let packages = snapshot
        .packages
        .into_iter()
        .map(|(name, package)| {
            let files = package
                .files
                .into_iter()
                .map(|file| {
                    let (binary, artifact) = file.into_parts();
                    let package = match binary.kind {
                        BinaryKind::Other => None,
                        BinaryKind::Package(header) => {
                            let BinaryDeps {
                                provides,
                                requires,
                                conflicts,
                                obsoletes,
                                recommends,
                                suggests,
                                supplements,
                                enhances,
                                source,
                            } = header.deps;
                            Some(wire::SnapshotHeader {
                                name: header.name,
                                epoch: header.epoch,
                                version: header.version,
                                release: header.release,
                                arch: header.arch,
                                hdrmd5: header.hdrmd5,
                                deps: wire::SnapshotDeps {
                                    provides,
                                    requires,
                                    conflicts,
                                    obsoletes,
                                    recommends,
                                    suggests,
                                    supplements,
                                    enhances,
                                    source,
                                },
                            })
                        }
                    };
                    wire::SnapshotFile {
                        filename: binary.filename,
                        sha256: binary.sha256,
                        size: binary.size,
                        artifact,
                        package,
                    }
                })
                .collect();
            let success = package
                .metadata
                .map(|metadata| {
                    let (meta, external) = metadata.into_parts();
                    Ok::<_, anyhow::Error>(wire::SnapshotSuccess {
                        srcmd5: meta.srcmd5,
                        meta_md5: meta.meta_md5,
                        job_id: meta.job_id,
                        job_attempt: meta.job_attempt,
                        is_fake: false,
                        contents: meta_contents(meta.contents, external)?,
                    })
                })
                .transpose()?;
            Ok((name, wire::SnapshotPackage { files, success }))
        })
        .collect::<anyhow::Result<_>>()
        .map_err(operation_error)?;
    let last = snapshot
        .last
        .into_iter()
        .map(|(name, attempt)| {
            let meta = attempt.metadata;
            Ok((
                name,
                wire::SnapshotSuccess {
                    srcmd5: meta.srcmd5,
                    meta_md5: meta.meta_md5,
                    job_id: meta.job_id,
                    job_attempt: meta.job_attempt,
                    is_fake: meta.is_fake,
                    contents: meta_contents(meta.contents, attempt.external)?,
                },
            ))
        })
        .collect::<anyhow::Result<_>>()
        .map_err(operation_error)?;
    Ok(Json(wire::Snapshot {
        shard: state.shard.id,
        stable: snapshot.stable,
        candidate: snapshot.candidate,
        packages,
        changed: snapshot.changed,
        last,
    }))
}

fn meta_contents(
    contents: BuildMetaContents,
    external: Option<ArtifactRef>,
) -> anyhow::Result<wire::SnapshotMeta> {
    match contents {
        BuildMetaContents::Inline(text) => Ok(wire::SnapshotMeta::Inline(text)),
        BuildMetaContents::OnVolume { .. } => Ok(wire::SnapshotMeta::Object(
            external.context("SCC external metadata has no backing object")?,
        )),
    }
}

type RebaseRequest = wire::SchedulerRequest<(wire::RunVersion, Option<ViewRevision>)>;

async fn rebase(
    _caller: ServiceCaller,
    State(state): State<RepostoreHandle>,
    request: Result<Json<RebaseRequest>, JsonRejection>,
) -> Result<Json<wire::RunVersion>, ApiError> {
    let Json(request) = request.map_err(invalid_json)?;
    let target = target_for(&state, &request.prpa, &request.epoch).await?;
    let (run, expected) = request.operation;
    state
        .rebase_scc_candidate(&epoch(request.epoch), &target, version(run), expected)
        .await
        .map(|run| Json(wire_version(run)))
        .map_err(operation_error)
}

async fn promote(
    _caller: ServiceCaller,
    State(state): State<RepostoreHandle>,
    request: Result<Json<wire::SchedulerRequest<wire::Promotion>>, JsonRejection>,
) -> Result<Json<ViewRevision>, ApiError> {
    let Json(request) = request.map_err(invalid_json)?;
    let target = target_for(&state, &request.prpa, &request.epoch).await?;
    let guard = ledger::Guard {
        run: version(request.operation.guard.run),
        stable: request.operation.guard.stable,
    };
    // Finish emission belongs to the scheduler's ordinary publication gate.
    state
        .promote_scc_for_scheduler(
            &epoch(request.epoch),
            &target,
            guard,
            &request.prpa,
            &request.operation,
        )
        .await
        .map(Json)
        .map_err(operation_error)
}

async fn rollback(
    _caller: ServiceCaller,
    State(state): State<RepostoreHandle>,
    request: Result<Json<wire::SchedulerRequest<()>>, JsonRejection>,
) -> Result<Json<u64>, ApiError> {
    let Json(request) = request.map_err(invalid_json)?;
    let target = target_for(&state, &request.prpa, &request.epoch).await?;
    state
        .rollback_scc_policy(&epoch(request.epoch), &target)
        .await
        .map(Json)
        .map_err(operation_error)
}

async fn prepare(
    _caller: ServiceCaller,
    State(state): State<RepostoreHandle>,
    request: Result<Json<wire::PrepareRequest<Vec<wire::InputSelection>>>, JsonRejection>,
) -> Result<Response, ApiError> {
    let Json(request) = request.map_err(invalid_json)?;
    local_target(&state, &request.prpa).await?;
    if !request.selections.iter().all(|selection| match selection {
        wire::InputSelection::Legacy(input) => input.is_valid(),
        wire::InputSelection::Fixed(input) => input.is_valid(),
    }) {
        return Err(invalid_input());
    }
    let prepared = prepare_selections(state, request.selections, PrepareOwner::Scheduler)
        .await
        .map_err(operation_error)?;
    let mut bytes = serde_json::to_vec(&wire::PrepareResponse {
        reference: prepared.reference,
        pin_id: prepared.pin.id().0,
    })
    .map_err(unavailable)?;
    bytes.push(b'\n');
    // The client holds this body open while dispatching. A lost response or
    // abandoned caller drops the guard; heartbeats detect quiet disconnects.
    let initial = stream::once(async move { Ok::<_, Infallible>(Bytes::from(bytes)) });
    let owner = stream::unfold(prepared.pin, |pin| async move {
        tokio::time::sleep(Duration::from_secs(5)).await;
        Some((Ok(Bytes::from_static(b"\n")), pin))
    });
    Ok((
        [(header::CONTENT_TYPE, "application/x-ndjson")],
        Body::from_stream(initial.chain(owner)),
    )
        .into_response())
}

async fn release(
    _caller: ServiceCaller,
    State(state): State<RepostoreHandle>,
    request: Result<Json<i64>, JsonRejection>,
) -> Result<StatusCode, ApiError> {
    let Json(id) = request.map_err(invalid_json)?;
    if id <= 0 {
        return Err(invalid_input());
    }
    let id = PreparePinId(id);
    let marker = prepare_marker(id).map_err(operation_error)?;
    if read_small(&state.volume, &marker)
        .await
        .map_err(unavailable)?
        .as_deref()
        == Some(PrepareOwner::Scheduler.marker())
    {
        release_prepare(&state, id).await.map_err(operation_error)?;
        state
            .volume
            .remove_file(&marker)
            .await
            .map_err(unavailable)?;
    }
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn target_for(
    state: &RepostoreState,
    prpa: &Prpa,
    epoch: &wire::SchedulerEpoch,
) -> Result<Target, ApiError> {
    if &epoch.arch != prpa.arch() {
        return Err(fenced());
    }
    local_target(state, prpa).await
}

pub(super) fn epoch(epoch: wire::SchedulerEpoch) -> SchedulerEpoch {
    SchedulerEpoch {
        arch: epoch.arch,
        epoch: epoch.epoch,
    }
}

pub(super) fn version(run: wire::RunVersion) -> ledger::RunVersion {
    ledger::RunVersion {
        id: run.id,
        generation: run.generation,
        revision: run.revision,
    }
}

pub(super) fn wire_version(run: ledger::RunVersion) -> wire::RunVersion {
    wire::RunVersion {
        id: run.id,
        generation: run.generation,
        revision: run.revision,
    }
}

pub(super) fn invalid_json(error: JsonRejection) -> ApiError {
    ApiError::new(
        error.status(),
        "invalid_scc_request",
        "invalid SCC scheduler request",
    )
}

pub(super) fn operation_error(error: anyhow::Error) -> ApiError {
    match error.downcast_ref::<SccError>() {
        Some(SccError::Build(BuildError::Fenced)) => return fenced(),
        Some(SccError::Conflict | SccError::Build(BuildError::Conflict)) => {
            return ApiError::new(StatusCode::CONFLICT, "scc_conflict", "SCC state changed");
        }
        Some(SccError::Stale) => return stale(),
        Some(SccError::InvalidInput | SccError::Build(BuildError::InvalidInput)) => {
            return invalid_input();
        }
        _ => {}
    }
    if matches!(error.downcast_ref(), Some(BuildError::Fenced)) {
        return fenced();
    }
    if matches!(error.downcast_ref(), Some(StoreError::NotFound))
        || error
            .downcast_ref::<super::freeze::LocalSelectionFailure>()
            .is_some_and(|failure| failure.status() == StatusCode::NOT_FOUND)
        || matches!(error.downcast_ref(), Some(ClientError::Http(http)) if
            http.body().is_some_and(|body| body.error == "scc_input_missing"))
    {
        return stale();
    }
    unavailable(error)
}

fn fenced() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "scc_fenced",
        "scheduler leadership was fenced",
    )
}

fn stale() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "scc_stale",
        "SCC run or exact input is stale",
    )
}

fn invalid_input() -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "invalid_scc_request",
        "invalid SCC operation",
    )
}

fn unavailable(error: impl std::fmt::Display) -> ApiError {
    tracing::warn!(%error, "SCC scheduler operation unavailable");
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "scc_unavailable",
        "SCC operation unavailable",
    )
}
