use std::sync::LazyLock;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::rejection::PathRejection;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use futures_util::StreamExt as _;
use obsr_db::source::revisions::TreeEntry;
use obsr_filestore::{StoreError, Volume, VolumePath, WriteOutcome};
use obsr_model::types::{FileName, Md5, PackageName, ProjectName, Sha256, SrcMd5};
use obsr_proto::capability::StorageAccess;
use obsr_proto::dataplane::REPR_DIGEST;
use obsr_storage_client::BlobInfo;
use obsr_storage_client::routes::{
    SHARD_PATH, SOURCE_COMMIT_PATH, SOURCE_COMMIT_PREVIEW_PATH, SOURCE_EXPAND_PATH,
    SOURCE_PUT_PATH, SOURCE_READ_PATH, SOURCE_TREE_MTIMES_PATH, WORKER_SOURCE_READ_PATH,
};
use obsr_storage_client::server::auth::{AuthError, ServiceCaller, WorkerCaller};
use obsr_storage_client::server::response::{ApiError, BlobRead, ReadMethod, ReadSelection};
use obsr_storage_client::v1::{
    MAX_PACKAGE_JSON_BYTES, SOURCE_MTIME, SourceTreeMtimes, decode_repr_digest,
};

use super::{BytesWritten, SrcstoreState, commit, expand};

pub(super) type PackagePath = Result<Path<(ProjectName, PackageName)>, PathRejection>;

type UploadPath = Result<Path<(ProjectName, PackageName, FileName)>, PathRejection>;
type ServiceReadPath = Result<Path<(ProjectName, PackageName, Md5, FileName)>, PathRejection>;
type TreeMtimesPath = Result<Path<(ProjectName, PackageName, SrcMd5)>, PathRejection>;
type WorkerReadPath = Result<Path<(ProjectName, PackageName, SrcMd5, FileName)>, PathRejection>;

static SOURCE_ROOT: LazyLock<VolumePath> = LazyLock::new(|| {
    "sources"
        .parse()
        .expect("the source directory is a valid volume path")
});

/// Mounts the v1 routes and, when configured, a worker-only external prefix.
pub fn router(state: SrcstoreState) -> Router {
    let worker_reads = get(worker_read).head(worker_read);
    let mut routes = Router::new()
        .without_v07_checks()
        .merge(super::services::router())
        .merge(super::layers::router(state.external_prefix()))
        .merge(super::scmsync::router())
        .route(
            obsr_storage_client::routes::SOURCE_DIFF_PATH,
            post(super::diff_command::command).layer(DefaultBodyLimit::max(MAX_PACKAGE_JSON_BYTES)),
        )
        .route(
            obsr_storage_client::routes::SOURCE_COLLABORATION_PATH,
            post(super::collaboration::command)
                .layer(DefaultBodyLimit::max(MAX_PACKAGE_JSON_BYTES)),
        )
        .route(
            obsr_storage_client::routes::RELEASE_SOURCE_PREVIEW_PATH,
            get(super::release::preview_release_source),
        )
        .route(
            obsr_storage_client::routes::RELEASE_TREE_PATH,
            post(super::release::prepare_release_tree),
        )
        .route(
            obsr_storage_client::routes::SOURCE_SERVICES_PATH,
            post(discover_services),
        )
        .route(SHARD_PATH, get(shard_info))
        .route(SOURCE_PUT_PATH, put(put_blob))
        .route(SOURCE_READ_PATH, get(service_read).head(service_read))
        .route(SOURCE_TREE_MTIMES_PATH, get(tree_mtimes))
        .route(
            SOURCE_COMMIT_PATH,
            post(commit::commit).layer(DefaultBodyLimit::max(MAX_PACKAGE_JSON_BYTES)),
        )
        .route(
            SOURCE_COMMIT_PREVIEW_PATH,
            post(commit::preview).layer(DefaultBodyLimit::max(MAX_PACKAGE_JSON_BYTES)),
        )
        .route(
            SOURCE_EXPAND_PATH,
            post(expand::expand).layer(DefaultBodyLimit::max(MAX_PACKAGE_JSON_BYTES)),
        )
        .route(WORKER_SOURCE_READ_PATH, worker_reads.clone());
    if !state.external_prefix().is_empty() {
        routes = routes.route(
            &format!("{}{WORKER_SOURCE_READ_PATH}", state.external_prefix()),
            worker_reads,
        );
    }
    routes.with_state(state)
}

async fn discover_services(
    _caller: ServiceCaller,
    State(state): State<SrcstoreState>,
    path: PackagePath,
) -> Result<Json<obsr_storage_client::v1::ServicePlanPreview>, ApiError> {
    let Path((project, package)) = path.map_err(invalid_path)?;
    state.check_project(&project).await?;
    super::plan::preview(&state, &project, &package)
        .await
        .map(Json)
}

async fn shard_info(_caller: ServiceCaller, State(state): State<SrcstoreState>) -> Response {
    Json(state.shard()).into_response()
}

async fn put_blob(
    _caller: ServiceCaller,
    State(state): State<SrcstoreState>,
    route: UploadPath,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, ApiError> {
    let Path((project, package, name)) = route.map_err(invalid_path)?;
    let expected = expected_digest(&headers)?;
    VolumePath::validate_content_addressed_name(name.as_str()).map_err(store_error)?;
    let dir = package_dir(&package)?;
    state.check_project(&project).await?;

    let mut writer = state.volume().writer().await.map_err(store_error)?;
    let mut chunks = body.into_data_stream();
    let mut manifest = (name.as_str() == super::multibuild::FILE_NAME).then(Vec::new);
    while let Some(chunk) = chunks.next().await {
        let chunk = chunk.map_err(|_| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_body",
                "source upload body could not be read",
            )
        })?;
        if let Some(manifest) = &mut manifest {
            if chunk.len() > super::multibuild::MAX_BYTES - manifest.len() {
                return Err(ApiError::new(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "validation_failed",
                    "_multibuild exceeds the source manifest size limit",
                ));
            }
            manifest.extend_from_slice(&chunk);
        }
        writer.write_bytes(chunk).await.map_err(store_error)?;
    }
    if let Some(manifest) = manifest {
        super::multibuild::validate_manifest(&package, &manifest)?;
    }
    let info = writer.info();
    if expected.is_some_and(|expected| expected != info.sha256) {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "digest_mismatch",
            "source upload does not match Repr-Digest",
        ));
    }
    let status = match writer
        .commit_content_addressed(&dir, name.as_str())
        .await
        .map_err(store_error)?
    {
        WriteOutcome::Created => StatusCode::CREATED,
        WriteOutcome::Deduplicated => StatusCode::OK,
    };
    let response = BlobInfo {
        md5: lower_hex(&info.md5)
            .try_into()
            .expect("16 digest bytes form a valid MD5"),
        sha256: lower_hex(&info.sha256)
            .try_into()
            .expect("32 digest bytes form a valid SHA-256"),
        size: info.size,
    };
    let mut response = (status, Json(response)).into_response();
    if status == StatusCode::CREATED {
        response.extensions_mut().insert(BytesWritten(info.size));
    }
    Ok(response)
}

async fn service_read(
    _caller: ServiceCaller,
    State(state): State<SrcstoreState>,
    route: ServiceReadPath,
    method: Method,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let Path((project, package, md5, name)) = route.map_err(invalid_path)?;
    let path = blob_path(&package, &md5, &name)?;
    state.check_project(&project).await?;
    serve_blob(state.volume(), &path, &md5, None, method, &headers).await
}

async fn tree_mtimes(
    _caller: ServiceCaller,
    State(state): State<SrcstoreState>,
    route: TreeMtimesPath,
) -> Result<Json<SourceTreeMtimes>, ApiError> {
    let Path((project, package, srcmd5)) = route.map_err(invalid_path)?;
    let paths = state
        .live_tree(&project, &package, &srcmd5)
        .await?
        .into_iter()
        .filter_map(|entry| match entry {
            TreeEntry::File { name, md5, .. } => Some(blob_path(&package, &md5, &name)),
            _ => None,
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mtimes = state
        .volume()
        .object_mtimes(paths)
        .await
        .map_err(store_error)?
        .into_iter()
        .map(unix_seconds)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Json(SourceTreeMtimes { mtimes }))
}

async fn worker_read(
    WorkerCaller(capability): WorkerCaller,
    State(state): State<SrcstoreState>,
    route: WorkerReadPath,
    method: Method,
    headers: HeaderMap,
) -> axum::response::Result<Response> {
    let Path((project, package, srcmd5, name)) = route.map_err(invalid_path)?;
    capability
        .authorize(&StorageAccess::ReadSource {
            project: project.as_str(),
            package: package.as_str(),
            srcmd5: srcmd5.as_str(),
        })
        .map_err(|_| AuthError::Forbidden)?;
    VolumePath::validate_content_addressed_name(name.as_str()).map_err(store_error)?;
    let blob = state.worker_blob(&project, &package, srcmd5, &name).await?;
    let path = blob_path(&package, &blob.md5, &name)?;
    serve_blob(
        state.volume(),
        &path,
        &blob.md5,
        Some((&blob.sha256, blob.size)),
        method,
        &headers,
    )
    .await
    .map_err(Into::into)
}

async fn serve_blob(
    volume: &Volume,
    path: &VolumePath,
    md5: &Md5,
    expected: Option<(&Sha256, u64)>,
    method: Method,
    headers: &HeaderMap,
) -> Result<Response, ApiError> {
    let reader = volume.open_object(path).await.map_err(store_error)?;
    if let Some((_, size)) = expected
        && reader.len() != size
    {
        tracing::error!(%md5, expected_size = size, actual_size = reader.len(), "source blob size differs from persisted tree");
        return Err(ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "size_mismatch",
            "stored source file disagrees with source metadata",
        ));
    }
    let read = BlobRead::new(
        if method == Method::HEAD {
            ReadMethod::Head
        } else {
            ReadMethod::Get
        },
        headers,
        reader.len(),
        md5,
        expected.map(|(digest, _)| digest),
    )?;
    let mtime = if expected.is_none() {
        Some(HeaderValue::from(unix_seconds(reader.mtime())?))
    } else {
        None
    };
    let body = match read.selection() {
        ReadSelection::Head => Body::empty(),
        ReadSelection::Body { offset, length } => {
            Body::from_stream(reader.range(offset, length).await.map_err(store_error)?)
        }
    };
    let mut response = read.into_response(body);
    if let Some(mtime) = mtime {
        response.headers_mut().insert(SOURCE_MTIME, mtime);
    }
    Ok(response)
}

fn unix_seconds(time: SystemTime) -> Result<u64, ApiError> {
    time.duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "invalid_source_mtime",
                "source file modification time precedes the Unix epoch",
            )
        })
}

pub(super) fn package_dir(package: &PackageName) -> Result<VolumePath, ApiError> {
    SOURCE_ROOT.join(package.as_str()).map_err(store_error)
}

pub(crate) fn blob_path(
    package: &PackageName,
    md5: &Md5,
    name: &FileName,
) -> Result<VolumePath, ApiError> {
    let md5 = u128::from_str_radix(md5.as_str(), 16).expect("model MD5 is exactly 32 hex digits");
    package_dir(package)?
        .content_addressed(md5.to_be_bytes(), name.as_str())
        .map_err(store_error)
}

fn expected_digest(headers: &HeaderMap) -> Result<Option<[u8; 32]>, ApiError> {
    let mut values = headers.get_all(REPR_DIGEST).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    let invalid = || {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_repr_digest",
            "expected one sha-256 Repr-Digest value",
        )
    };
    if values.next().is_some() {
        return Err(invalid());
    }
    let value = value.to_str().map_err(|_| invalid())?;
    decode_repr_digest(value).map(Some).map_err(|_| invalid())
}

pub(crate) fn lower_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        hex.push(char::from(DIGITS[usize::from(byte >> 4)]));
        hex.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    hex
}

pub(super) fn invalid_path(_: PathRejection) -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "invalid_path",
        "invalid source path",
    )
}

pub(super) fn store_error(error: StoreError) -> ApiError {
    let (status, code, message) = match error {
        StoreError::NotFound => (
            StatusCode::NOT_FOUND,
            "blob_not_found",
            "source blob not found",
        ),
        StoreError::InvalidPath => (
            StatusCode::BAD_REQUEST,
            "invalid_path",
            "invalid source path",
        ),
        StoreError::ObjectTooLarge => (
            StatusCode::PAYLOAD_TOO_LARGE,
            "object_too_large",
            "source blob exceeds the size limit",
        ),
        StoreError::InsufficientSpace => (
            StatusCode::INSUFFICIENT_STORAGE,
            "insufficient_space",
            "source volume has insufficient space",
        ),
        StoreError::Collision => (
            StatusCode::CONFLICT,
            "md5_collision",
            "different content already uses this MD5 address",
        ),
        _ => {
            tracing::error!(%error, "source volume operation failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "storage_error",
                "source volume operation failed",
            )
        }
    };
    ApiError::new(status, code, message)
}
