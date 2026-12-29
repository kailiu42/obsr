mod attempt_log;
mod followup;
mod yocto;

use std::fmt::Display;

use axum::Router;
use axum::body::Body;
use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response, Result};
use axum::routing::get;
use obsr_db::build::binaries::{Binary, BinaryRepository, PgBinaries};
use obsr_db::build::jobs::{BuildJobRepository, BuildJobState, JobLease, PgBuildJobs};
use obsr_db::build::meta::{BuildMetaContents, BuildMetaRepository, PgBuildMeta};
use obsr_db::build::scc::{SccError, ledger, roots, views};
use obsr_db::build::success_meta::{PgSuccessMeta, SuccessMetaRepository};
use obsr_db::build::{BuildError, Target, describe_target, resolve_target};
use obsr_db::source::projects::{PgProjects, ProjectRepository};
use obsr_filestore::layout::RepoLayout;
use obsr_filestore::{ObjectReader, StoreError, VolumePath};
use obsr_model::types::{
    Arch, Attempt, FileName, JobId, MultibuildName, Producer, ProjectName, Prpa, RepoName, Sha256,
};
use obsr_proto::capability::StorageAccess;
use obsr_storage_client::routes::{
    BUILD_META_PATH, FULL_SOLV_PATH, GENBUILDREQS_PATH, JOB_LOG_PATH, PACKAGE_LOG_PATH,
    REPO_BINARY_PATH, REPOSITORY_BINARY_PATH, WORKER_BINARY_PATH,
};
use obsr_storage_client::server::auth::{AuthError, ServiceCaller, WorkerCaller};
use obsr_storage_client::server::response::{ApiError, BlobRead, ReadMethod, ReadSelection};
use obsr_storage_client::v1::{
    BuildMetaKind, LogSelect, OBSR_BINARY_NAME, OBSR_FULL_GENERATION, encode_binary_name,
};
use serde::Deserialize;
use sqlx::PgConnection;
use tokio::sync::{OwnedRwLockReadGuard, OwnedRwLockWriteGuard};

use crate::state::{RepostoreHandle, RepostoreState};

type BinaryRoute = std::result::Result<
    Path<(ProjectName, RepoName, Arch, MultibuildName, FileName)>,
    PathRejection,
>;
type WorkerBinaryRoute =
    std::result::Result<Path<(ProjectName, RepoName, Arch, Producer, FileName)>, PathRejection>;
type FullBinaryRoute =
    std::result::Result<Path<(ProjectName, RepoName, Arch, FileName)>, PathRejection>;
type TargetRoute = std::result::Result<Path<(ProjectName, RepoName, Arch)>, PathRejection>;
type PackageRoute =
    std::result::Result<Path<(ProjectName, RepoName, Arch, MultibuildName)>, PathRejection>;
type JobRoute = std::result::Result<Path<(JobId, Attempt)>, PathRejection>;

pub(crate) fn routes() -> Router<RepostoreHandle> {
    Router::new()
        .merge(attempt_log::routes())
        .merge(yocto::routes())
        .route(REPO_BINARY_PATH, get(package_binary).head(package_binary))
        .route(REPOSITORY_BINARY_PATH, get(full_binary).head(full_binary))
        .route(FULL_SOLV_PATH, get(full_solv))
        .route(PACKAGE_LOG_PATH, get(package_log).head(package_log))
        .route(JOB_LOG_PATH, get(job_log).head(job_log))
        .route(GENBUILDREQS_PATH, get(generated_buildreqs))
        .route(BUILD_META_PATH, get(build_meta))
}

pub(crate) fn worker_routes() -> Router<RepostoreHandle> {
    Router::new()
        .route(WORKER_BINARY_PATH, get(worker_binary).head(worker_binary))
        .merge(followup::routes())
}

async fn package_binary(
    _caller: ServiceCaller,
    State(state): State<RepostoreHandle>,
    path: BinaryRoute,
    method: Method,
    headers: HeaderMap,
) -> Result<Response> {
    let Path((project, repository, arch, package, name)) = path.map_err(invalid_path)?;
    let prpa = Prpa::new(project, repository, arch);
    indexed_binary(
        &state,
        &prpa,
        BinaryView::Package(Producer::from(package)),
        name,
        &method,
        &headers,
    )
    .await
}

async fn worker_binary(
    WorkerCaller(capability): WorkerCaller,
    State(state): State<RepostoreHandle>,
    path: WorkerBinaryRoute,
    method: Method,
    headers: HeaderMap,
) -> Result<Response> {
    let Path((project, repository, arch, producer, name)) = path.map_err(invalid_path)?;
    capability
        .authorize(&StorageAccess::ReadBinary {
            project: project.as_str(),
            repository: repository.as_str(),
            arch: arch.as_str(),
        })
        .map_err(|_| AuthError::Forbidden)?;
    let prpa = Prpa::new(project, repository, arch);
    let (job, attempt, lease_id) = capability.lease();
    let lease = JobLease::from_wire(job, attempt, lease_id).map_err(|_| AuthError::Forbidden)?;
    // The task owns the committed reader pin until the object is open, even if
    // the HTTP request is cancelled during a database or storage operation.
    let task = tokio::spawn(fixed_worker_input(
        state.clone(),
        lease,
        prpa.clone(),
        producer.clone(),
        name.clone(),
    ));
    if let Some((reader, input)) = task.await.map_err(internal_error)?? {
        return serve_file(
            reader,
            &method,
            &headers,
            strong_etag(&input.sha256),
            Some(&input.sha256),
        )
        .await;
    }
    indexed_binary(
        &state,
        &prpa,
        BinaryView::Package(producer),
        name,
        &method,
        &headers,
    )
    .await
}

async fn fixed_worker_input(
    state: RepostoreHandle,
    lease: JobLease,
    prpa: Prpa,
    producer: Producer,
    name: FileName,
) -> Result<Option<(ObjectReader, obsr_storage_client::scc::FixedInput)>> {
    let mut tx = state.db.pool().begin().await.map_err(internal_error)?;
    let location = PgBuildJobs
        .locate(&mut tx, lease.job.id)
        .await
        .map_err(internal_error)?
        .ok_or(AuthError::Forbidden)?;
    let inputs = ledger::inputs_for_worker_download(&mut tx, &location.target, lease)
        .await
        .map_err(|error| -> axum::response::ErrorResponse {
            match error {
                SccError::Stale | SccError::InvalidInput => AuthError::Forbidden.into(),
                error => internal_error(error).into(),
            }
        })?;
    let Some(inputs) = inputs else {
        return Ok(None);
    };
    let actual_pin = roots::pin_reader(&mut tx, &inputs.actual)
        .await
        .map_err(internal_error)?;

    let result = async {
        tx.commit().await.map_err(internal_error)?;
        let inputs = crate::scc::load_inputs(&state, location.repo_shard_id, &inputs.actual)
            .await
            .map_err(internal_error)?;
        let input = inputs
            .into_iter()
            .find(|input| {
                input.prpa == prpa && input.producer == producer && input.filename == name
            })
            .ok_or(AuthError::Forbidden)?;
        let reader = crate::scc::open_input(&state, &input)
            .await
            .map_err(internal_error)?;
        Ok(Some((reader, input)))
    }
    .await;
    let actual_released = roots::release_reader(state.db.pool(), actual_pin)
        .await
        .map_err(internal_error);
    if let Some((_, pin)) = inputs.input_view {
        let mut conn = state.db.pool().acquire().await.map_err(internal_error)?;
        views::release_pin(&mut conn, pin)
            .await
            .map_err(internal_error)?;
    }
    result.and_then(|input| actual_released.map(|_| input).map_err(Into::into))
}

async fn full_binary(
    _caller: ServiceCaller,
    State(state): State<RepostoreHandle>,
    path: FullBinaryRoute,
    method: Method,
    headers: HeaderMap,
) -> Result<Response> {
    let Path((project, repository, arch, name)) = path.map_err(invalid_path)?;
    let prpa = Prpa::new(project, repository, arch);
    indexed_binary(&state, &prpa, BinaryView::Full, name, &method, &headers).await
}

enum BinaryView {
    Package(Producer),
    Full,
}

/// Builds take precedence at their canonical names. Uploads remain accessible
/// by their original filenames even when absent from the `:full` selection.
/// A package header name is an alias for the selected binary's listed filename.
async fn repository_binary(
    conn: &mut PgConnection,
    target: &Target,
    name: FileName,
) -> Result<Option<(Binary, FileName)>, ApiError> {
    let selected = PgBinaries
        .resolve_full(conn, target, std::slice::from_ref(&name))
        .await
        .map_err(internal_error)?;
    if let Some(entry) = selected.into_iter().next()
        && entry.listed_name() == &name
    {
        return Ok(Some((entry.binary, name)));
    }
    if let Some(binary) = PgBinaries
        .find_file(conn, target, &Producer::Volatile, &name)
        .await
        .map_err(internal_error)?
    {
        return Ok(Some((binary, name)));
    }
    let selected = PgBinaries
        .resolve_full_by_package_name(conn, target, name.as_str())
        .await
        .map_err(|error| {
            if matches!(error, BuildError::InvalidInput) {
                tracing::warn!(%error, package_name = %name, "invalid :full package-name selection");
                download_failed()
            } else {
                internal_error(error)
            }
        })?;
    Ok(selected.map(|entry| {
        let listed_name = entry.listed_name().clone();
        (entry.binary, listed_name)
    }))
}

async fn indexed_binary(
    state: &RepostoreState,
    prpa: &Prpa,
    view: BinaryView,
    name: FileName,
    method: &Method,
    headers: &HeaderMap,
) -> Result<Response> {
    let target = local_target(state, prpa).await?;
    let (binary, listed_name, reader) = {
        let _guard = read_view(state, &target).await?;
        let mut conn = state.db.pool().acquire().await.map_err(internal_error)?;
        let (binary, listed_name) = match view {
            BinaryView::Package(producer) => PgBinaries
                .find_file(&mut conn, &target, &producer, &name)
                .await
                .map_err(internal_error)?
                .map(|binary| (binary, None)),
            BinaryView::Full => repository_binary(&mut conn, &target, name)
                .await?
                .map(|(binary, name)| (binary, Some(name))),
        }
        .ok_or_else(not_found)?;
        drop(conn);
        // The :full link is only a projection. Open its producer directly.
        let path = RepoLayout::producer(target.repository_id, &target.arch, &binary.package)
            .and_then(|dir| dir.join(binary.file.filename.as_str()))
            .map_err(store_error)?;
        let reader = match state.volume.open_object(&path).await {
            Err(StoreError::NotFound) => {
                tracing::warn!(binary_id = binary.id, "indexed repository file is absent");
                return Err(view_unavailable().into());
            }
            result => result.map_err(store_error)?,
        };
        (binary, listed_name, reader)
    };

    // Import verified the digest. The fd pins that immutable inode across replacements.
    if reader.len() != binary.file.size {
        tracing::warn!(
            binary_id = binary.id,
            "indexed repository file size differs"
        );
        return Err(view_unavailable().into());
    }
    let etag = strong_etag(&binary.file.sha256);
    let mut response = if listed_name.is_some() && if_none_match(headers, &etag) {
        (StatusCode::NOT_MODIFIED, [(header::ETAG, etag)]).into_response()
    } else {
        serve_file(reader, method, headers, etag, Some(&binary.file.sha256)).await?
    };
    if let Some(listed_name) = listed_name {
        let value = HeaderValue::try_from(encode_binary_name(&listed_name))
            .expect("percent-encoded filenames are ASCII");
        response.headers_mut().insert(OBSR_BINARY_NAME, value);
    }
    Ok(response)
}

#[derive(Deserialize)]
struct LogQuery {
    #[serde(default)]
    which: LogSelect,
}

async fn package_log(
    _caller: ServiceCaller,
    State(state): State<RepostoreHandle>,
    path: PackageRoute,
    query: std::result::Result<Query<LogQuery>, QueryRejection>,
    method: Method,
    headers: HeaderMap,
) -> Result<Response> {
    let Path((project, repository, arch, package)) = path.map_err(invalid_path)?;
    let Query(query) = query.map_err(|_| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_log_selection",
            "expected which=last or which=succeeded",
        )
    })?;
    let prpa = Prpa::new(project, repository, arch);
    let reader = open_repository_file(&state, &prpa, |target| match query.which {
        LogSelect::Last => {
            RepoLayout::package_logfile(target.repository_id, &target.arch, &package)
        }
        LogSelect::LastSucceeded => {
            RepoLayout::success_log(target.repository_id, &target.arch, &package)
        }
    })
    .await?;
    serve_unindexed(reader, &method, &headers).await
}

async fn job_log(
    _caller: ServiceCaller,
    State(state): State<RepostoreHandle>,
    path: JobRoute,
    method: Method,
    headers: HeaderMap,
) -> Result<Response> {
    let Path((job, attempt)) = path.map_err(invalid_path)?;
    let reader = {
        let lock = state.attempt_lock(job, attempt);
        let _guard = lock.read().await;
        let mut conn = state.db.pool().acquire().await.map_err(internal_error)?;
        let location = PgBuildJobs
            .locate(&mut conn, job)
            .await
            .map_err(internal_error)?
            .ok_or_else(not_found)?;
        drop(conn);
        if location.repo_shard_id != state.shard.id.0 {
            return Err(misdirected().into());
        }
        if location.job.attempt != attempt
            || location.committed_lease_id.is_none()
            || !matches!(
                location.state,
                BuildJobState::Signing | BuildJobState::Finished
            )
        {
            return Err(not_found().into());
        }
        let path = RepoLayout::job_file(job, attempt, "logfile").map_err(store_error)?;
        state.volume.open_object(&path).await.map_err(store_error)?
    };
    serve_unindexed(reader, &method, &headers).await
}

async fn generated_buildreqs(
    _caller: ServiceCaller,
    State(state): State<RepostoreHandle>,
    path: PackageRoute,
    method: Method,
    headers: HeaderMap,
) -> Result<Response> {
    let Path((project, repository, arch, package)) = path.map_err(invalid_path)?;
    let prpa = Prpa::new(project, repository, arch);
    let reader = open_repository_file(&state, &prpa, |target| {
        RepoLayout::genbuildreqs(target.repository_id, &target.arch, &package)
    })
    .await?;
    serve_unindexed(reader, &method, &headers).await
}

#[derive(Deserialize)]
struct MetaQuery {
    #[serde(default)]
    kind: BuildMetaKind,
}

async fn build_meta(
    _caller: ServiceCaller,
    State(state): State<RepostoreHandle>,
    path: PackageRoute,
    query: std::result::Result<Query<MetaQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Response> {
    let Path((project, repository, arch, package)) = path.map_err(invalid_path)?;
    let Query(MetaQuery { kind }) = query.map_err(|_| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_meta_kind",
            "expected kind=last or kind=success",
        )
    })?;
    let target = local_target(&state, &Prpa::new(project, repository, arch)).await?;
    let (reader, etag) = {
        let _guard = read_view(&state, &target).await?;
        let mut conn = state.db.pool().acquire().await.map_err(internal_error)?;
        let (contents, md5) = match kind {
            BuildMetaKind::Last => {
                let row = PgBuildMeta
                    .get(&mut conn, &target, &package)
                    .await
                    .map_err(internal_error)?
                    .ok_or_else(not_found)?;
                (row.metadata.contents, row.metadata.meta_md5)
            }
            BuildMetaKind::Success => {
                let mut rows = PgSuccessMeta
                    .get_many(&mut conn, &target, std::slice::from_ref(&package))
                    .await
                    .map_err(internal_error)?;
                let row = rows.remove(&package).ok_or_else(not_found)?;
                (row.metadata.contents, row.metadata.meta_md5)
            }
        };
        drop(conn);

        let etag = strong_etag(md5);
        if if_none_match(&headers, &etag) {
            return Ok((StatusCode::NOT_MODIFIED, [(header::ETAG, etag)]).into_response());
        }
        let size = match contents {
            BuildMetaContents::Inline(text) => return Ok(meta_response(etag, Body::from(text))),
            BuildMetaContents::OnVolume { size } => size,
        };
        let layout = match kind {
            BuildMetaKind::Last => RepoLayout::meta,
            BuildMetaKind::Success => RepoLayout::success_meta,
        };
        let path = layout(target.repository_id, &target.arch, &package).map_err(store_error)?;
        let reader = match state.volume.open_object(&path).await {
            Err(StoreError::NotFound) => {
                tracing::warn!(path = path.as_str(), "indexed build metadata is absent");
                return Err(view_unavailable().into());
            }
            result => result.map_err(store_error)?,
        };
        if reader.len() != size {
            tracing::warn!(
                path = path.as_str(),
                expected = size,
                actual = reader.len(),
                "indexed build metadata size differs"
            );
            return Err(view_unavailable().into());
        }
        (reader, etag)
    };
    let size = reader.len();
    let stream = reader.range(0, size).await.map_err(store_error)?;
    Ok(meta_response(etag, Body::from_stream(stream)))
}

fn meta_response(etag: HeaderValue, body: Body) -> Response {
    (
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            ),
            (header::ETAG, etag),
        ],
        body,
    )
        .into_response()
}

async fn full_solv(
    _caller: ServiceCaller,
    State(state): State<RepostoreHandle>,
    path: TargetRoute,
    method: Method,
    headers: HeaderMap,
) -> Result<Response> {
    let Path((project, repository, arch)) = path.map_err(invalid_path)?;
    let prpa = Prpa::new(project, repository, arch);
    let target = local_target(&state, &prpa).await?;
    let (generation, reader) = {
        let current = {
            let _guard = read_view(&state, &target).await?;
            crate::full::current(&state, &target)
                .await
                .map_err(view_error)?
        };
        if let Some(current) = current {
            current
        } else {
            let writer = state.view_lock(&target).write_owned().await;
            // Publication may have failed while we upgraded the lock.
            let _writer = if state.is_unsettled(&target) {
                drop(writer);
                repair_view(&state, &target).await?
            } else {
                writer
            };
            let generation = crate::full::ensure(&state, &target)
                .await
                .map_err(view_error)?;
            let path =
                RepoLayout::full_solv(target.repository_id, &target.arch).map_err(store_error)?;
            let reader = state.volume.open_object(&path).await.map_err(store_error)?;
            (generation, reader)
        }
    };
    let etag = strong_etag(generation);
    let mut response = if if_none_match(&headers, &etag) {
        let mut response = StatusCode::NOT_MODIFIED.into_response();
        response.headers_mut().insert(header::ETAG, etag);
        response
    } else {
        serve_file(reader, &method, &headers, etag, None).await?
    };
    response
        .headers_mut()
        .insert(OBSR_FULL_GENERATION, HeaderValue::from(generation));
    Ok(response)
}

pub(crate) async fn local_target(state: &RepostoreState, prpa: &Prpa) -> Result<Target, ApiError> {
    local_target_owner(state, prpa)
        .await
        .map(|(target, _)| target)
}

async fn local_target_owner(
    state: &RepostoreState,
    prpa: &Prpa,
) -> Result<(Target, i64), ApiError> {
    let mut conn = state.db.pool().acquire().await.map_err(internal_error)?;
    let project = PgProjects
        .get_by_name(&mut conn, prpa.project())
        .await
        .map_err(internal_error)?
        .ok_or_else(not_found)?;
    if project.repo_shard_id != state.shard.id.0 {
        return Err(misdirected());
    }
    let target = resolve_target(&mut conn, prpa)
        .await
        .map_err(internal_error)?
        .ok_or_else(not_found)?;
    // The name may have been deleted and recreated since the shard assignment lookup.
    let owner = describe_target(&mut conn, &target)
        .await
        .map_err(internal_error)?
        .ok_or_else(not_found)?;
    if owner.project_id != project.id || owner.prpa != *prpa {
        return Err(not_found());
    }
    Ok((target, owner.project_id))
}

async fn open_repository_file(
    state: &RepostoreState,
    prpa: &Prpa,
    path: impl FnOnce(&Target) -> std::result::Result<VolumePath, StoreError>,
) -> Result<ObjectReader> {
    let target = local_target(state, prpa).await?;
    let _guard = read_view(state, &target).await?;
    let path = path(&target).map_err(store_error)?;
    Ok(state.volume.open_object(&path).await.map_err(store_error)?)
}

pub(super) async fn read_view(
    state: &RepostoreState,
    target: &Target,
) -> Result<OwnedRwLockReadGuard<()>> {
    let guard = state.view_lock(target).read_owned().await;
    if !state.is_unsettled(target) {
        return Ok(guard);
    }
    drop(guard);
    let writer = repair_view(state, target).await?;
    Ok(writer.downgrade())
}

/// Enter only after observing an interrupted publication and releasing the view.
/// Another reader may already have repaired it while we waited for the importer.
async fn repair_view(state: &RepostoreState, target: &Target) -> Result<OwnedRwLockWriteGuard<()>> {
    let _import = state.import_lock(target).lock_owned().await;
    let writer = state.view_lock(target).write_owned().await;
    if state.is_unsettled(target) {
        crate::importer::replay_target(state, target)
            .await
            .map_err(view_error)?;
    }
    state.mark_settled(target);
    Ok(writer)
}

fn view_error(error: anyhow::Error) -> Response {
    tracing::warn!(%error, "repository view could not be reconciled");
    view_unavailable()
}

pub(super) async fn serve_unindexed(
    reader: ObjectReader,
    method: &Method,
    headers: &HeaderMap,
) -> Result<Response> {
    let modified = reader.mtime();
    let nanos = modified
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(internal_error)?
        .as_nanos();
    let etag = strong_etag(format_args!(
        "{:x}-{:x}-{nanos:x}",
        reader.ino(),
        reader.len()
    ));
    let mut response = if if_none_match(headers, &etag) {
        (StatusCode::NOT_MODIFIED, [(header::ETAG, etag)]).into_response()
    } else {
        serve_file(reader, method, headers, etag, None).await?
    };
    response.headers_mut().insert(
        header::LAST_MODIFIED,
        HeaderValue::try_from(httpdate::fmt_http_date(modified)).expect("HTTP dates are ASCII"),
    );
    Ok(response)
}

async fn serve_file(
    reader: ObjectReader,
    method: &Method,
    headers: &HeaderMap,
    etag: HeaderValue,
    digest: Option<&Sha256>,
) -> Result<Response> {
    let method = if *method == Method::HEAD {
        ReadMethod::Head
    } else {
        ReadMethod::Get
    };
    let read = BlobRead::with_etag(method, headers, reader.len(), etag, digest)?;
    let body = match read.selection() {
        ReadSelection::Head => Body::empty(),
        ReadSelection::Body { offset, length } => {
            Body::from_stream(reader.range(offset, length).await.map_err(store_error)?)
        }
    };
    Ok(read.into_response(body))
}

fn if_none_match(headers: &HeaderMap, etag: &HeaderValue) -> bool {
    let values = headers.get_all(header::IF_NONE_MATCH);
    let mut values = values.iter();
    let Some(first) = values.next() else {
        return false;
    };
    if first.as_bytes().trim_ascii() == b"*" {
        return values.next().is_none();
    }
    std::iter::once(first)
        .chain(values)
        .any(|value| tag_list_matches(value.as_bytes(), etag.as_bytes()))
}

fn tag_list_matches(value: &[u8], etag: &[u8]) -> bool {
    let matches = |candidate: &[u8]| {
        let candidate = candidate.trim_ascii();
        candidate.strip_prefix(b"W/").unwrap_or(candidate) == etag
    };
    let mut quoted = false;
    let mut start = 0;
    for (index, byte) in value.iter().copied().enumerate() {
        match byte {
            b'"' => quoted = !quoted,
            b',' if !quoted => {
                if matches(&value[start..index]) {
                    return true;
                }
                start = index + 1;
            }
            _ => {}
        }
    }
    matches(&value[start..])
}

fn strong_etag(token: impl Display) -> HeaderValue {
    HeaderValue::try_from(format!("\"{token}\"")).expect("digest and generation tags are ASCII")
}

pub(crate) fn invalid_path(_: PathRejection) -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "invalid_path",
        "invalid repository download path",
    )
}

pub(super) fn not_found() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "not_found",
        "repository download not found",
    )
}

pub(super) fn misdirected() -> ApiError {
    ApiError::new(
        StatusCode::MISDIRECTED_REQUEST,
        "misdirected",
        "request belongs to a different repository shard",
    )
}

fn view_unavailable() -> Response {
    let mut response = ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "view_unavailable",
        "repository view is not ready",
    )
    .into_response();
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    response
}

fn store_error(error: StoreError) -> ApiError {
    match error {
        StoreError::NotFound => not_found(),
        _ => internal_error(error),
    }
}

pub(super) fn internal_error(error: impl Display) -> ApiError {
    tracing::error!(%error, "repository download failed");
    download_failed()
}

fn download_failed() -> ApiError {
    ApiError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "download_failed",
        "repository download failed",
    )
}

#[cfg(test)]
mod tests {
    use super::{HeaderMap, HeaderValue, header, if_none_match, strong_etag};

    #[test]
    fn full_generation_cache_uses_entity_tags_not_comma_delimited_tokens() {
        let current = strong_etag(17);
        let mut headers = HeaderMap::new();
        headers.insert(
            header::IF_NONE_MATCH,
            HeaderValue::from_static(r#""old,*,not-wildcard", W/"16""#),
        );
        assert!(!if_none_match(&headers, &current));
        headers.append(header::IF_NONE_MATCH, HeaderValue::from_static(r#"W/"17""#));
        assert!(if_none_match(&headers, &current));
        headers.insert(header::IF_NONE_MATCH, HeaderValue::from_static("*"));
        assert!(if_none_match(&headers, &current));
    }
}
