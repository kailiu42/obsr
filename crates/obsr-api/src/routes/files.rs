mod links;
mod params;
pub(super) mod revision;
pub(crate) mod special;

use std::{io, str};

use axum::{
    Extension, Router,
    body::Body,
    extract::{
        DefaultBodyLimit, FromRequest, Path, Request, State,
        rejection::{ExtensionRejection, PathRejection},
    },
    http::{HeaderMap, HeaderValue, StatusCode, Uri, header},
    response::Response,
    routing::{get, put},
};
use bytes::Bytes;
use futures_util::{TryStreamExt, stream};
use obsr_backend::source::{
    BlobInfo, BlobRead, ByteRange, CommitOptions, FileDownload, FileListCommit, ReadOptions,
    SourceErrorKind, SourceServiceError, SourceStream, UploadFile, UploadTarget,
};
use obsr_db::source::project_services::NewProjectService;
use obsr_db::source::revisions::{PgSources, SourceRepository};
use obsr_model::service::{MAX_SERVICE_BYTES, ServiceMark};
use obsr_model::types::{FileName, Login, Md5, PackageName, ProjectName, Rev, RevSpec, SrcMd5};
use obsr_model::xml::{
    Directory, RevisionList,
    directory::{DirectoryItem, DirectorySource},
};

use crate::{
    app::AppState,
    auth::Principal,
    authz::{Authorized, Denial, LockMode, ModifyPackage, ModifyProject, Subject},
    error::ApiError,
    source::{api_ok, backend_ok, invalid, layers, meta, scm, services, unsupported},
    xml,
};

use params::SourceQuery;
pub(crate) use params::{binary_flag, byte_range, read_options};

const PACKAGE: &str = "/source/{project}/{package}";
const FILE: &str = "/source/{project}/{package}/{file}";
const PROJECT_PACKAGE: &str = "_project";
const SERVICE_FILE: &str = "_service";

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route(PACKAGE, get(package))
        .route("/source/{project}/{package}/_history", get(history))
        .route(FILE, get(download).delete(delete))
}

pub(crate) fn uploads() -> Router<AppState> {
    Router::new().route(FILE, put(upload))
}

async fn package(
    State(state): State<AppState>,
    path: Result<Path<(String, String)>, PathRejection>,
    subject: Result<Extension<Subject>, ExtensionRejection>,
    uri: Uri,
) -> Result<Response, ApiError> {
    let Path((project, package)) = path.map_err(|_| ApiError::missing())?;
    let Extension(subject) = subject.map_err(ApiError::internal)?;
    let (project, package) = names(project, package)?;
    authorize_read(&state, &subject, &project, &package).await?;

    let query = SourceQuery::parse_file_read(&uri)?;
    for (present, option) in [
        (query.deleted.is_some(), "deleted"),
        (query.emptylink.is_some(), "emptylink"),
        (query.view.is_some(), "view"),
    ] {
        if present {
            return Err(unsupported(option));
        }
    }
    let directory = read_directory(
        &state,
        &subject,
        &project,
        &package,
        query.read(),
        passthrough_error,
    )
    .await?;
    directory_response(directory)
}

/// Read a source-authorized package and check every link target before
/// returning file names, checksums or expansion metadata to either API.
pub(crate) async fn read_directory(
    state: &AppState,
    subject: &Subject,
    project: &ProjectName,
    package: &PackageName,
    selection: SourceRead,
    map_error: impl FnOnce(SourceServiceError) -> ApiError,
) -> Result<Directory, ApiError> {
    if let Some(flat) = layers::FlatPackage::select(
        state,
        subject,
        project,
        package,
        selection.rev.as_deref(),
        &selection.options,
    )
    .await?
    {
        return flat.directory(state, project, package).await;
    }
    let options = selection.standard()?;
    let mut directory = state
        .sources
        .list_files(project, package, &options)
        .await
        .map_err(map_error)?;
    let target = links::authorize(state, subject, &directory, &options).await?;
    sanitize_link_errors(&mut directory, target);
    Ok(directory)
}

async fn history(
    State(state): State<AppState>,
    path: Result<Path<(String, String)>, PathRejection>,
    subject: Result<Extension<Subject>, ExtensionRejection>,
    uri: Uri,
) -> Result<Response, ApiError> {
    let Path((project, package)) = path.map_err(|_| ApiError::missing())?;
    let Extension(subject) = subject.map_err(ApiError::internal)?;
    let (project, package) = names(project, package)?;
    authorize_read(&state, &subject, &project, &package).await?;

    let query = SourceQuery::parse_file_read(&uri)?;
    if query.deleted.is_some() {
        return Err(unsupported("deleted"));
    }
    if query.rev.is_some() && query.startbefore.is_some() {
        return Err(invalid("startbefore"));
    }
    let meta = query.meta.unwrap_or_default();
    if !meta && package.as_str() != PROJECT_PACKAGE {
        let scope = state.authz.project(&subject, &project).await?;
        if layers::is_layer(&state, scope.id()).await? {
            scope.source_access()?;
            return revision::history_response(&RevisionList::default());
        }
    }
    if query
        .revision()
        .is_some_and(|rev| rev.parse::<RevSpec>().is_err())
    {
        return Err(invalid("query"));
    }
    let mut history = if meta {
        revision::meta_history(&state, &project, &package).await?
    } else {
        state.sources.history(&project, &package).await?
    };
    if let Some(rev) = query.rev.as_ref() {
        let value = rev.as_str();
        if let Ok(digest) = value.parse::<SrcMd5>() {
            history
                .revisions
                .retain(|revision| revision.srcmd5 == digest);
        } else if let Ok(rev) = value.parse::<u64>().map(Rev::new) {
            history.revisions.retain(|revision| revision.rev == rev);
        } else {
            return Err(invalid("rev"));
        }
    } else if let Some(before) = query.startbefore {
        history
            .revisions
            .retain(|revision| revision.rev.get() < before);
    }
    if let Some(limit) = query.limit {
        let drop_count = history.revisions.len().saturating_sub(limit);
        history.revisions.drain(..drop_count);
    }
    revision::history_response(&history)
}

async fn download(
    State(state): State<AppState>,
    path: Result<Path<(String, String, String)>, PathRejection>,
    subject: Result<Extension<Subject>, ExtensionRejection>,
    uri: Uri,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let Path((project, package, file)) = path.map_err(|_| ApiError::missing())?;
    let Extension(subject) = subject.map_err(ApiError::internal)?;
    let (project, package) = names(project, package)?;
    if is_project_service(&package, &file) {
        services::read_project(&state, &subject, &project).await?;
    } else {
        authorize_read(&state, &subject, &project, &package).await?;
    }
    let query = SourceQuery::parse_file_read(&uri)?;
    if query.deleted.unwrap_or_default() {
        return Err(unsupported("deleted"));
    }
    if query.view.is_some() {
        return Err(unsupported("view"));
    }
    let download = open_source_file(
        &state,
        &subject,
        (&project, &package, file),
        query.read(),
        byte_range(&headers),
        passthrough_error,
    )
    .await?;
    download_response(download)
}

/// Preserves layer-specific selectors until the project role is known.
pub(crate) struct SourceRead {
    pub(crate) rev: Option<String>,
    pub(crate) options: ReadOptions,
}

impl SourceRead {
    fn standard(self) -> Result<ReadOptions, ApiError> {
        let rev = self
            .rev
            .map(|value| value.try_into())
            .transpose()
            .map_err(|_| invalid("query"))?;
        Ok(ReadOptions {
            rev,
            ..self.options
        })
    }
}

/// Open a file after checking every target involved in any selected link expansion.
pub(crate) async fn open_source_file(
    state: &AppState,
    subject: &Subject,
    (project, package, name): (&ProjectName, &PackageName, String),
    selection: SourceRead,
    range: Option<ByteRange>,
    map_error: impl Fn(SourceServiceError) -> ApiError,
) -> Result<FileDownload, ApiError> {
    if let Some(flat) = layers::FlatPackage::select(
        state,
        subject,
        project,
        package,
        selection.rev.as_deref(),
        &selection.options,
    )
    .await?
    {
        return flat.open(state, project, &name, range).await;
    }
    let name = file_name(name)?;
    let mut options = selection.standard()?;
    let select_expansion = links::can_select_expansion(package, &options);
    let generated = select_expansion && options.expand && name.as_str() == "_multibuild";
    let fresh = generated.then(|| subject.uncached());
    let subject = fresh.as_ref().unwrap_or(subject);
    let package_id = if generated {
        Some(
            services::read_package(state, subject, project, package)
                .await?
                .id(),
        )
    } else {
        None
    };
    if select_expansion {
        if let Some(package_id) = package_id
            && matches!(
                options.rev.as_ref().map(|rev| rev.as_str()),
                None | Some("upload")
            )
        {
            // Upload listings say "upload" instead of returning their digest.
            // Select the immutable upload before resolving any effective manifest.
            let mut connection = state.pool.acquire().await.map_err(ApiError::internal)?;
            let digest = PgSources
                .get_upload(&mut connection, package_id)
                .await
                .map_err(ApiError::internal)?;
            options.rev = Some(
                digest
                    .as_ref()
                    .map_or("latest", SrcMd5::as_str)
                    .parse()
                    .map_err(ApiError::internal)?,
            );
        }
        let directory = state
            .sources
            .list_files(project, package, &options)
            .await
            .map_err(&map_error)?;
        links::authorize(state, subject, &directory, &options).await?;
        // Open the authorized tree, not another expansion of a moving HEAD.
        if options.expand
            && let Some(DirectorySource::Digest(digest)) = directory.srcmd5
        {
            options.rev = Some(digest.as_str().parse().map_err(ApiError::internal)?);
            // The backend uses expand to select a service-generated manifest
            // even on a pinned unlinked tree.
            options.expand = generated;
        } else {
            options.expand = false;
        }
        options.linkrev = None;
    }
    let download = state
        .sources
        .open_file(project, package, &name, &options, range)
        .await
        .map_err(map_error)?;
    if let Some(id) = package_id
        && services::read_package(state, subject, project, package)
            .await?
            .id()
            != id
    {
        return Err(services::error(services::stale_candidate()));
    }
    Ok(download)
}

pub(crate) fn download_response(download: FileDownload) -> Result<Response, ApiError> {
    let mut response = Response::new(Body::from_stream(download.body));
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    headers.insert(
        header::CONTENT_LENGTH,
        HeaderValue::from(download.content_length),
    );
    headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    headers.insert(
        header::ETAG,
        HeaderValue::from_str(&format!("\"{}\"", download.md5)).map_err(ApiError::internal)?,
    );
    if let Some(content_range) = download.content_range {
        headers.insert(
            header::CONTENT_RANGE,
            HeaderValue::from_str(&content_range.to_string()).map_err(ApiError::internal)?,
        );
        *response.status_mut() = StatusCode::PARTIAL_CONTENT;
    }
    Ok(response)
}

async fn upload(
    State(state): State<AppState>,
    path: Result<Path<(String, String, String)>, PathRejection>,
    subject: Result<Extension<Subject>, ExtensionRejection>,
    actor: Result<Extension<Principal>, ExtensionRejection>,
    request: Request,
) -> Result<Response, ApiError> {
    let Path((project, package, file)) = path.map_err(|_| ApiError::missing())?;
    let Extension(subject) = subject.map_err(ApiError::internal)?;
    let Extension(actor) = actor.map_err(ApiError::internal)?;
    let (project, package) = names(project, package)?;
    if is_project_service(&package, &file) {
        // Reject unauthorized uploads before consuming the XML. The write
        // rechecks permission under the metadata lock after reading the body.
        let _preflight =
            authorize_project_service(&state, &subject, &project, FileWrite::Store).await?;
        let query = SourceQuery::parse(request.uri())?;
        let body = service_xml_body(&state, request).await?;
        write_project_service(&state, &actor, &project, &query, Some(&body)).await?;
        return Ok(backend_ok());
    }
    let authorized =
        authorize_write(&state, &subject, &project, &package, FileWrite::Store).await?;
    let target = authorized.target();
    let name = file_name(file)?;
    check_upload_name(&name)?;
    let query = SourceQuery::parse(request.uri())?;
    let upload_target = match query.revision() {
        Some("repository") => UploadTarget::Repository,
        Some("upload") => UploadTarget::Upload,
        None => UploadTarget::Commit,
        _ => return Err(invalid("rev")),
    };
    let upload = UploadFile {
        name: &name,
        target: upload_target,
        digest: None,
        commit: query.commit(&actor)?,
    };
    let stream = upload_stream(&state, &subject, target, &upload, request).await?;
    let uploaded = state
        .sources
        .upload_file_authorized(
            &target.project,
            &target.package,
            upload,
            stream,
            &services::Access::for_commit(&state, &subject, target),
        )
        .await
        .map_err(services::error)?;
    let Some(directory) = uploaded.directory else {
        return revision::repository();
    };
    revision::write_response(&state, target.id, &directory).await
}

/// Reject uploads to the pseudo-file reserved for the attribute API.
pub(crate) fn check_upload_name(name: &FileName) -> Result<(), ApiError> {
    if name.as_str() == "_attribute" {
        return Err(unsupported("_attribute"));
    }
    Ok(())
}

/// Authorize a checked-in edit or blob upload without OBS's pseudo-package rules.
pub(crate) async fn authorize_source_edit(
    state: &AppState,
    subject: &Subject,
    project: &ProjectName,
    package: &PackageName,
) -> Result<Authorized<ModifyPackage>, ApiError> {
    let scope = state.authz.package(subject, project, package).await?;
    scope.source_access()?;
    Ok(scope.modify(LockMode::Enforce)?)
}

/// Ingest bytes for a previously authorized edit without changing any source revision.
pub(crate) async fn store_authorized_blob(
    state: &AppState,
    subject: &Subject,
    target: &ModifyPackage,
    name: &FileName,
    user: &Login,
    request: Request,
) -> Result<BlobInfo, ApiError> {
    let upload = UploadFile {
        name,
        target: UploadTarget::Repository,
        digest: None,
        commit: CommitOptions {
            user,
            comment: None,
            request_id: None,
            expected_rev: None,
            deferred: Default::default(),
        },
    };
    let stream = upload_stream(state, subject, target, &upload, request).await?;
    let result = state
        .sources
        .upload_file_authorized(
            &target.project,
            &target.package,
            upload,
            stream,
            &services::Access::new(state, subject),
        )
        .await?;
    Ok(result.blob)
}

/// Stream ordinary uploads and buffer only source XML that must be validated.
pub(crate) async fn upload_stream(
    state: &AppState,
    subject: &Subject,
    target: &ModifyPackage,
    upload: &UploadFile<'_>,
    request: Request,
) -> Result<SourceStream, ApiError> {
    let name = upload.name.as_str();
    if !matches!(name, "_link" | "_aggregate" | SERVICE_FILE) {
        return Ok(Box::pin(
            request
                .into_body()
                .into_data_stream()
                .map_err(io::Error::other),
        ));
    }

    // Only validated XML files need a bounded buffer; keep their original bytes.
    let bytes = match name {
        SERVICE_FILE => service_xml_body(state, request).await?,
        "_aggregate" => bounded_xml_body(state, request, special::MAX_AGGREGATE_BYTES).await?,
        _ => source_xml_body(state, request).await?,
    };
    if name == SERVICE_FILE {
        services::validate_package(&bytes)?;
    } else {
        special::preflight(state, subject, target, upload, &bytes).await?;
    }
    Ok(Box::pin(stream::once(async move { Ok(bytes) })))
}

async fn service_xml_body(state: &AppState, request: Request) -> Result<Bytes, ApiError> {
    bounded_xml_body(state, request, MAX_SERVICE_BYTES).await
}

async fn bounded_xml_body(
    state: &AppState,
    mut request: Request,
    limit: usize,
) -> Result<Bytes, ApiError> {
    DefaultBodyLimit::max(state.max_body_size.min(limit)).apply(&mut request);
    source_xml_body(state, request).await
}

async fn source_xml_body(state: &AppState, request: Request) -> Result<Bytes, ApiError> {
    Bytes::from_request(request, state).await.map_err(|error| {
        if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
            ApiError::body_too_large()
        } else {
            validation_failed("Could not read source XML")
        }
    })
}

async fn delete(
    State(state): State<AppState>,
    path: Result<Path<(String, String, String)>, PathRejection>,
    subject: Result<Extension<Subject>, ExtensionRejection>,
    actor: Result<Extension<Principal>, ExtensionRejection>,
    uri: Uri,
) -> Result<Response, ApiError> {
    let Path((project, package, file)) = path.map_err(|_| ApiError::missing())?;
    let Extension(subject) = subject.map_err(ApiError::internal)?;
    let Extension(actor) = actor.map_err(ApiError::internal)?;
    let (project, package) = names(project, package)?;
    if is_project_service(&package, &file) {
        let query = SourceQuery::parse(&uri)?;
        write_project_service(&state, &actor, &project, &query, None).await?;
        return Ok(api_ok());
    }
    let authorized =
        authorize_write(&state, &subject, &project, &package, FileWrite::Delete).await?;
    let target = authorized.target();
    let name = file_name(file)?;
    let query = SourceQuery::parse(&uri)?;
    state
        .sources
        .delete_file_authorized(
            &target.project,
            &target.package,
            &name,
            query.commit_target()?,
            query.commit(&actor)?,
            &services::Access::for_commit(&state, &subject, target),
        )
        .await
        .map_err(|error| {
            if error.kind != SourceErrorKind::NotFound {
                return services::error(error);
            }
            let summary = if error.code == "unknown_file" {
                format!("file '{name}' does not exist")
            } else {
                error.summary
            };
            ApiError::new(StatusCode::NOT_FOUND, "not_found", summary)
        })?;
    // source_package_controller.rb:143 renders the delete receipt locally.
    Ok(api_ok())
}

fn is_project_service(package: &PackageName, file: &str) -> bool {
    package.as_str() == PROJECT_PACKAGE && file == SERVICE_FILE
}

async fn write_project_service(
    state: &AppState,
    actor: &Principal,
    project: &ProjectName,
    query: &SourceQuery,
    content: Option<&[u8]>,
) -> Result<(), ApiError> {
    let tx = meta::write_lock(state, project).await?;
    let subject = state.authz.subject_uncached(actor).await?;
    let operation = if content.is_some() {
        FileWrite::Store
    } else {
        FileWrite::Delete
    };
    let authorized = authorize_project_service(state, &subject, project, operation).await?;
    if query.revision().is_some() {
        return Err(invalid("rev"));
    }
    if let Some(bytes) = content {
        services::validate_project(state, &subject, bytes).await?;
    }
    state
        .sources
        .put_project_service_definition(
            &authorized.target().name,
            NewProjectService {
                content,
                user_login: query.commit(actor)?.user,
            },
        )
        .await
        .map_err(services::error)?;
    tx.commit().await.map_err(ApiError::internal)
}

async fn authorize_project_service(
    state: &AppState,
    subject: &Subject,
    project: &ProjectName,
    operation: FileWrite,
) -> Result<Authorized<ModifyProject>, ApiError> {
    let scope = state.authz.project(subject, project).await?;
    let authorized = scope
        .modify(LockMode::Enforce)
        .map_err(|denial| match denial {
            Denial::Forbidden | Denial::Locked => ApiError::new(
                StatusCode::FORBIDDEN,
                match operation {
                    FileWrite::Store => "put_file_no_permission",
                    FileWrite::Delete => "delete_file_no_permission",
                },
                "Insufficient permissions to modify the project service definition",
            ),
            denial => ApiError::from(denial),
        })?;
    scm::ensure_writable(state, authorized.target().id, None).await?;
    Ok(authorized)
}

pub(crate) enum PackageWriteCommand {
    Commit,
    CommitFileList,
    DeleteUploadRev,
    RunService,
    MergeService {
        package_id: i64,
        expected_rev: Rev,
        expected_mark: Option<ServiceMark>,
    },
}

pub(crate) struct PackageWriteInput<'a> {
    pub(crate) uri: &'a Uri,
    pub(crate) body: &'a [u8],
    pub(crate) expected_rev: Option<Rev>,
}

/// Runs a file write command after the caller has authorized the package.
pub(crate) async fn package_command(
    state: &AppState,
    actor: &Principal,
    subject: &Subject,
    authorized: &Authorized<ModifyPackage>,
    command: PackageWriteCommand,
    input: PackageWriteInput<'_>,
) -> Result<Response, ApiError> {
    let target = authorized.target();
    let (project, package) = (&target.project, &target.package);
    let query = SourceQuery::parse(input.uri)?;
    let mut options = query.commit(actor)?;
    options.expected_rev = input.expected_rev;
    let access = services::Access::for_commit(state, subject, target);
    match command {
        PackageWriteCommand::Commit => {
            if !matches!(query.revision(), None | Some("upload")) {
                return Err(invalid("rev"));
            }
            let directory = state
                .sources
                .commit_upload_authorized(project, package, options, &access)
                .await
                .map_err(services::error)?;
            revision::write_response(state, target.id, &directory).await
        }
        PackageWriteCommand::CommitFileList => {
            let entries = params::file_list(input.body)?;
            if let Some(entry) = entries
                .iter()
                .find(|entry| entry.name.as_str() == SERVICE_FILE)
            {
                validate_stored_service(state, target, &entry.name, &entry.md5).await?;
            }
            let request = FileListCommit {
                entries,
                validate: query.withvalidate.unwrap_or_default(),
                target: query.commit_target()?,
                commit: options,
            };
            let mut directory = state
                .sources
                .commit_filelist_authorized(project, package, request, &access)
                .await
                .map_err(services::error)?;
            if directory.items.iter().any(is_link_info) {
                match links::authorize(state, subject, &directory, &ReadOptions::default()).await {
                    Ok(target) => sanitize_link_errors(&mut directory, target),
                    // The write succeeded, but its target details are not readable.
                    Err(_) => directory.items.retain(|item| !is_link_info(item)),
                }
            }
            directory_response(directory)
        }
        PackageWriteCommand::DeleteUploadRev => {
            if input.expected_rev.is_some() {
                state
                    .sources
                    .delete_upload_authorized(project, package, options, &access)
                    .await
                    .map_err(services::error)?;
            } else {
                state
                    .sources
                    .delete_upload(project, package, options)
                    .await?;
            }
            // source_package_command_controller.rb:373 forwards deleteuploadrev.
            Ok(backend_ok())
        }
        PackageWriteCommand::RunService => {
            services::run(state, subject, authorized, options).await?;
            Ok(backend_ok())
        }
        PackageWriteCommand::MergeService {
            package_id,
            expected_rev,
            expected_mark,
        } => {
            if package_id != target.id {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    "source_service_stale",
                    "source revision or service inputs changed",
                ));
            }
            options.expected_rev = Some(expected_rev);
            let revision =
                services::merge(state, subject, authorized, options, expected_mark.as_ref())
                    .await?;
            revision::committed_response(&revision)
        }
    }
}

/// Validate stored service XML, or return false for a missing blob.
pub(crate) async fn validate_stored_service(
    state: &AppState,
    target: &ModifyPackage,
    name: &FileName,
    md5: &Md5,
) -> Result<bool, ApiError> {
    let request = BlobRead {
        name,
        md5,
        max_len: state.max_body_size.min(MAX_SERVICE_BYTES) as u64,
    };
    match state
        .sources
        .read_blob(&target.project, &target.package, request)
        .await
    {
        Ok(Some(bytes)) => {
            services::validate_package(&bytes)?;
            Ok(true)
        }
        Ok(None) => Ok(false),
        Err(error) if error.code == "blob_too_large" => {
            Err(validation_failed("Source service definition is too large"))
        }
        Err(error) => Err(services::error(error)),
    }
}

fn is_link_info(item: &DirectoryItem) -> bool {
    matches!(item, DirectoryItem::LinkInfo(_))
}

pub(crate) fn read_error(error: SourceServiceError) -> ApiError {
    if error.code == "broken_link" {
        return ApiError::new(
            StatusCode::BAD_REQUEST,
            "broken_link",
            "Could not expand source link",
        );
    }
    error.into()
}

fn passthrough_error(error: SourceServiceError) -> ApiError {
    match error.kind {
        SourceErrorKind::NotFound if error.code == "unknown_revision" => {
            ApiError::backend(StatusCode::NOT_FOUND, "no such revision")
        }
        SourceErrorKind::NotFound => ApiError::backend(StatusCode::NOT_FOUND, error.summary),
        SourceErrorKind::BadRequest
            if matches!(
                error.code.as_str(),
                "source_service_failed" | "source_service_running"
            ) =>
        {
            ApiError::backend_summary(StatusCode::BAD_REQUEST, error.summary)
        }
        _ => read_error(error),
    }
}

pub(crate) fn directory_response(mut directory: Directory) -> Result<Response, ApiError> {
    // The facade emits linkinfo and serviceinfo before the entries, but
    // directory.xsd requires entries first.
    let metadata = directory
        .items
        .iter()
        .take_while(|item| {
            matches!(
                item,
                DirectoryItem::LinkInfo(_) | DirectoryItem::ServiceInfo(_)
            )
        })
        .count();
    directory.items.rotate_left(metadata);
    xml::backend_list_response(&directory, directory.items.is_empty())
}

fn sanitize_link_errors(directory: &mut Directory, target: links::LinkTarget) {
    for item in &mut directory.items {
        if let DirectoryItem::LinkInfo(info) = item
            && let Some(error) = &mut info.error
        {
            info.xsrcmd5 = None;
            // Only preserve the exact fact confirmed for this hop. Other
            // expansion errors can name inaccessible targets further down.
            if target == links::LinkTarget::Missing
                && let (Some(project), Some(package)) = (&info.project, &info.package)
                && *error == format!("{project}/{package}: package '{package}' does not exist")
            {
                continue;
            }
            "Could not expand source link".clone_into(error);
        }
    }
}

fn names(project: String, package: String) -> Result<(ProjectName, PackageName), ApiError> {
    Ok((
        ProjectName::try_from(project).map_err(|_| invalid("project"))?,
        PackageName::try_from(package).map_err(|_| invalid("package"))?,
    ))
}

pub(crate) fn file_name(file: String) -> Result<FileName, ApiError> {
    FileName::try_from(file).map_err(|error| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_file_name_error",
            error.to_string(),
        )
    })
}

async fn authorize_read(
    state: &AppState,
    subject: &Subject,
    project: &ProjectName,
    package: &PackageName,
) -> Result<(), ApiError> {
    if package.as_str() == PROJECT_PACKAGE {
        state.authz.project(subject, project).await?;
    } else {
        state
            .authz
            .package(subject, project, package)
            .await?
            .source_access()?;
    }
    Ok(())
}

enum FileWrite {
    Store,
    Delete,
}

impl FileWrite {
    fn forbidden(self, project: &ProjectName, package: &PackageName) -> ApiError {
        match self {
            Self::Store => ApiError::new(
                StatusCode::FORBIDDEN,
                "put_file_no_permission",
                format!(
                    "Insufficient permissions to store file in package {package}, project {project}"
                ),
            ),
            Self::Delete => ApiError::new(
                StatusCode::FORBIDDEN,
                "delete_file_no_permission",
                "Insufficient permissions to delete file",
            ),
        }
    }
}

async fn authorize_write(
    state: &AppState,
    subject: &Subject,
    project: &ProjectName,
    package: &PackageName,
    operation: FileWrite,
) -> Result<Authorized<ModifyPackage>, ApiError> {
    if package.as_str() == PROJECT_PACKAGE {
        state.authz.project(subject, project).await?;
        return Err(operation.forbidden(project, package));
    }
    let authorized = state
        .authz
        .package(subject, project, package)
        .await?
        .modify(LockMode::Enforce)
        .map_err(|denial| match denial {
            Denial::Forbidden | Denial::Locked => operation.forbidden(project, package),
            denial => ApiError::from(denial),
        })?;
    let target = authorized.target();
    scm::ensure_writable(state, target.project_id, Some(target.id)).await?;
    Ok(authorized)
}

fn xml_input(bytes: &[u8]) -> Result<&str, ApiError> {
    str::from_utf8(bytes).map_err(|_| validation_failed("Source XML is not UTF-8"))
}

fn parse_xml<'a, T>(input: &'a str) -> Result<T, ApiError>
where
    T: serde::Deserialize<'a> + serde::Serialize,
{
    obsr_model::xml::from_str_strict(input).map_err(|_| validation_failed("Invalid source XML"))
}

fn validation_failed(summary: &'static str) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, "validation_failed", summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use links::LinkTarget;
    use obsr_model::xml::directory::LinkInfo;

    #[test]
    fn only_confirmed_immediate_target_errors_are_public() {
        let missing = "P/K: package 'K' does not exist";
        let generic = "Could not expand source link";
        for (target, error, expected) in [
            (LinkTarget::Missing, missing, missing),
            (LinkTarget::Authorized, missing, generic),
            (
                LinkTarget::Missing,
                "Other/K: package 'K' does not exist",
                generic,
            ),
            (
                LinkTarget::Missing,
                "P/J: package 'J' does not exist",
                generic,
            ),
        ] {
            let mut directory = Directory {
                items: vec![DirectoryItem::LinkInfo(LinkInfo {
                    project: Some("P".parse().expect("project")),
                    package: Some("K".parse().expect("package")),
                    error: Some(error.into()),
                    xsrcmd5: Some(revision::EMPTY_SRCMD5.parse().expect("empty digest")),
                    ..LinkInfo::default()
                })],
                ..Directory::default()
            };
            sanitize_link_errors(&mut directory, target);
            let DirectoryItem::LinkInfo(info) = &directory.items[0] else {
                unreachable!()
            };
            assert_eq!(info.error.as_deref(), Some(expected));
            assert_eq!(info.xsrcmd5, None);
        }
    }
}
