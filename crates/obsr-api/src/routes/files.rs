mod links;
mod params;
mod revision;

use std::{io, str};

use axum::{
    Extension, Router,
    body::Body,
    extract::{
        FromRequest, Path, Request, State,
        rejection::{ExtensionRejection, PathRejection},
    },
    http::{HeaderMap, HeaderValue, StatusCode, Uri, header},
    response::Response,
    routing::{get, put},
};
use bytes::Bytes;
use futures_util::{TryStreamExt, stream};
use obsr_backend::source::{
    ByteRange, FileDownload, FileListCommit, ReadOptions, SourceErrorKind, SourceServiceError,
    SourceStream, UploadFile, UploadTarget,
};
use obsr_model::types::{FileName, PackageName, ProjectName, Rev, SrcMd5};
use obsr_model::xml::{
    Constraints, Directory,
    directory::{DirectoryItem, DirectorySource},
};

use crate::{
    app::AppState,
    auth::Principal,
    authz::{Authorized, Denial, LockMode, ModifyPackage, Subject},
    error::ApiError,
    source::{api_ok, backend_ok, invalid, unsupported},
    xml,
};

pub(crate) use links::authorize_stored_link;
use params::SourceQuery;
pub(crate) use params::{binary_flag, byte_range, read_options};

const PACKAGE: &str = "/source/{project}/{package}";
const FILE: &str = "/source/{project}/{package}/{file}";
const PROJECT_PACKAGE: &str = "_project";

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

    let query = SourceQuery::parse(&uri)?;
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
        &query.read(),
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
    options: &ReadOptions,
    map_error: impl FnOnce(SourceServiceError) -> ApiError,
) -> Result<Directory, ApiError> {
    let mut directory = state
        .sources
        .list_files(project, package, options)
        .await
        .map_err(map_error)?;
    let target = links::authorize(state, subject, &directory, options).await?;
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

    let query = SourceQuery::parse(&uri)?;
    if query.deleted.is_some() {
        return Err(unsupported("deleted"));
    }
    if query.rev.is_some() && query.startbefore.is_some() {
        return Err(invalid("startbefore"));
    }
    let mut history = if query.meta.unwrap_or_default() {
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
    authorize_read(&state, &subject, &project, &package).await?;
    let name = file_name(file)?;

    let query = SourceQuery::parse(&uri)?;
    if query.deleted.unwrap_or_default() {
        return Err(unsupported("deleted"));
    }
    if query.view.is_some() {
        return Err(unsupported("view"));
    }
    let download = open_source_file(
        &state,
        &subject,
        (&project, &package, &name),
        query.read(),
        byte_range(&headers),
        passthrough_error,
    )
    .await?;
    download_response(download)
}

/// Open a file after checking every target involved in any selected link expansion.
pub(crate) async fn open_source_file(
    state: &AppState,
    subject: &Subject,
    (project, package, name): (&ProjectName, &PackageName, &FileName),
    mut options: ReadOptions,
    range: Option<ByteRange>,
    map_error: impl Fn(SourceServiceError) -> ApiError,
) -> Result<FileDownload, ApiError> {
    if links::can_select_expansion(package, &options) {
        let directory = state
            .sources
            .list_files(project, package, &options)
            .await
            .map_err(&map_error)?;
        links::authorize(state, subject, &directory, &options).await?;
        // Use exactly the immutable expansion checked above instead of resolving
        // an unpinned link again after its target may have changed.
        if directory
            .items
            .iter()
            .any(|item| matches!(item, DirectoryItem::LinkInfo(info) if info.lsrcmd5.is_some()))
            && let Some(DirectorySource::Digest(digest)) = directory.srcmd5
        {
            options.rev = Some(digest.as_str().parse().map_err(ApiError::internal)?);
        }
        options.expand = false;
        options.linkrev = None;
    }
    state
        .sources
        .open_file(project, package, name, &options, range)
        .await
        .map_err(map_error)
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
    let stream = upload_stream(&state, &subject, target, &name, request).await?;
    let uploaded = state
        .sources
        .upload_file(&target.project, &target.package, upload, stream)
        .await?;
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

/// Stream ordinary uploads and buffer only source XML that must be validated.
pub(crate) async fn upload_stream(
    state: &AppState,
    subject: &Subject,
    target: &ModifyPackage,
    name: &FileName,
    request: Request,
) -> Result<SourceStream, ApiError> {
    if !matches!(name.as_str(), "_link" | "_constraints") {
        return Ok(Box::pin(
            request
                .into_body()
                .into_data_stream()
                .map_err(io::Error::other),
        ));
    }

    // Only validated XML files need a bounded buffer; keep their original bytes.
    let bytes = Bytes::from_request(request, state).await.map_err(|error| {
        if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
            ApiError::body_too_large()
        } else {
            validation_failed("Could not read source XML")
        }
    })?;
    if name.as_str() == "_link" {
        links::authorize_link_xml(state, subject, target, &bytes).await?;
    } else {
        let _: Constraints = parse_xml(xml_input(&bytes)?)?;
    }
    Ok(Box::pin(stream::once(async move { Ok(bytes) })))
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
    let authorized =
        authorize_write(&state, &subject, &project, &package, FileWrite::Delete).await?;
    let target = authorized.target();
    let name = file_name(file)?;
    let query = SourceQuery::parse(&uri)?;
    state
        .sources
        .delete_file(
            &target.project,
            &target.package,
            &name,
            query.commit_target()?,
            query.commit(&actor)?,
        )
        .await
        .map_err(|error| {
            if error.kind != SourceErrorKind::NotFound {
                return error.into();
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

#[derive(Clone, Copy)]
pub(crate) enum PackageWriteCommand {
    Commit,
    CommitFileList,
    DeleteUploadRev,
}

/// Runs a file write command after the caller has authorized the package.
pub(crate) async fn package_command(
    state: &AppState,
    actor: &Principal,
    subject: &Subject,
    target: &ModifyPackage,
    command: PackageWriteCommand,
    uri: &Uri,
    body: &[u8],
) -> Result<Response, ApiError> {
    let (project, package) = (&target.project, &target.package);
    let query = SourceQuery::parse(uri)?;
    let options = query.commit(actor)?;
    match command {
        PackageWriteCommand::Commit => {
            if !matches!(query.revision(), None | Some("upload")) {
                return Err(invalid("rev"));
            }
            links::authorize_staged_link(state, subject, target).await?;
            let directory = state
                .sources
                .commit_upload(project, package, options)
                .await?;
            revision::write_response(state, target.id, &directory).await
        }
        PackageWriteCommand::CommitFileList => {
            let entries = params::file_list(body)?;
            // file_list rejects duplicate names, so at most one _link needs authorization.
            if let Some(entry) = entries.iter().find(|entry| entry.name.as_str() == "_link") {
                authorize_stored_link(state, subject, target, &entry.name, &entry.md5).await?;
            }
            let validate = query.withvalidate.unwrap_or_default();
            if validate {
                let read = ReadOptions {
                    rev: Some("latest".parse().map_err(ApiError::internal)?),
                    ..ReadOptions::default()
                };
                // Storage's hash negotiation can consult the expanded checked-in
                // tree even though the submitted file list itself is unexpanded.
                let current = state
                    .sources
                    .list_files(project, package, &read)
                    .await
                    .map_err(read_error)?;
                links::authorize(state, subject, &current, &read).await?;
            }
            let request = FileListCommit {
                entries,
                validate,
                target: query.commit_target()?,
                commit: options,
            };
            let mut directory = state
                .sources
                .commit_filelist(project, package, request)
                .await?;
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
            state
                .sources
                .delete_upload(project, package, options)
                .await?;
            // source_package_command_controller.rb:373 forwards deleteuploadrev.
            Ok(backend_ok())
        }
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
        _ => read_error(error),
    }
}

fn directory_response(mut directory: Directory) -> Result<Response, ApiError> {
    // The facade emits its optional linkinfo before the entries, but directory.xsd
    // requires the entries first.
    if matches!(directory.items.first(), Some(DirectoryItem::LinkInfo(_))) {
        directory.items.rotate_left(1);
    }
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
    state
        .authz
        .package(subject, project, package)
        .await?
        .modify(LockMode::Enforce)
        .map_err(|denial| match denial {
            Denial::Forbidden | Denial::Locked => operation.forbidden(project, package),
            denial => denial.into(),
        })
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
