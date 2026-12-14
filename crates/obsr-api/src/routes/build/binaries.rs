use std::collections::HashSet;

use axum::{
    Extension,
    body::Body,
    extract::{Path, RawQuery, State, rejection::PathRejection},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::Response,
};
use obsr_backend::{BackendErrorKind, ByteRange, Download, DownloadBody, source};
use obsr_db::build::binaries::{BinaryFile, BinaryKind, FullBinary};
use obsr_model::{
    types::{Arch, FileName, MultibuildName, Producer, ProjectName, Prpa, RepoName},
    xml::{
        WireValue,
        binary::{Binary, BinaryList},
    },
};
use serde::Deserialize;
use time::{OffsetDateTime, format_description::well_known::Rfc2822};

use super::{
    BuildFile, FilePath,
    query::{Query, unsupported},
};
use crate::{
    app::AppState,
    authz::{ProjectScope, Subject},
    build::{access::source_package, reads},
    error::ApiError,
    routes::files,
    source::invalid,
    xml::backend_response,
};

#[derive(Deserialize)]
pub(crate) struct ListPath {
    pub(super) project: ProjectName,
    pub(super) repository: RepoName,
    pub(super) arch: Arch,
    pub(super) package: String,
}

impl ListPath {
    fn parse(
        path: Result<Path<Self>, PathRejection>,
    ) -> Result<(Prpa, Option<MultibuildName>), ApiError> {
        let Path(path) = path.map_err(|_| invalid("path"))?;
        let package = super::build_package(&path.package)?;
        Ok((Prpa::new(path.project, path.repository, path.arch), package))
    }
}

/// Check the source package behind a flavor, or just the project for repository reads.
pub(crate) async fn with_visible_project<T>(
    state: &AppState,
    subject: &Subject,
    target: &Prpa,
    package: Option<&MultibuildName>,
    check: impl FnOnce(&ProjectScope<'_>) -> Result<T, ApiError>,
) -> Result<T, ApiError> {
    if let Some(package) = package {
        let name = source_package(package)?;
        let scope = state
            .authz
            .package(subject, target.project(), &name)
            .await?;
        check(scope.project())
    } else {
        let scope = state.authz.project(subject, target.project()).await?;
        check(&scope)
    }
}

pub(crate) async fn list(
    State(state): State<AppState>,
    Extension(subject): Extension<Subject>,
    path: Result<Path<ListPath>, PathRejection>,
    RawQuery(raw): RawQuery,
) -> Result<Response, ApiError> {
    let (target, package) = ListPath::parse(path)?;
    let (id, selection) =
        with_visible_project(&state, &subject, &target, package.as_ref(), |scope| {
            let selection = cpio_selection(raw.as_deref())?;
            if selection.is_some() {
                scope.download_binaries(Some(target.repository()), Some(target.arch()))?;
            }
            Ok((scope.id(), selection))
        })
        .await?;
    if let Some(query) = selection {
        super::repository::check_target(&state, id, &target).await?;
        return cpio(&state, &target, package.as_ref(), query).await;
    }
    let backend = reads(&state)?;
    let binaries = if let Some(package) = package {
        backend
            .list_binaries(&target, &package)
            .await?
            .into_iter()
            .map(|binary| binary_file(binary.file))
            .collect()
    } else {
        repository_files(backend.list_repository(&target).await?)
    };
    backend_response(&BinaryList {
        package: None,
        binaries,
    })
}

fn cpio_selection(raw: Option<&str>) -> Result<Option<Query>, ApiError> {
    const SWITCHES: &[&str] = &[
        "withmd5",
        "nosource",
        "nometa",
        "noimport",
        "withccache",
        "withannotation",
        "copybuild",
        "aggregatemode",
    ];
    let query = Query::parse(raw, &["view"], &["binary", "module"], SWITCHES)?;
    let archive = match query.one("view") {
        Some("cpio") => true,
        Some(_) => return Err(unsupported("view")),
        None => false,
    };
    for &parameter in SWITCHES {
        if query.one(parameter).is_some() {
            return Err(unsupported(parameter));
        }
    }
    if !archive {
        for parameter in ["binary", "module"] {
            if query.one(parameter).is_some() {
                return Err(unsupported(parameter));
            }
        }
        return Ok(None);
    }
    Ok(Some(query))
}

async fn cpio(
    state: &AppState,
    target: &Prpa,
    package: Option<&MultibuildName>,
    mut query: Query,
) -> Result<Response, ApiError> {
    fn names<T: From<FileName>>(query: &mut Query, parameter: &str) -> Result<Vec<T>, ApiError> {
        query
            .take_many(parameter)
            .into_iter()
            .map(|value| {
                FileName::try_from(value)
                    .map(T::from)
                    .map_err(|_| invalid(parameter))
            })
            .collect()
    }
    // OBS accepts module filters on package requests but only applies them to :full.
    let modules = names(&mut query, "module")?;
    let backend = reads(state)?;
    let body = if let Some(package) = package {
        let binaries = names(&mut query, "binary")?;
        backend.open_package_cpio(target, package, &binaries).await
    } else {
        let binaries = names(&mut query, "binary")?;
        backend
            .open_repository_cpio(target, &binaries, &modules)
            .await
    }
    .map_err(|error| match error.kind() {
        BackendErrorKind::InvalidInput => invalid("cpio"),
        _ => error.into(),
    })?;
    Ok(stream_cpio(body))
}

fn stream_cpio(body: DownloadBody) -> Response {
    let mut response = Response::new(Body::from_stream(body));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-cpio"),
    );
    response
}

fn repository_files(mut entries: Vec<FullBinary>) -> Vec<Binary> {
    fn package_name(entry: &FullBinary) -> &str {
        match &entry.binary.file.kind {
            BinaryKind::Package(header) => &header.name,
            BinaryKind::Other => entry.name.as_str(),
        }
    }

    // bs_repserver uses `sort keys %names`, not the suffixed :full names.
    entries.sort_by(|a, b| package_name(a).cmp(package_name(b)));
    // Downloads prefer a build result over an upload at the same path.
    let built: HashSet<_> = entries
        .iter()
        .filter(|entry| matches!(entry.binary.package, Producer::Package(_)))
        .map(FullBinary::listed_name)
        .collect();
    entries
        .iter()
        .filter(|entry| {
            entry.binary.package != Producer::Volatile || !built.contains(entry.listed_name())
        })
        .map(|entry| {
            let file = &entry.binary.file;
            binary_metadata(entry.listed_name().clone(), file.size, file.mtime)
        })
        .collect()
}

pub(super) fn binary_file(file: BinaryFile) -> Binary {
    binary_metadata(file.filename, file.size, file.mtime)
}

fn binary_metadata(filename: FileName, size: u64, mtime: OffsetDateTime) -> Binary {
    Binary {
        filename,
        md5: None,
        size: Some(WireValue::Value(size)),
        mtime: Some(WireValue::Value(mtime.unix_timestamp().max(0) as u64)),
    }
}

pub(super) async fn download(
    State(state): State<AppState>,
    Extension(subject): Extension<Subject>,
    path: Result<Path<FilePath>, PathRejection>,
    RawQuery(raw): RawQuery,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    // The wildcard also matches percent-encoded spellings of the static route.
    if let Ok(Path(file)) = path.as_ref()
        && file.file == "_buildinfo"
    {
        return super::buildinfo::get(
            State(state),
            Extension(subject),
            path.map(|Path(file)| {
                Path(ListPath {
                    project: file.project,
                    repository: file.repository,
                    arch: file.arch,
                    package: file.package,
                })
            }),
            RawQuery(raw),
            headers,
        )
        .await;
    }
    let file = BuildFile::parse(path)?;
    let id = file.authorize(&state, &subject, |_| Ok(())).await?;
    let name = file.file.as_str();
    let query = Query::parse(raw.as_deref(), &["view"], &[], &[])?;
    if query.one("view").is_some() {
        return Err(unsupported("view"));
    }
    super::repository::check_target(&state, id, &file.target).await?;
    if file.package.is_none() && name == "_buildconfig" {
        return super::buildconfig::response(
            &state,
            file.target.project(),
            file.target.repository(),
            None,
        )
        .await;
    }
    let backend = reads(&state)?;
    let range = byte_range(&headers);
    let opened = if let Some(package) = &file.package {
        backend
            .open_binary(&file.target, package, &file.file, range)
            .await
            .map(|download| (download, build_content_type(name)))
    } else {
        backend
            .open_repository_file(&file.target, &file.file, range)
            .await
            .map(|resolved| {
                (
                    resolved.download,
                    build_content_type(resolved.name.as_str()),
                )
            })
    };
    let (download, content_type) = opened.map_err(|error| {
        if error.kind() != BackendErrorKind::NotFound {
            return error.into();
        }
        let summary = if file.package.is_some() {
            format!("{name}: No such file or directory")
        } else {
            format!("no such binary '{name}'")
        };
        ApiError::backend(StatusCode::NOT_FOUND, summary)
    })?;
    stream_download(download, content_type)
}

fn build_content_type(name: &str) -> &'static str {
    match name {
        "_buildenv" | "_statistics" => "application/xml",
        name => package_content_type(name),
    }
}

pub(crate) fn package_content_type(name: &str) -> &'static str {
    if name.ends_with(".rpm") {
        "application/x-rpm"
    } else if name.ends_with(".deb") {
        "application/x-debian-package"
    } else {
        "application/octet-stream"
    }
}

pub(crate) fn byte_range(headers: &HeaderMap) -> Option<ByteRange> {
    // File downloads share the source endpoint's single-range and If-Range rules.
    files::byte_range(headers).map(|range| match range {
        source::ByteRange::Inclusive { start, end } => ByteRange::Inclusive { start, end },
        source::ByteRange::From(start) => ByteRange::From(start),
        source::ByteRange::Suffix(len) => ByteRange::Suffix(len),
    })
}

pub(crate) fn stream_download(
    download: Download,
    content_type: &'static str,
) -> Result<Response, ApiError> {
    let mut response = Response::new(Body::from_stream(download.body));
    if download.content_range.is_some() {
        *response.status_mut() = StatusCode::PARTIAL_CONTENT;
    }
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(download.len));
    headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if let Some(range) = download.content_range {
        headers.insert(
            header::CONTENT_RANGE,
            HeaderValue::from_str(&range.to_string()).map_err(ApiError::internal)?,
        );
    }
    if let Some(etag) = download.etag {
        headers.insert(
            header::ETAG,
            HeaderValue::try_from(etag).map_err(ApiError::internal)?,
        );
    }
    if let Some(modified) = download.last_modified {
        let mut date = OffsetDateTime::from(modified)
            .format(&Rfc2822)
            .map_err(ApiError::internal)?;
        // The date fields agree with IMF-fixdate, whose UTC marker is "GMT".
        date.truncate(date.len() - "+0000".len());
        date.push_str("GMT");
        headers.insert(
            header::LAST_MODIFIED,
            HeaderValue::try_from(date).map_err(ApiError::internal)?,
        );
    }
    Ok(response)
}
