use std::collections::{HashMap, HashSet};

use axum::{
    Extension,
    body::Body,
    extract::{Path, RawQuery, State, rejection::PathRejection},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::Response,
};
use obsr_backend::{BackendErrorKind, ByteRange, Download, source};
use obsr_db::build::binaries::{BinaryFile, BinaryKind, FullBinary};
use obsr_model::{
    types::{Arch, FileName, MultibuildName, PackageName, Producer, ProjectName, Prpa, RepoName},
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
    authz::{PackageScope, ProjectScope, Subject},
    build::{
        access::{
            package_file_visible, package_filter, package_source_access, source_package,
            visible_file,
        },
        reads,
    },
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
    with_visible_scope(state, subject, target, package, |project, _| check(project)).await
}

async fn with_visible_scope<T>(
    state: &AppState,
    subject: &Subject,
    target: &Prpa,
    package: Option<&MultibuildName>,
    check: impl FnOnce(&ProjectScope<'_>, Option<&PackageScope<'_>>) -> Result<T, ApiError>,
) -> Result<T, ApiError> {
    if let Some(package) = package {
        let name = source_package(package)?;
        let scope = state
            .authz
            .package(subject, target.project(), &name)
            .await?;
        check(scope.project(), Some(&scope))
    } else {
        let scope = state.authz.project(subject, target.project()).await?;
        check(&scope, None)
    }
}

struct ArtifactAccess<'a> {
    state: &'a AppState,
    subject: &'a Subject,
    target: &'a Prpa,
    // For _repository this covers direct uploads only. Built files inherit
    // their own producer's source policy, not the upload policy.
    source: bool,
}

impl<'a> ArtifactAccess<'a> {
    async fn authorize<T>(
        state: &'a AppState,
        subject: &'a Subject,
        target: &'a Prpa,
        package: Option<&MultibuildName>,
        check: impl FnOnce(&ProjectScope<'_>) -> Result<T, ApiError>,
    ) -> Result<(Self, i64, T), ApiError> {
        with_visible_scope(state, subject, target, package, |project, scope| {
            let result = check(project)?;
            let source = match scope {
                Some(scope) => package_source_access(scope)?,
                None => project.can_read_uploaded_sources()?,
            };
            Ok((
                Self {
                    state,
                    subject,
                    target,
                    source,
                },
                project.id(),
                result,
            ))
        })
        .await
    }

    async fn visible(
        &self,
        entry: &FullBinary,
        sources: &mut HashMap<PackageName, bool>,
    ) -> Result<bool, ApiError> {
        if visible_file(entry.binary.file.filename.as_str(), false)
            && visible_file(entry.name.as_str(), false)
        {
            return Ok(true);
        }
        let Producer::Package(package) = &entry.binary.package else {
            return Ok(self.source);
        };
        let source = source_package(package)?;
        if let Some(&allowed) = sources.get(&source) {
            return Ok(allowed);
        }
        let scope = self
            .state
            .authz
            .package(self.subject, self.target.project(), &source)
            .await?;
        let allowed = package_source_access(&scope)?;
        sources.insert(source, allowed);
        Ok(allowed)
    }
}

pub(crate) async fn list(
    State(state): State<AppState>,
    Extension(subject): Extension<Subject>,
    path: Result<Path<ListPath>, PathRejection>,
    RawQuery(raw): RawQuery,
) -> Result<Response, ApiError> {
    let (target, package) = ListPath::parse(path)?;
    let (access, id, selection) =
        ArtifactAccess::authorize(&state, &subject, &target, package.as_ref(), |scope| {
            let selection = cpio_selection(raw.as_deref())?;
            if selection.is_some() {
                scope.download_binaries(Some(target.repository()), Some(target.arch()))?;
            }
            Ok(selection)
        })
        .await?;
    if let Some(query) = selection {
        super::repository::check_target(&state, id, &target).await?;
        return cpio(&access, package.as_ref(), query).await;
    }
    let backend = reads(&state)?;
    let binaries = if let Some(package) = package {
        let files = backend.list_binaries(&target, &package).await?;
        let visible = package_filter(access.source, &files);
        files
            .into_iter()
            .filter(|binary| visible(binary.file.filename.as_str()))
            .map(|binary| binary_file(binary.file))
            .collect()
    } else {
        repository_files(&access, backend.list_repository(&target).await?).await?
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
    access: &ArtifactAccess<'_>,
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
    let target = access.target;
    let backend = reads(access.state)?;
    let body = if let Some(package) = package {
        let mut binaries: Vec<FileName> = names(&mut query, "binary")?;
        if !access.source || !binaries.is_empty() {
            let files = backend.list_binaries(target, package).await?;
            let visible = package_filter(access.source, &files);
            let allowed = files
                .into_iter()
                .map(|row| row.file.filename)
                .filter(|name| visible(name.as_str()));
            if binaries.is_empty() {
                binaries = allowed.collect();
            } else {
                let allowed: HashSet<_> = allowed.collect();
                binaries.retain(|name| allowed.contains(name));
            }
            if binaries.is_empty() {
                return Ok(empty_cpio());
            }
        }
        backend.open_package_cpio(target, package, &binaries).await
    } else {
        let mut binaries: Vec<String> = names(&mut query, "binary")?;
        let entries = backend.list_repository(target).await?;
        let built = built_paths(&entries);
        let mut sources = HashMap::new();
        let mut denied = HashSet::new();
        let all = binaries.is_empty();
        let requested: HashSet<_> = binaries.iter().map(String::as_str).collect();
        let mut selected = Vec::new();
        for entry in &entries {
            let BinaryKind::Package(header) = &entry.binary.file.kind else {
                continue;
            };
            if !all && !requested.contains(header.name.as_str()) {
                continue;
            }
            if shadowed(entry, &built) || !access.visible(entry, &mut sources).await? {
                denied.insert(header.name.as_str());
            } else if all {
                selected.push(header.name.clone());
            }
        }
        if all {
            selected.sort_unstable();
            binaries = selected;
        }
        // Preserve missing names for the shard's .errors member, and keep
        // repeated requests in osc order. Never turn a denial into "all".
        binaries.retain(|name| !denied.contains(name.as_str()));
        if binaries.is_empty() {
            return Ok(empty_cpio());
        }
        backend
            .open_repository_cpio(target, &binaries, &modules)
            .await
    }
    .map_err(|error| match error.kind() {
        BackendErrorKind::InvalidInput => invalid("cpio"),
        _ => error.into(),
    })?;
    Ok(stream_cpio(Body::from_stream(body)))
}

fn empty_cpio() -> Response {
    // SVR4 newc trailer, including name terminator and four-byte alignment.
    const TRAILER: &[u8; 124] = b"07070100000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000b00000000TRAILER!!!\0\0\0\0";
    stream_cpio(Body::from(TRAILER.as_slice()))
}

fn stream_cpio(body: Body) -> Response {
    let mut response = Response::new(body);
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-cpio"),
    );
    response
}

fn built_paths(entries: &[FullBinary]) -> HashSet<&FileName> {
    entries
        .iter()
        .filter(|entry| matches!(entry.binary.package, Producer::Package(_)))
        .map(FullBinary::listed_name)
        .collect()
}

fn shadowed(entry: &FullBinary, built: &HashSet<&FileName>) -> bool {
    entry.binary.package == Producer::Volatile && built.contains(entry.listed_name())
}

fn package_name(entry: &FullBinary) -> &str {
    match &entry.binary.file.kind {
        BinaryKind::Package(header) => &header.name,
        BinaryKind::Other => entry.name.as_str(),
    }
}

async fn repository_files(
    access: &ArtifactAccess<'_>,
    mut entries: Vec<FullBinary>,
) -> Result<Vec<Binary>, ApiError> {
    // bs_repserver uses `sort keys %names`, not the suffixed :full names.
    entries.sort_by(|a, b| package_name(a).cmp(package_name(b)));
    let built = built_paths(&entries);
    let mut sources = HashMap::new();
    let mut files = Vec::with_capacity(entries.len());
    for entry in &entries {
        if !shadowed(entry, &built) && access.visible(entry, &mut sources).await? {
            let file = &entry.binary.file;
            files.push(binary_metadata(
                entry.listed_name().clone(),
                file.size,
                file.mtime,
            ));
        }
    }
    Ok(files)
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
    let (access, id, ()) = ArtifactAccess::authorize(
        &state,
        &subject,
        &file.target,
        file.package.as_ref(),
        |scope| {
            scope.download_binaries(Some(file.target.repository()), Some(file.target.arch()))?;
            Ok(())
        },
    )
    .await?;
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
    let missing = || {
        let summary = if file.package.is_some() {
            format!("{name}: No such file or directory")
        } else {
            format!("no such binary '{name}'")
        };
        ApiError::backend(StatusCode::NOT_FOUND, summary)
    };
    let map_error = |error: crate::build::BuildReadError| {
        if error.kind() == BackendErrorKind::NotFound {
            missing()
        } else {
            error.into()
        }
    };
    if let Some(package) = &file.package {
        if !package_file_visible(&state, &file.target, package, name, access.source).await? {
            return Err(missing());
        }
        let download = backend
            .open_binary(&file.target, package, &file.file, range)
            .await
            .map_err(map_error)?;
        return stream_download(download, build_content_type(name));
    }

    // Resolve against :full before contacting storage: a shard also serves
    // older uploads by filename, even when they no longer belong to :full.
    let entries = backend.list_repository(&file.target).await?;
    let entry = selected_file(&entries, &file.file).ok_or_else(missing)?;
    if !access.visible(entry, &mut HashMap::new()).await? {
        return Err(missing());
    }
    let resolved = backend
        .open_repository_file(&file.target, entry.listed_name(), range)
        .await
        .map_err(map_error)?;
    let download = resolved.download;
    let size = download
        .content_range
        .map_or(download.len, |range| range.complete_length);
    // The shard pins an inode on open. A replacement between selection and
    // open must not substitute a different file under the same public path.
    let digest = download
        .etag
        .as_deref()
        .and_then(|tag| tag.strip_prefix('"')?.strip_suffix('"'));
    if &resolved.name != entry.listed_name()
        || size != entry.binary.file.size
        || digest != Some(entry.binary.file.sha256.as_str())
    {
        return Err(missing());
    }
    stream_download(download, build_content_type(resolved.name.as_str()))
}

fn selected_file<'a>(entries: &'a [FullBinary], name: &FileName) -> Option<&'a FullBinary> {
    let by_path = |path: &FileName| {
        entries
            .iter()
            .filter(|entry| entry.listed_name() == path)
            .min_by_key(|entry| entry.binary.package == Producer::Volatile)
    };
    if let Some(entry) = by_path(name) {
        return Some(entry);
    }
    // A header alias must be unique and point to the advertised path's winner.
    let mut aliases = entries.iter().filter(|entry| {
        matches!(&entry.binary.file.kind, BinaryKind::Package(header) if header.name == name.as_str())
    });
    let entry = aliases.next()?;
    (aliases.next().is_none() && by_path(entry.listed_name())?.binary.id == entry.binary.id)
        .then_some(entry)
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
