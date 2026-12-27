mod archive;
mod batches;
mod revalidate;

use std::{
    collections::{HashMap, HashSet},
    io,
    sync::Arc,
    time::SystemTime,
};

use axum::{
    Extension,
    body::Body,
    extract::{Path, RawQuery, State, rejection::PathRejection},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::Response,
};
use bytes::Bytes;
use futures_util::{StreamExt as _, TryStreamExt as _, stream};
use obsr_backend::{
    Backend, BackendErrorKind, ByteRange, ContentRange, Download, DownloadBody, YoctoDownloadKey,
    source,
};
use obsr_db::build::binaries::{BinaryFile, BinaryKind, FullBinary};
use obsr_model::{
    types::{Arch, FileName, MultibuildName, PackageName, Producer, ProjectName, Prpa, RepoName},
    xml::{
        WireValue,
        binary::{Binary, BinaryList},
    },
};
use serde::{Deserialize, Serialize};
use time::{OffsetDateTime, format_description::well_known::Rfc2822};

use super::{
    BuildFile, FilePath,
    query::{Query, unsupported},
};
use crate::{
    app::AppState,
    auth::Principal,
    authz::{Denial, PackageScope, ProjectScope, Subject},
    build::{
        access::{
            YoctoBinaries, YoctoBinary, package_file_visible, package_filter,
            package_source_access, source_package, visible_file, yocto_backend,
            yocto_package_files,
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
                None => match project.source_access() {
                    Ok(()) => true,
                    Err(Denial::SourceAccess) => false,
                    Err(denial) => return Err(denial.into()),
                },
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
    Extension(principal): Extension<Principal>,
    path: Result<Path<ListPath>, PathRejection>,
    RawQuery(raw): RawQuery,
) -> Result<Response, ApiError> {
    let (target, package) = ListPath::parse(path)?;
    if let Some(package) = &package
        && let Some(files) = yocto_package_files(&state, &principal, &target, package)
            .await
            .map_err(uncached_error)?
    {
        return yocto_list(&state, files, raw.as_deref())
            .await
            .map(crate::ui::no_store)
            .map_err(uncached_error);
    }
    let selection = cpio_selection(raw.as_deref());
    let (access, id, selection) =
        ArtifactAccess::authorize(&state, &subject, &target, package.as_ref(), |scope| {
            let selection = selection?;
            if selection.is_some() {
                scope.download_binaries(Some(target.repository()), Some(target.arch()))?;
            }
            Ok(selection)
        })
        .await?;
    if let Some(query) = selection {
        super::repository::check_target(&state, id, &target).await?;
        return cpio(&access, principal, package, query).await;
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

const LIST_SWITCHES: &[&str] = &[
    "withmd5",
    "nosource",
    "nometa",
    "noimport",
    "withccache",
    "withannotation",
    "copybuild",
    "aggregatemode",
];

fn list_query(raw: Option<&str>) -> Result<Query, ApiError> {
    Query::parse(raw, &["view"], &["binary", "module"], LIST_SWITCHES)
}

fn cpio_selection(raw: Option<&str>) -> Result<Option<Query>, ApiError> {
    let query = list_query(raw)?;
    let archive = match query.one("view") {
        Some("cpio") => true,
        Some(_) => return Err(unsupported("view")),
        None => false,
    };
    for &parameter in LIST_SWITCHES {
        if query.one(parameter).is_some() {
            return Err(unsupported(parameter));
        }
    }
    if !archive {
        reject_list_selectors(&query)?;
        return Ok(None);
    }
    Ok(Some(query))
}

fn reject_list_selectors(query: &Query) -> Result<(), ApiError> {
    for parameter in ["binary", "module"] {
        if query.one(parameter).is_some() {
            return Err(unsupported(parameter));
        }
    }
    Ok(())
}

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

#[derive(Serialize)]
#[serde(rename = "binaryversionlist")]
struct BinaryVersions {
    #[serde(rename = "binary", skip_serializing_if = "Vec::is_empty")]
    binaries: Vec<BinaryVersion>,
}

#[derive(Serialize)]
struct BinaryVersion {
    #[serde(rename = "@name")]
    name: FileName,
    #[serde(rename = "@sizek")]
    size_kib: u64,
}

async fn yocto_list(
    state: &AppState,
    mut files: YoctoBinaries,
    raw: Option<&str>,
) -> Result<Response, ApiError> {
    let mut query = list_query(raw)?;
    let view = match query.one("view") {
        None => {
            for &parameter in LIST_SWITCHES {
                if query.one(parameter).is_some() {
                    return Err(unsupported(parameter));
                }
            }
            reject_list_selectors(&query)?;
            let mut binaries = Vec::with_capacity(files.files.len());
            for file in std::mem::take(&mut files.files) {
                let mtime = files.mtime(state, &file).await?;
                binaries.push(Binary {
                    filename: file.filename,
                    md5: None,
                    size: Some(WireValue::Value(file.size)),
                    mtime: mtime.map(wire_mtime),
                });
            }
            return backend_response(&BinaryList {
                package: None,
                binaries,
            });
        }
        Some("cpio") => true,
        Some("binaryversions") => false,
        Some(_) => return Err(unsupported("view")),
    };
    for &parameter in LIST_SWITCHES {
        if query.one(parameter).is_some()
            && !matches!(parameter, "nosource" | "noimport")
            && !(parameter == "withccache" && view)
        {
            return Err(unsupported(parameter));
        }
    }
    let _: Vec<FileName> = names(&mut query, "module")?;
    let selected: HashSet<_> = names::<FileName>(&mut query, "binary")?
        .into_iter()
        .collect();
    if query.flag("nosource") {
        files.filter_sources();
    }
    files.files.retain(|file| {
        let name = file.filename.as_str();
        (selected.is_empty() || selected.contains(&file.filename))
            && (!query.flag("noimport") || !name.starts_with("::import::"))
            && (!view
                || (!matches!(name, "logfile" | "status" | "reason" | "history")
                    && (name != "_ccache.tar" || query.flag("withccache"))))
    });
    if view {
        return yocto_cpio(state, files).await;
    }
    // The package view rounds to the nearest KiB. No RPM header digest is
    // available for opaque BitBake outputs; never label SHA-256 as an MD5.
    let mut binaries = Vec::with_capacity(files.files.len());
    for file in std::mem::take(&mut files.files) {
        // The shard's exact-attempt HEAD is also the promotion check when
        // reconciliation has no successful import timestamp.
        files.mtime(state, &file).await?;
        binaries.push(BinaryVersion {
            name: file.filename,
            size_kib: (file.size >> 10) + u64::from((file.size & 1023) >= 512),
        });
    }
    backend_response(&BinaryVersions { binaries })
}

async fn yocto_cpio(state: &AppState, mut files: YoctoBinaries) -> Result<Response, ApiError> {
    let mut members = std::mem::take(&mut files.files).into_iter();
    let Some(first) = members.next() else {
        return Ok(empty_cpio());
    };
    let backend = yocto_backend(state)?;
    let key = files.key()?;
    let first = yocto_member(backend, key, first, files.finished_at).await?;
    let finished_at = files.finished_at;
    let rest = stream::try_unfold(
        (members, Arc::clone(backend), key.clone()),
        move |(mut members, backend, key)| async move {
            let Some(file) = members.next() else {
                return Ok::<_, io::Error>(None);
            };
            let member = yocto_member(&backend, &key, file, finished_at)
                .await
                .map_err(|error| io::Error::other(error.code().to_owned()))?;
            Ok(Some((member, (members, backend, key))))
        },
    )
    .try_flatten();
    let body = first
        .chain(rest)
        .chain(stream::iter([Ok(Bytes::from_static(archive::TRAILER))]));
    Ok(stream_cpio(Body::from_stream(body)))
}

async fn yocto_member(
    backend: &Backend,
    key: &YoctoDownloadKey,
    file: YoctoBinary,
    finished_at: Option<OffsetDateTime>,
) -> Result<DownloadBody, ApiError> {
    let download = file.open(backend, key, None).await?;
    let stamp = finished_at
        .or_else(|| download.last_modified.map(OffsetDateTime::from))
        .map_or(0, |time| {
            time.unix_timestamp().clamp(0, i64::from(u32::MAX)) as u32
        });
    Ok(archive::member(
        file.filename.as_str(),
        download.len,
        stamp,
        download.body,
    ))
}

async fn cpio(
    access: &ArtifactAccess<'_>,
    principal: Principal,
    package: Option<MultibuildName>,
    mut query: Query,
) -> Result<Response, ApiError> {
    // OBS accepts module filters on package requests but only applies them to :full.
    let modules = names(&mut query, "module")?;
    let target = access.target;
    let generation = batches::generation(&access.state.pool, target).await?;
    let (selection, snapshot) = if let Some(package) = package {
        let mut binaries: Vec<FileName> = names(&mut query, "binary")?;
        let snapshot = if access.source && binaries.is_empty() {
            revalidate::Snapshot::default()
        } else {
            let (snapshot, all) = revalidate::package(access, &package, &binaries).await?;
            if binaries.is_empty() {
                binaries = all;
            } else {
                binaries.retain(|name| snapshot.contains(name.as_str()));
            }
            if binaries.is_empty() {
                return Ok(empty_cpio());
            }
            snapshot
        };
        (batches::Selection::Package { package, binaries }, snapshot)
    } else {
        let mut binaries: Vec<String> = names(&mut query, "binary")?;
        let (snapshot, all) =
            revalidate::repository(access, &binaries, revalidate::Pass::Initial).await?;
        if binaries.is_empty() {
            binaries = all;
            binaries.sort_unstable();
        }
        // Preserve missing names for the shard's .errors member, and keep
        // repeated requests in osc order. Never turn a denial into "all".
        binaries.retain(|name| !snapshot.denied(name));
        if binaries.is_empty() {
            return Ok(empty_cpio());
        }
        (
            batches::Selection::Repository { binaries, modules },
            snapshot,
        )
    };
    let body = selection
        .open(access.state, target, generation, principal, snapshot)
        .await?;
    Ok(stream_cpio(Body::from_stream(body)))
}

fn empty_cpio() -> Response {
    stream_cpio(Body::from(archive::TRAILER))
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
        mtime: Some(wire_mtime(mtime)),
    }
}

fn wire_mtime(mtime: OffsetDateTime) -> WireValue<u64> {
    WireValue::Value(mtime.unix_timestamp().max(0) as u64)
}

fn uncached_error(error: ApiError) -> ApiError {
    error.header(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))
}

pub(super) async fn download(
    State(state): State<AppState>,
    Extension(subject): Extension<Subject>,
    Extension(principal): Extension<Principal>,
    path: Result<Path<FilePath>, PathRejection>,
    RawQuery(raw): RawQuery,
    method: Method,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    // The wildcard also matches percent-encoded spellings of the static route.
    if let Ok(Path(file)) = path.as_ref()
        && file.file == "_buildinfo"
    {
        return super::buildinfo::get(
            State(state),
            Extension(subject),
            Extension(principal),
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
    if let Some(package) = &file.package
        && let Some(files) = yocto_package_files(&state, &principal, &file.target, package)
            .await
            .map_err(uncached_error)?
    {
        let response = async {
            check_file_query(raw.as_deref())?;
            yocto_download(&state, &files, &file.file, &method, &headers).await
        }
        .await;
        return response.map(crate::ui::no_store).map_err(uncached_error);
    }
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
    check_file_query(raw.as_deref())?;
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

fn check_file_query(raw: Option<&str>) -> Result<(), ApiError> {
    let query = Query::parse(raw, &["view"], &[], &[])?;
    if query.one("view").is_some() {
        return Err(unsupported("view"));
    }
    Ok(())
}

pub(crate) async fn yocto_download(
    state: &AppState,
    files: &YoctoBinaries,
    name: &FileName,
    method: &Method,
    headers: &HeaderMap,
) -> Result<Response, ApiError> {
    let file = files.get(name).ok_or_else(ApiError::missing)?;
    let key = files.key()?;
    let backend = yocto_backend(state)?;
    let content_type = package_content_type(name.as_str());
    if method == Method::HEAD {
        let entry = file.head(backend, key).await?;
        return download_response(
            Body::empty(),
            content_type,
            entry.len,
            None,
            Some(file.etag()),
            entry.last_modified,
        );
    }
    let download = file.open(backend, key, byte_range(headers)).await?;
    stream_download(download, content_type)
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
    download_response(
        Body::from_stream(download.body),
        content_type,
        download.len,
        download.content_range,
        download.etag,
        download.last_modified,
    )
}

fn download_response(
    body: Body,
    content_type: &'static str,
    len: u64,
    content_range: Option<ContentRange>,
    etag: Option<String>,
    modified: Option<SystemTime>,
) -> Result<Response, ApiError> {
    let mut response = Response::new(body);
    if content_range.is_some() {
        *response.status_mut() = StatusCode::PARTIAL_CONTENT;
    }
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
    headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if let Some(range) = content_range {
        headers.insert(
            header::CONTENT_RANGE,
            HeaderValue::from_str(&range.to_string()).map_err(ApiError::internal)?,
        );
    }
    if let Some(etag) = etag {
        headers.insert(
            header::ETAG,
            HeaderValue::try_from(etag).map_err(ApiError::internal)?,
        );
    }
    if let Some(modified) = modified {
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
