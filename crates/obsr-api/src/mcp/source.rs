//! Source reads that never materialize link or service expansions.

use std::{collections::BTreeMap, str::FromStr};

use axum::{
    Json,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine as _};
use obsr_backend::source::{
    ByteRange, FileDownload, PureDirectory, PureRead, SourceErrorKind, SourcePin,
    SourceServiceError,
    collaboration::{DiffOptions, ReadObservation, SourcePackage},
};
use obsr_model::{
    types::{FileName, LinkRev, Md5, PackageName, ProjectName, RevSpec, SrcMd5},
    xml::{
        Directory,
        directory::{DirectoryItem, DirectoryRevision, DirectorySource, LinkInfo},
    },
};
use serde::{Deserialize, Serialize};

use super::{
    ops::SourceAdapter,
    pages::{Fetch, MAX_PIN, PIN_HEADER},
};
use crate::{
    app::AppState,
    authz::{Denial, Subject},
    error::ApiError,
    routes::{
        files::{byte_range, directory_response, download_response},
        projects::pure_diff,
    },
    source::{
        layers::FlatPackage,
        services::{self, Access},
    },
};

type Params = BTreeMap<String, String>;
const BAD_INPUT: StatusCode = StatusCode::BAD_REQUEST;
const INTERNAL: StatusCode = StatusCode::INTERNAL_SERVER_ERROR;
const STALE: StatusCode = StatusCode::CONFLICT;
const MISSING: StatusCode = StatusCode::NOT_FOUND;

pub(super) async fn execute(
    state: &AppState,
    adapter: SourceAdapter,
    subject: &Subject,
    params: &Params,
    fetch: Fetch,
) -> Result<Response, StatusCode> {
    let target = SourcePackage {
        project: required(params, "project")?,
        package: required(params, "package")?,
    };
    let subject = subject.uncached();
    let context = Source {
        state,
        subject: &subject,
        target: &target,
    };
    let rev = param(params, "rev");
    let options = || -> Result<PureRead, StatusCode> {
        Ok(PureRead {
            expand: flag(params, "expand")?,
            linkrev: optional(params, "linkrev")?,
            meta: flag(params, "meta")?,
            ..PureRead::default()
        })
    };
    match adapter {
        SourceAdapter::Diff | SourceAdapter::LinkDiff => {
            let options = diff_options(params, target, adapter == SourceAdapter::LinkDiff)?;
            pure_diff(state, &subject, options)
                .await
                .map_err(api_status)
        }
        SourceAdapter::Directory | SourceAdapter::ListFiles => {
            context
                .directory(rev, options()?, adapter == SourceAdapter::ListFiles)
                .await
        }
        SourceAdapter::GetFile | SourceAdapter::GetSourceFile => {
            let file = param(params, "file").ok_or(BAD_INPUT)?;
            context.file(file, rev, options()?, fetch).await
        }
    }
}

fn diff_options(
    params: &Params,
    new: SourcePackage,
    link_diff: bool,
) -> Result<DiffOptions, StatusCode> {
    let olinkrev = param(params, "olinkrev");
    if olinkrev.is_some_and(|value| value != "linkrev" && value.parse::<LinkRev>().is_err()) {
        return Err(BAD_INPUT);
    }
    let files = param(params, "file")
        .map(|value| serde_json::from_str(value).map_err(|_| BAD_INPUT))
        .transpose()?
        .unwrap_or_default();
    let xml = match param(params, "view") {
        None => false,
        Some("xml") => true,
        Some(_) => return Err(BAD_INPUT),
    };
    Ok(DiffOptions {
        new,
        old_project: optional(params, "oproject")?,
        old_package: optional(params, "opackage")?,
        rev: optional(params, "rev")?,
        orev: optional(params, "orev")?,
        linkrev: optional(params, "linkrev")?,
        olinkrev: olinkrev.map(str::to_owned),
        link_diff,
        expand: flag(params, "expand")?,
        meta: flag(params, "meta")?,
        missingok: flag(params, "missingok")?,
        files,
        unified: flag(params, "unified")?,
        xml,
        file_limit: optional(params, "filelimit")?,
        tar_limit: optional(params, "tarlimit")?,
        with_issues: flag(params, "withissues")?,
        only_issues: flag(params, "onlyissues")?,
    })
}

struct Source<'a> {
    state: &'a AppState,
    subject: &'a Subject,
    target: &'a SourcePackage,
}

impl Source<'_> {
    async fn root(&self) -> Result<Root, StatusCode> {
        let SourcePackage { project, package } = self.target;
        if package.as_str() == "_project" {
            let scope = self
                .state
                .authz
                .project(self.subject, project)
                .await
                .map_err(denial_status)?;
            scope.source_access().map_err(denial_status)?;
            Ok(Root {
                project: scope.id(),
                package: None,
            })
        } else {
            let scope = services::read_package(self.state, self.subject, project, package)
                .await
                .map_err(denial_status)?;
            Ok(Root {
                project: scope.project().id(),
                package: Some(scope.id()),
            })
        }
    }

    async fn require_root(&self, root: Root) -> Result<(), StatusCode> {
        if self.root().await? != root {
            return Err(STALE);
        }
        Ok(())
    }

    async fn flat(
        &self,
        rev: Option<&str>,
        options: &PureRead,
    ) -> Result<Option<FlatPackage>, StatusCode> {
        let SourcePackage { project, package } = self.target;
        FlatPackage::select(self.state, self.subject, project, package, rev, options)
            .await
            .map_err(api_status)
    }

    async fn list(
        &self,
        rev: Option<&str>,
        mut options: PureRead,
    ) -> Result<PureDirectory, StatusCode> {
        options.rev = rev.map(str::parse).transpose().map_err(|_| BAD_INPUT)?;
        let SourcePackage { project, package } = self.target;
        self.state
            .sources
            .list_files_pure(
                project,
                package,
                &options,
                &Access::new(self.state, self.subject),
            )
            .await
            .map_err(source_status)
    }

    async fn directory(
        &self,
        rev: Option<&str>,
        options: PureRead,
        json: bool,
    ) -> Result<Response, StatusCode> {
        let root = self.root().await?;
        let (mut directory, pinned_digest) = if let Some(flat) = self.flat(rev, &options).await? {
            let directory = flat
                .directory(self.state, &self.target.project, &self.target.package)
                .await
                .map_err(api_status)?;
            (directory, None)
        } else {
            let listing = self.list(rev, options).await?;
            if listing
                .pin
                .as_ref()
                .is_some_and(|pin| Some(pin_scope(pin).0) != root.package)
            {
                return Err(STALE);
            }
            let digest = listing.pin.as_ref().map(|pin| pin_scope(pin).1.clone());
            (listing.directory, digest)
        };
        self.require_root(root).await?;
        for item in &mut directory.items {
            if let DirectoryItem::LinkInfo(info) = item
                && let Some(error) = &mut info.error
            {
                "Could not expand source link".clone_into(error);
                info.xsrcmd5 = None;
            }
        }
        let etag = pinned_digest
            .as_ref()
            .or(match directory.srcmd5.as_ref() {
                Some(DirectorySource::Digest(digest)) => Some(digest),
                _ => None,
            })
            .map(etag)
            .transpose()?;
        let mut response = if json {
            list_json(directory)?
        } else {
            directory_response(directory).map_err(api_status)?
        };
        if let Some(etag) = etag {
            response.headers_mut().insert(header::ETAG, etag);
        }
        Ok(response)
    }

    async fn file(
        &self,
        name: &str,
        rev: Option<&str>,
        options: PureRead,
        fetch: Fetch,
    ) -> Result<Response, StatusCode> {
        let range = read_range(fetch.range.as_deref())?;
        if let Some(encoded) = fetch.pin {
            let pin = FilePin::decode(&encoded)?;
            self.require_root(pin.root).await?;
            let tag = etag(&pin.md5)?;
            if fetch.if_match.as_deref().map(str::as_bytes) != Some(tag.as_bytes()) {
                return Err(STALE);
            }
            let download = self.open(&pin, range).await.map_err(stale_if_missing)?;
            return self.respond(&pin, download, encoded).await;
        }
        if fetch.if_match.is_some() || range.is_some() {
            return Err(STALE);
        }
        let root = self.root().await?;
        let project = &self.target.project;
        if let Some(flat) = self.flat(rev, &options).await? {
            let snapshot = flat.snapshot_id().ok_or(MISSING)?;
            let download = flat
                .open(self.state, project, name, range)
                .await
                .map_err(api_status)?;
            let pin = FilePin {
                root,
                md5: download.md5.clone(),
                size: download.size,
                target: FileTarget::Layer {
                    snapshot,
                    name: name.to_owned(),
                },
            };
            let encoded = pin.encode()?;
            return self.respond(&pin, download, encoded).await;
        }
        let name: FileName = name.parse().map_err(|_| BAD_INPUT)?;
        let meta = options.meta;
        if root.package.is_none() && name.as_str() == "_service" && !meta {
            let rev = rev.map(str::parse).transpose().map_err(|_| BAD_INPUT)?;
            let download = self.open_project_service(&name, &rev, range).await?;
            let pin = FilePin {
                root,
                md5: download.md5.clone(),
                size: download.size,
                target: FileTarget::ProjectService { name, rev },
            };
            let encoded = pin.encode()?;
            return self.respond(&pin, download, encoded).await;
        }
        let listing = self.list(rev, options).await?;
        let name = if name.as_str() == "_multibuild" {
            listing.effective_multibuild.unwrap_or(name)
        } else {
            name
        };
        let (md5, size) = listing
            .directory
            .items
            .into_iter()
            .find_map(|item| match item {
                DirectoryItem::Entry(entry) if entry.name.as_deref() == Some(name.as_str()) => {
                    entry.md5.zip(entry.size)
                }
                _ => None,
            })
            .ok_or(MISSING)?;
        let target = if let Some(pin) = listing.pin {
            if Some(pin_scope(&pin).0) != root.package {
                return Err(STALE);
            }
            FileTarget::Source {
                name,
                pin,
                read: listing.read.into_iter().map(Dependency::from).collect(),
            }
        } else if meta || root.package.is_none() {
            let Some(DirectorySource::Digest(rev)) = listing.directory.srcmd5 else {
                return Err(INTERNAL);
            };
            FileTarget::Database { name, rev, meta }
        } else {
            return Err(MISSING);
        };
        let pin = FilePin {
            root,
            md5,
            size,
            target,
        };
        let encoded = pin.encode()?;
        self.require_root(root).await?;
        let download = self.open(&pin, range).await.map_err(stale_if_missing)?;
        self.respond(&pin, download, encoded).await
    }

    async fn open_project_service(
        &self,
        name: &FileName,
        rev: &Option<RevSpec>,
        range: Option<ByteRange>,
    ) -> Result<FileDownload, StatusCode> {
        let SourcePackage { project, package } = self.target;
        let options = PureRead {
            rev: rev.clone(),
            ..PureRead::default()
        };
        self.state
            .sources
            .open_file(project, package, name, &options, range)
            .await
            .map_err(source_status)
    }

    async fn open(
        &self,
        file: &FilePin,
        range: Option<ByteRange>,
    ) -> Result<FileDownload, StatusCode> {
        let SourcePackage { project, package } = self.target;
        match &file.target {
            FileTarget::Source { name, pin, read } => {
                for input in read {
                    input.authorize(self.state, self.subject).await?;
                }
                self.state
                    .sources
                    .open_file_pure(
                        project,
                        package,
                        name,
                        pin,
                        &file.md5,
                        range,
                        &Access::new(self.state, self.subject),
                    )
                    .await
                    .map_err(source_status)
            }
            FileTarget::Database { name, rev, meta } => {
                // Both database-only branches bypass source-tree resolution.
                let options = PureRead {
                    rev: Some(rev.as_str().parse().map_err(|_| INTERNAL)?),
                    meta: *meta,
                    ..PureRead::default()
                };
                self.state
                    .sources
                    .open_file(project, package, name, &options, range)
                    .await
                    .map_err(source_status)
            }
            FileTarget::ProjectService { name, rev } => self
                .open_project_service(name, rev, range)
                .await
                .map_err(|status| {
                    // The range was valid for the pinned size. If a current
                    // definition has shrunk, the pin is stale, not the range.
                    if status == StatusCode::RANGE_NOT_SATISFIABLE {
                        STALE
                    } else {
                        status
                    }
                }),
            FileTarget::Layer { snapshot, name } => {
                let flat = FlatPackage::select_snapshot(
                    self.state,
                    self.subject,
                    project,
                    package,
                    *snapshot,
                )
                .await
                .map_err(api_status)?
                .ok_or(STALE)?;
                flat.open(self.state, project, name, range)
                    .await
                    .map_err(api_status)
            }
        }
    }

    async fn respond(
        &self,
        pin: &FilePin,
        download: FileDownload,
        encoded: String,
    ) -> Result<Response, StatusCode> {
        self.require_root(pin.root).await?;
        if download.md5 != pin.md5 || download.size != pin.size {
            return Err(STALE);
        }
        let mut response = download_response(download).map_err(api_status)?;
        response.headers_mut().insert(
            PIN_HEADER,
            HeaderValue::from_str(&encoded).map_err(|_| INTERNAL)?,
        );
        Ok(response)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct Root {
    project: i64,
    package: Option<i64>,
}

#[derive(Serialize, Deserialize)]
struct FilePin {
    root: Root,
    md5: Md5,
    size: u64,
    target: FileTarget,
}

#[derive(Serialize, Deserialize)]
enum FileTarget {
    Source {
        name: FileName,
        pin: SourcePin,
        read: Vec<Dependency>,
    },
    Database {
        name: FileName,
        rev: SrcMd5,
        meta: bool,
    },
    ProjectService {
        name: FileName,
        rev: Option<RevSpec>,
    },
    Layer {
        snapshot: i64,
        name: String,
    },
}

fn pin_scope(pin: &SourcePin) -> (i64, &SrcMd5) {
    match pin {
        SourcePin::Stored(pin) => (pin.package_id, &pin.srcmd5),
        SourcePin::Expanded(pin) => (pin.package_id, &pin.xsrcmd5),
    }
}

impl FilePin {
    fn encode(&self) -> Result<String, StatusCode> {
        let json = serde_json::to_vec(self).map_err(|_| INTERNAL)?;
        if json.len() > MAX_PIN / 4 * 3 {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        Ok(BASE64_URL_SAFE_NO_PAD.encode(json))
    }

    fn decode(encoded: &str) -> Result<Self, StatusCode> {
        if encoded.len() > MAX_PIN {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        let json = BASE64_URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| BAD_INPUT)?;
        serde_json::from_slice(&json).map_err(|_| BAD_INPUT)
    }
}

/// Names and stable IDs observed by the pure expansion, including service
/// inheritance lookups that do not appear in its package-hop replay pin.
#[derive(Serialize, Deserialize)]
struct Dependency {
    project: ProjectName,
    package: Option<PackageName>,
    project_id: Option<i64>,
    package_id: Option<i64>,
}

impl From<ReadObservation> for Dependency {
    fn from(read: ReadObservation) -> Self {
        Self {
            project: read.project,
            package: read.package,
            project_id: read.project_id,
            package_id: read.package_id,
        }
    }
}

impl Dependency {
    async fn authorize(&self, state: &AppState, subject: &Subject) -> Result<(), StatusCode> {
        let Some(project_id) = self.project_id else {
            // The storage replay fingerprints negative lookups.
            return Ok(());
        };
        if let (Some(package), Some(package_id)) = (&self.package, self.package_id) {
            let scope = services::read_package(state, subject, &self.project, package)
                .await
                .map_err(dependency_status)?;
            if scope.id() != package_id || scope.project().id() != project_id {
                return Err(STALE);
            }
        } else {
            let scope = state
                .authz
                .project(subject, &self.project)
                .await
                .map_err(dependency_status)?;
            if scope.id() != project_id {
                return Err(STALE);
            }
            if self.package.is_none() {
                scope.source_access().map_err(dependency_status)?;
            }
        }
        Ok(())
    }
}

#[derive(Serialize)]
struct FileEntry {
    name: String,
    md5: Md5,
    size: u64,
    mtime: Option<u64>,
}

#[derive(Serialize)]
struct FileList {
    rev: Option<DirectoryRevision>,
    vrev: Option<String>,
    srcmd5: DirectorySource,
    #[serde(skip_serializing_if = "Option::is_none")]
    linkinfo: Option<serde_json::Value>,
    files: Vec<FileEntry>,
}

fn list_json(directory: Directory) -> Result<Response, StatusCode> {
    let mut files = Vec::new();
    let mut linkinfo = None;
    for item in directory.items {
        match item {
            DirectoryItem::Entry(entry) => files.push(FileEntry {
                name: entry.name.ok_or(INTERNAL)?,
                md5: entry.md5.ok_or(INTERNAL)?,
                size: entry.size.ok_or(INTERNAL)?,
                mtime: entry.mtime,
            }),
            DirectoryItem::LinkInfo(info) => linkinfo = Some(link_json(info)),
            _ => {}
        }
    }
    Ok(Json(FileList {
        rev: directory.rev,
        vrev: directory.vrev.map(Into::into),
        srcmd5: directory.srcmd5.ok_or(INTERNAL)?,
        linkinfo,
        files,
    })
    .into_response())
}

fn link_json(info: LinkInfo) -> serde_json::Value {
    serde_json::json!({
        "project": info.project,
        "package": info.package,
        "rev": info.rev,
        "srcmd5": info.srcmd5,
        "baserev": info.baserev,
        "missingok": info.missingok,
        "xsrcmd5": info.xsrcmd5,
        "lsrcmd5": info.lsrcmd5,
        "error": info.error,
    })
}

fn etag(value: &impl std::fmt::Display) -> Result<HeaderValue, StatusCode> {
    HeaderValue::from_str(&format!("\"{value}\"")).map_err(|_| INTERNAL)
}

fn read_range(value: Option<&str>) -> Result<Option<ByteRange>, StatusCode> {
    value
        .map(|value| {
            let mut headers = HeaderMap::new();
            headers.insert(
                header::RANGE,
                HeaderValue::from_str(value).map_err(|_| BAD_INPUT)?,
            );
            byte_range(&headers).ok_or(BAD_INPUT)
        })
        .transpose()
}

fn param<'a>(params: &'a Params, key: &str) -> Option<&'a str> {
    params.get(key).map(String::as_str)
}

fn optional<T: FromStr>(params: &Params, key: &str) -> Result<Option<T>, StatusCode> {
    param(params, key)
        .map(str::parse)
        .transpose()
        .map_err(|_| BAD_INPUT)
}

fn required<T: FromStr>(params: &Params, key: &str) -> Result<T, StatusCode> {
    optional(params, key)?.ok_or(BAD_INPUT)
}

fn flag(params: &Params, key: &str) -> Result<bool, StatusCode> {
    match param(params, key) {
        None | Some("0" | "false") => Ok(false),
        Some("1" | "true") => Ok(true),
        Some(_) => Err(BAD_INPUT),
    }
}

fn api_status(error: ApiError) -> StatusCode {
    error.status()
}

fn denial_status(error: Denial) -> StatusCode {
    api_status(error.into())
}

fn dependency_status(error: Denial) -> StatusCode {
    match error {
        Denial::UnknownPackage { .. } => STALE,
        Denial::Unavailable => INTERNAL,
        _ => StatusCode::FORBIDDEN,
    }
}

fn source_status(error: SourceServiceError) -> StatusCode {
    if error.kind == SourceErrorKind::Conflict {
        return STALE;
    }
    api_status(error.into())
}

fn stale_if_missing(status: StatusCode) -> StatusCode {
    if status == MISSING { STALE } else { status }
}
