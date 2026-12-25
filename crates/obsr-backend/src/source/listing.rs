use std::io;
use std::sync::LazyLock;

use bytes::Bytes;
use futures_util::{TryStreamExt as _, stream};
use md5::{Digest as _, Md5 as Md5Hasher};
use obsr_db::pool::Db;
use obsr_db::source::meta_revisions::{
    MetaFileName, MetaOwner, MetaRevisionRepository, PgMetaRevisions,
};
use obsr_db::source::packages::{PackageRepository, PgPackages};
use obsr_db::source::prjconf::{PgProjectConfigs, ProjectConfigRepository, ProjectConfigRevision};
use obsr_db::source::revisions::{
    PgSources, PseudoEntry, RevisionSelector, SourceRepository, SourceRevision, TreeEntry,
};
use obsr_db::source::services::{RunSelector, RunState};
use obsr_model::types::{
    FileName, Md5, PackageName, ProjectName, Rev, RevSpec, Sha256, SrcMd5, VRev,
};
use obsr_model::xml::directory::{
    DirectoryEntry, DirectoryItem, DirectoryRevision, DirectorySource, LinkInfo, ServiceInfo,
};
use obsr_model::xml::revision::Revision;
use obsr_model::xml::{self, Directory, Link, RevisionList};
use obsr_source::manifest::{EMPTY_SRCMD5, tree_digest};
use obsr_storage_client::v1::{
    CommitLink, ContentRange as WireContentRange, ExpandRequest, ExpandResponse,
    ExpandServiceState, ExpandedBlobRequest, ExpansionEntry, PureExpandRequest, PureExpandResponse,
    repr_digest_sha256,
};
use obsr_storage_client::{ClientError, StorageClient};
use reqwest::{Response, StatusCode, header};
use sqlx::PgConnection;
use tokio::sync::{Semaphore, SemaphorePermit};

use super::{
    BlobRead, ByteRange, ContentRange, ExpansionPin, FileDownload, PureDirectory, PureRead,
    ReadOptions, ServiceAccess, SourceErrorKind, SourcePin, SourceServiceError, StoredTreePin,
    collaboration::ReadObservation, metadata, services,
};

const CONFIG: &str = "_config";
const MULTIBUILD: &str = "_multibuild";
pub(super) const PROJECT_PACKAGE: &str = "_project";
// This read only supplies linkinfo. Use the same input bound as srcstore's
// expansion engine and bound concurrently buffered XML even for broken links.
const MAX_LINK_BYTES: u64 = 64 * 1024 * 1024;
static LINK_READS: LazyLock<Semaphore> = LazyLock::new(|| {
    Semaphore::new(std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get))
});

pub(super) struct Tree {
    package_id: i64,
    pub(super) digest: SrcMd5,
    rev: Option<DirectoryRevision>,
    vrev: Option<VRev>,
    upload: bool,
    view: TreeView,
    pub(super) files: Vec<TreeEntry>,
}

#[derive(Clone, Copy)]
enum TreeView {
    Raw,
    Expanded { serviced: bool },
}

#[derive(Default)]
struct ViewInfo {
    link: Option<LinkInfo>,
    service: Option<ServiceInfo>,
}

#[derive(Clone, Copy)]
enum ListingMtimes {
    Stored,
    Unavailable,
}

impl Tree {
    async fn listing(
        self,
        storage: &StorageClient,
        project: &ProjectName,
        package: &PackageName,
        info: ViewInfo,
        times: ListingMtimes,
    ) -> Result<Directory, SourceServiceError> {
        // Both sides read the same immutable tree in bytewise name order.
        let file_count = self
            .files
            .iter()
            .filter(|entry| matches!(entry, TreeEntry::File { .. }))
            .count();
        let mtimes = if file_count == 0 || matches!(times, ListingMtimes::Unavailable) {
            Vec::new()
        } else {
            storage
                .source_tree_mtimes(project, package, &self.digest)
                .await?
                .mtimes
        };
        if matches!(times, ListingMtimes::Stored) && mtimes.len() != file_count {
            return Err(SourceServiceError::internal(
                "source storage returned the wrong number of file mtimes",
            ));
        }
        let files = self.files.into_iter().filter_map(|entry| match entry {
            TreeEntry::File {
                name, md5, size, ..
            } => Some((name, md5, size)),
            _ => None,
        });
        let mut items = Vec::with_capacity(
            file_count + usize::from(info.link.is_some()) + usize::from(info.service.is_some()),
        );
        items.extend(info.link.map(DirectoryItem::LinkInfo));
        items.extend(info.service.map(DirectoryItem::ServiceInfo));
        let mtimes = mtimes.into_iter().map(Some).chain(std::iter::repeat(None));
        for ((name, md5, size), mtime) in files.zip(mtimes) {
            items.push(DirectoryItem::Entry(DirectoryEntry {
                name: Some(name.into()),
                md5: Some(md5),
                size: Some(size),
                mtime,
                ..DirectoryEntry::default()
            }));
        }
        Ok(Directory {
            name: Some(package.to_string()),
            srcmd5: Some(if self.upload {
                DirectorySource::Upload
            } else {
                DirectorySource::Digest(self.digest)
            }),
            rev: self.rev,
            vrev: self.vrev,
            items,
            ..Directory::default()
        })
    }
}

pub(super) enum Selection {
    Head,
    UploadOrHead,
    Repository,
    Number(Rev),
    Digest(SrcMd5),
}

impl Selection {
    fn parse(rev: Option<&RevSpec>) -> Result<Self, SourceServiceError> {
        Ok(match rev.map(RevSpec::as_str) {
            None | Some("upload") => Self::UploadOrHead,
            Some("latest" | "build") => Self::Head,
            Some("repository") => Self::Repository,
            Some(value) if matches!(value.len(), 32 | 40) => Self::Digest(
                value
                    .parse()
                    .map_err(|_| SourceServiceError::unknown_revision())?,
            ),
            Some(value) => Self::Number(Rev::new(
                value
                    .parse()
                    .map_err(|_| SourceServiceError::unknown_revision())?,
            )),
        })
    }
}

pub(super) async fn list_files(
    db: &Db,
    storage: &StorageClient,
    project: &ProjectName,
    package: &PackageName,
    options: &ReadOptions,
) -> Result<Directory, SourceServiceError> {
    Ok(
        list_view(db, storage, project, package, options, Purpose::List)
            .await?
            .directory,
    )
}

pub(super) async fn list_files_pure(
    db: &Db,
    storage: &StorageClient,
    project: &ProjectName,
    package: &PackageName,
    options: &PureRead,
    access: &dyn ServiceAccess,
) -> Result<PureDirectory, SourceServiceError> {
    list_view(
        db,
        storage,
        project,
        package,
        options,
        Purpose::Pure {
            access,
            selection: &mut PureSelection::default(),
        },
    )
    .await
}

async fn list_view(
    db: &Db,
    storage: &StorageClient,
    project: &ProjectName,
    package: &PackageName,
    options: &ReadOptions,
    mut purpose: Purpose<'_>,
) -> Result<PureDirectory, SourceServiceError> {
    options.deferred.check()?;
    let (directory, pin, read, effective_multibuild) = if options.meta {
        (
            meta_listing(db, project, package, options.rev.as_ref()).await?,
            None,
            Vec::new(),
            None,
        )
    } else if package.as_str() == PROJECT_PACKAGE {
        (
            config_listing(db, project, package, options).await?,
            None,
            Vec::new(),
            None,
        )
    } else {
        let tree = select(
            db,
            project,
            package,
            Selection::parse(options.rev.as_ref())?,
        )
        .await?;
        let digest = tree.digest.clone();
        let (tree, info) =
            resolve(db, storage, project, package, tree, options, &mut purpose).await?;
        let (times, pin, read, effective_multibuild) = match purpose {
            Purpose::Pure { selection, .. } => {
                let times = if tree.digest == digest {
                    ListingMtimes::Stored
                } else {
                    ListingMtimes::Unavailable
                };
                let pin = match tree.view {
                    TreeView::Expanded { .. } => selection
                        .pin
                        .take()
                        .filter(|pin| pin.xsrcmd5 == tree.digest)
                        .map(SourcePin::Expanded),
                    TreeView::Raw if !requires_expansion(&tree.files) => {
                        Some(SourcePin::Stored(StoredTreePin {
                            package_id: tree.package_id,
                            srcmd5: tree.digest.clone(),
                        }))
                    }
                    TreeView::Raw => None,
                };
                if matches!(times, ListingMtimes::Unavailable) && pin.is_none() {
                    return Err(SourceServiceError::internal(
                        "expanded source listing has no matching replay identity",
                    ));
                }
                let effective_multibuild = if is_effective_view(&tree, options.expand) {
                    multibuild_file(&tree).map(|(_, name)| name.clone())
                } else {
                    None
                };
                (
                    times,
                    pin,
                    std::mem::take(&mut selection.read),
                    effective_multibuild,
                )
            }
            _ => (ListingMtimes::Stored, None, Vec::new(), None),
        };
        (
            tree.listing(storage, project, package, info, times).await?,
            pin,
            read,
            effective_multibuild,
        )
    };
    Ok(PureDirectory {
        directory,
        effective_multibuild,
        pin,
        read,
    })
}

pub(super) enum CommittedView {
    Legacy,
    Pinned {
        package_id: i64,
        link: Option<CommitLink>,
    },
}

pub(super) async fn committed_listing(
    db: &Db,
    storage: &StorageClient,
    project: &ProjectName,
    package: &PackageName,
    revision: Option<Rev>,
    digest: &SrcMd5,
    view: CommittedView,
) -> Result<Directory, SourceServiceError> {
    let selector = revision.map_or_else(|| Selection::Digest(digest.clone()), Selection::Number);
    let mut tree = select(db, project, package, selector).await?;
    if tree.digest != *digest {
        return Err(SourceServiceError::unknown_revision());
    }
    if revision.is_none() {
        tree.upload = true;
        tree.rev = Some(wire_rev("upload"));
    }
    if let CommittedView::Pinned {
        package_id,
        link: expansion,
    } = view
    {
        if tree.package_id != package_id {
            return Err(SourceServiceError::unknown_revision());
        }
        // Do not follow links after committing: the receipt refers to the
        // expansion saved alongside the exact tree that was authorized.
        let link = if contains_link(&tree.files) {
            let declaration = read_link(storage, project, package, &tree.files).await?;
            let mut info = link_info(project, package, declaration);
            info.lsrcmd5 = Some(tree.digest.clone());
            if let Some(expansion) = expansion {
                info.srcmd5 = Some(DirectorySource::Digest(expansion.srcmd5));
                info.xsrcmd5 = Some(expansion.xsrcmd5);
            }
            Some(info)
        } else {
            None
        };
        let service = match (
            revision,
            services::marker(&tree.files, PseudoEntry::Service),
        ) {
            (Some(revision), Some(mark)) => {
                Some(committed_service_info(db, package_id, revision, digest, mark).await?)
            }
            _ => None,
        };
        return tree
            .listing(
                storage,
                project,
                package,
                ViewInfo { link, service },
                ListingMtimes::Stored,
            )
            .await;
    }
    let (tree, info) = resolve(
        db,
        storage,
        project,
        package,
        tree,
        &ReadOptions::default(),
        &mut Purpose::List,
    )
    .await?;
    tree.listing(storage, project, package, info, ListingMtimes::Stored)
        .await
}

async fn committed_service_info(
    db: &Db,
    package_id: i64,
    revision: Rev,
    digest: &SrcMd5,
    mark: &Md5,
) -> Result<ServiceInfo, SourceServiceError> {
    let mut conn = db.pool().acquire().await?;
    let run =
        obsr_db::source::services::get(&mut conn, RunSelector::Revision(package_id, revision))
            .await?
            .filter(|run| run.srcmd5 == *digest && run.mark.0 == *mark)
            .ok_or_else(|| {
                SourceServiceError::internal("committed source service run is missing")
            })?;
    let digest = SrcMd5::from(run.mark.0);
    Ok(match run.state {
        RunState::Pending | RunState::Running => ServiceInfo {
            code: Some("running".to_owned()),
            ..ServiceInfo::default()
        },
        RunState::Succeeded => succeeded_service_info(Some(digest), None, None),
        RunState::Failed => ServiceInfo {
            code: Some("failed".to_owned()),
            xsrcmd5: Some(digest),
            error: Some(services::failure(run.error.as_deref()).summary),
            ..ServiceInfo::default()
        },
    })
}

pub(super) async fn history(
    db: &Db,
    project_name: &ProjectName,
    package: &PackageName,
) -> Result<RevisionList, SourceServiceError> {
    let mut conn = db.pool().acquire().await?;
    let project = metadata::project(&mut conn, project_name).await?;
    let revisions = if package.as_str() == PROJECT_PACKAGE {
        PgProjectConfigs
            .history(&mut conn, project.id)
            .await?
            .into_iter()
            .map(|revision| {
                let srcmd5 = config_digest(&revision);
                Ok(Revision {
                    rev: revision.rev,
                    vrev: None,
                    srcmd5,
                    version: None,
                    time: unix_time(revision.time.unix_timestamp())?,
                    user: revision.user_login,
                    comment: revision.comment,
                    request_id: revision.request_id,
                })
            })
            .collect::<Result<_, SourceServiceError>>()?
    } else {
        let package = metadata::package(&mut conn, project.id, package).await?;
        PgSources
            .history(&mut conn, package.id)
            .await?
            .into_iter()
            .map(revision_info)
            .collect::<Result<_, SourceServiceError>>()?
    };
    Ok(RevisionList { revisions })
}

pub(super) async fn committed_revision(
    db: &Db,
    package_id: i64,
    revision: Rev,
    digest: &SrcMd5,
) -> Result<Revision, SourceServiceError> {
    let mut conn = db.pool().acquire().await?;
    let revision = PgSources
        .get_revision(&mut conn, package_id, RevisionSelector::Number(revision))
        .await?
        .filter(|revision| revision.srcmd5 == *digest)
        .ok_or_else(SourceServiceError::unknown_revision)?;
    revision_info(revision)
}

fn revision_info(revision: SourceRevision) -> Result<Revision, SourceServiceError> {
    Ok(Revision {
        rev: revision.rev,
        vrev: revision.vrev,
        srcmd5: revision.srcmd5,
        version: revision.version,
        time: unix_time(revision.time.unix_timestamp())?,
        user: revision.user_login,
        comment: revision.comment,
        request_id: revision.request_id,
    })
}

pub(super) async fn open_file(
    db: &Db,
    storage: &StorageClient,
    project: &ProjectName,
    package: &PackageName,
    name: &FileName,
    options: &ReadOptions,
    range: Option<ByteRange>,
) -> Result<FileDownload, SourceServiceError> {
    options.deferred.check()?;
    if options.meta {
        return open_meta(db, project, package, name, options.rev.as_ref(), range).await;
    }
    if package.as_str() == PROJECT_PACKAGE {
        if name.as_str() == services::PROJECT_SERVICE_FILE {
            return open_project_service(db, project, name, options, range).await;
        }
        return open_config(db, project, name, options, range).await;
    }
    let tree = select(
        db,
        project,
        package,
        Selection::parse(options.rev.as_ref())?,
    )
    .await?;
    let (tree, _) = resolve(
        db,
        storage,
        project,
        package,
        tree,
        options,
        &mut Purpose::Download,
    )
    .await?;
    let index = if name.as_str() == MULTIBUILD && is_effective_view(&tree, options.expand) {
        multibuild_file(&tree).map(|(index, _)| index)
    } else {
        tree.files
            .iter()
            .position(|entry| entry.name() == name.as_str())
    };
    let Some(TreeEntry::File {
        name: actual_name,
        md5,
        sha256,
        size,
    }) = index.and_then(|index| tree.files.into_iter().nth(index))
    else {
        return Err(SourceServiceError::unknown_file(name));
    };
    let response = storage
        .get_source_blob(
            project,
            package,
            &md5,
            &actual_name,
            range.map(ByteRange::wire),
        )
        .await?;
    blob_download(response, md5, sha256, Some(size))
}

pub(super) struct PinnedFile<'a> {
    pub(super) name: &'a FileName,
    pub(super) md5: &'a Md5,
    pub(super) range: Option<ByteRange>,
}

pub(super) async fn open_stored_pure(
    db: &Db,
    storage: &StorageClient,
    project: &ProjectName,
    package: &PackageName,
    pin: &StoredTreePin,
    PinnedFile { name, md5, range }: PinnedFile<'_>,
    access: &dyn ServiceAccess,
) -> Result<FileDownload, SourceServiceError> {
    let mut tx = db
        .pool()
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await?;
    let project_id = metadata::project(&mut tx, project).await?.id;
    let live = PgPackages
        .get_by_name(&mut tx, project_id, package)
        .await?
        .ok_or_else(|| SourceServiceError::unknown_package(package))?;
    if live.id != pin.package_id {
        return Err(expansion_changed());
    }
    let entries = files(&mut tx, pin.package_id, &pin.srcmd5).await?;
    if requires_expansion(&entries) {
        return Err(expansion_changed());
    }
    let diagnostic = is_link_diagnostic(&entries, &pin.srcmd5);
    let Some((sha256, size)) = entries.into_iter().find_map(|entry| match entry {
        TreeEntry::File {
            name: entry_name,
            md5: entry_md5,
            sha256,
            size,
        } if entry_name == *name && entry_md5 == *md5 => Some((sha256, size)),
        _ => None,
    }) else {
        return Err(SourceServiceError::unknown_file(name));
    };
    tx.commit().await?;
    if diagnostic {
        check_link_diagnostic(
            storage,
            project,
            package,
            pin.package_id,
            &pin.srcmd5,
            &mut Purpose::Pure {
                access,
                selection: &mut PureSelection::default(),
            },
        )
        .await?;
    }
    let response = storage
        .get_source_blob(project, package, md5, name, range.map(ByteRange::wire))
        .await?;
    blob_download(response, md5.clone(), sha256, Some(size))
}

pub(super) async fn open_expanded_pure(
    storage: &StorageClient,
    project: &ProjectName,
    package: &PackageName,
    name: &FileName,
    pin: &ExpansionPin,
    md5: &Md5,
    range: Option<ByteRange>,
) -> Result<FileDownload, SourceServiceError> {
    let response = storage
        .get_expanded_blob(
            project,
            package,
            &ExpandedBlobRequest {
                pin: pin.wire(),
                name: name.clone(),
                md5: md5.clone(),
            },
            range.map(ByteRange::wire),
        )
        .await?;
    let etag = format!("\"{md5}\"");
    if !response
        .headers()
        .get(header::ETAG)
        .is_some_and(|value| value.as_bytes() == etag.as_bytes())
    {
        return Err(SourceServiceError::internal(
            "expanded source ETag disagrees with pin",
        ));
    }
    let sha256 = response
        .headers()
        .get("repr-digest")
        .and_then(|header| header.to_str().ok())
        .and_then(|value| repr_digest_sha256(value).ok())
        .ok_or_else(|| SourceServiceError::internal("expanded source has no SHA-256 digest"))?;
    blob_download(response, md5.clone(), sha256, None)
}

fn blob_download(
    response: Response,
    md5: Md5,
    sha256: Sha256,
    expected_size: Option<u64>,
) -> Result<FileDownload, SourceServiceError> {
    let (size, content_length, content_range) = blob_extent(&response, expected_size)?;
    Ok(FileDownload {
        md5,
        sha256: Some(sha256),
        size,
        content_length,
        content_range,
        body: Box::pin(
            response
                .bytes_stream()
                .map_err(|error| io::Error::other(error.without_url())),
        ),
    })
}

fn is_effective_view(tree: &Tree, expand: bool) -> bool {
    expand || matches!(tree.view, TreeView::Expanded { .. })
}

fn multibuild_file(tree: &Tree) -> Option<(usize, &FileName)> {
    let mut serviced = matches!(tree.view, TreeView::Expanded { serviced: true });
    let mut plain = None;
    let mut generated: Option<(usize, &FileName)> = None;
    for (index, entry) in tree.files.iter().enumerate() {
        let TreeEntry::File { name, .. } = entry else {
            continue;
        };
        match name.as_str() {
            MULTIBUILD => plain = Some((index, name)),
            "_service" => serviced = true,
            candidate
                if candidate
                    .strip_prefix("_service:")
                    .is_some_and(|suffix| suffix.ends_with(":_multibuild"))
                    && generated.is_none_or(|(_, previous)| previous.as_str() < candidate) =>
            {
                generated = Some((index, name));
            }
            _ => {}
        }
    }
    // Match scheduler discovery in the already-selected effective tree.
    if serviced { generated.or(plain) } else { plain }
}

pub(super) async fn select(
    db: &Db,
    project_name: &ProjectName,
    package_name: &PackageName,
    selector: Selection,
) -> Result<Tree, SourceServiceError> {
    // Read the pointer and corresponding immutable tree in the same snapshot.
    let mut tx = db
        .pool()
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await?;
    let project = metadata::project(&mut tx, project_name).await?;
    let package = metadata::package(&mut tx, project.id, package_name).await?;
    let (digest, rev, vrev, upload) = match selector {
        Selection::Repository => (empty_digest(), Some(wire_rev("repository")), None, false),
        Selection::Number(rev) if rev.get() == 0 => (empty_digest(), None, None, false),
        Selection::Digest(srcmd5) => {
            let rev = wire_rev(srcmd5.as_str());
            (srcmd5, Some(rev), None, false)
        }
        selector => {
            if matches!(selector, Selection::UploadOrHead)
                && let Some(srcmd5) = PgSources.get_upload(&mut tx, package.id).await?
            {
                (srcmd5, Some(wire_rev("upload")), None, true)
            } else {
                let selector = match selector {
                    Selection::Number(rev) => RevisionSelector::Number(rev),
                    _ => RevisionSelector::Latest,
                };
                match PgSources
                    .get_revision(&mut tx, package.id, selector)
                    .await?
                {
                    Some(revision) => {
                        let rev = wire_rev(revision.rev.to_string());
                        (revision.srcmd5, Some(rev), revision.vrev, false)
                    }
                    None if matches!(selector, RevisionSelector::Latest) => {
                        (empty_digest(), None, None, false)
                    }
                    None => return Err(SourceServiceError::unknown_revision()),
                }
            }
        }
    };
    let files = files(&mut tx, package.id, &digest).await?;
    tx.commit().await?;
    Ok(Tree {
        package_id: package.id,
        digest,
        rev,
        vrev,
        upload,
        view: TreeView::Raw,
        files,
    })
}

#[derive(Default)]
struct PureSelection {
    pin: Option<ExpansionPin>,
    read: Vec<ReadObservation>,
}

enum Purpose<'a> {
    List,
    Download,
    Pure {
        access: &'a dyn ServiceAccess,
        selection: &'a mut PureSelection,
    },
}

impl Purpose<'_> {
    fn is_listing(&self) -> bool {
        !matches!(self, Self::Download)
    }

    async fn expand(
        &mut self,
        storage: &StorageClient,
        project: &ProjectName,
        package: &PackageName,
        package_id: i64,
        request: ExpandRequest,
    ) -> Result<(ExpandResponse, Option<Vec<ExpansionEntry>>), SourceServiceError> {
        let Self::Pure { access, selection } = self else {
            return Ok((
                storage.expand_package(project, package, &request).await?,
                None,
            ));
        };
        let PureExpandResponse {
            expansion,
            entries,
            read,
            pin,
        } = storage
            .expand_package_pure(
                project,
                package,
                &PureExpandRequest {
                    srcmd5: request.srcmd5,
                    linkrev: request.linkrev,
                    pin: None,
                },
            )
            .await?;
        // Errors (including persisted link diagnostics) carry observations
        // but no expansion pin. Check the root identity for those too.
        if !read.iter().any(|input| {
            input.project == *project
                && input.package.as_ref() == Some(package)
                && input.package_id == Some(package_id)
        }) {
            return Err(expansion_changed());
        }
        let read = read
            .into_iter()
            .map(ReadObservation::from)
            .collect::<Vec<_>>();
        for input in &read {
            access.check_observed(input).await?;
        }
        selection.pin = pin.map(ExpansionPin::from);
        selection.read = read;
        Ok((expansion, Some(entries)))
    }
}

async fn resolve(
    db: &Db,
    storage: &StorageClient,
    project: &ProjectName,
    package: &PackageName,
    mut tree: Tree,
    options: &ReadOptions,
    purpose: &mut Purpose<'_>,
) -> Result<(Tree, ViewInfo), SourceServiceError> {
    let origin = services::marker(&tree.files, PseudoEntry::LService)
        .cloned()
        .map(SrcMd5::from);
    let source_mark = services::marker(&tree.files, PseudoEntry::Service)
        .cloned()
        .map(SrcMd5::from);
    if origin.is_some() {
        tree.view = TreeView::Expanded { serviced: true };
    }
    if source_mark.is_none() && origin.is_none() {
        let (tree, link) =
            resolve_link(db, storage, project, package, tree, options, purpose).await?;
        return Ok((
            tree,
            ViewInfo {
                link,
                service: None,
            },
        ));
    }
    if origin.is_none() && matches!(purpose, Purpose::Download) && !options.expand {
        return Ok((tree, ViewInfo::default()));
    }

    let (expansion, entries) = purpose
        .expand(
            storage,
            project,
            package,
            tree.package_id,
            ExpandRequest {
                srcmd5: tree.digest.clone(),
                linkrev: options.linkrev.as_ref().map(ToString::to_string),
            },
        )
        .await?;
    let mut view = ViewInfo::default();
    let linked = contains_link(&tree.files);
    if let Some(service) = &expansion.service
        && let Some(error) = services::blocked(service.state, service.error.as_deref())
    {
        if options.expand || origin.is_some() && !linked {
            return Err(error);
        }
        if service.project == *project && service.package == *package {
            let failed = matches!(service.state, ExpandServiceState::Failed);
            view.service = Some(ServiceInfo {
                code: Some(if failed { "failed" } else { "running" }.to_owned()),
                xsrcmd5: failed.then_some(service.mark.0.clone().into()),
                error: failed.then_some(error.summary),
                ..ServiceInfo::default()
            });
        } else {
            view.link =
                Some(link_error_info(storage, project, package, &tree.files, error.summary).await?);
            view.service = Some(succeeded_service_info(source_mark, origin, None));
        }
        return Ok((tree, view));
    }
    if let Some(error) = expansion.error {
        if options.expand || origin.is_some() && !linked {
            return Err(SourceServiceError::bad_link(error));
        }
        view.link = Some(link_error_info(storage, project, package, &tree.files, error).await?);
        view.service = Some(succeeded_service_info(source_mark, origin, None));
        return Ok((tree, view));
    }
    if origin.is_some() && !linked && expansion.xsrcmd5 != tree.digest {
        return Err(SourceServiceError::internal(
            "source storage did not resolve the pinned service result",
        ));
    }

    let unexpanded = options.expand.then_some(&tree.digest);
    view.service = Some(succeeded_service_info(source_mark, origin, unexpanded));
    if expansion.xsrcmd5 != tree.digest && (options.expand || linked) {
        let expanded = expanded_files(db, tree.package_id, &expansion.xsrcmd5, entries).await?;
        if let Some((target, local)) = expanded_origin(&expanded) {
            if purpose.is_listing() {
                let link = read_link(storage, project, package, &tree.files).await?;
                let mut info = link_info(project, package, link);
                info.srcmd5 = Some(DirectorySource::Digest(target));
                info.lsrcmd5 = Some(local);
                if !options.expand {
                    info.xsrcmd5 = Some(expansion.xsrcmd5.clone());
                }
                view.link = Some(info);
            }
            if options.expand {
                tree.rev = Some(wire_rev(expansion.xsrcmd5.as_str()));
                tree.vrev = expansion.vrev;
            }
        }
        if options.expand {
            tree.files = expanded;
            tree.digest = expansion.xsrcmd5;
            tree.upload = false;
            tree.view = TreeView::Expanded {
                serviced: expansion.service.is_some(),
            };
        }
    }
    Ok((tree, view))
}

fn succeeded_service_info(
    mark: Option<SrcMd5>,
    origin: Option<SrcMd5>,
    unexpanded: Option<&SrcMd5>,
) -> ServiceInfo {
    ServiceInfo {
        code: mark.as_ref().map(|_| "succeeded".to_owned()),
        xsrcmd5: if unexpanded.is_none() { mark } else { None },
        lsrcmd5: origin.or_else(|| unexpanded.cloned()),
        ..ServiceInfo::default()
    }
}

async fn link_error_info(
    storage: &StorageClient,
    project: &ProjectName,
    package: &PackageName,
    files: &[TreeEntry],
    error: String,
) -> Result<LinkInfo, SourceServiceError> {
    let mut info = link_info(
        project,
        package,
        read_link(storage, project, package, files).await?,
    );
    info.error = Some(error);
    Ok(info)
}

async fn resolve_link(
    db: &Db,
    storage: &StorageClient,
    project: &ProjectName,
    package: &PackageName,
    mut tree: Tree,
    options: &ReadOptions,
    purpose: &mut Purpose<'_>,
) -> Result<(Tree, Option<LinkInfo>), SourceServiceError> {
    if let Some((target, local)) = expanded_origin(&tree.files) {
        let (checked, _) = purpose
            .expand(
                storage,
                project,
                package,
                tree.package_id,
                ExpandRequest {
                    srcmd5: tree.digest.clone(),
                    linkrev: None,
                },
            )
            .await?;
        if let Some(service) = &checked.service
            && let Some(error) = services::blocked(service.state, service.error.as_deref())
        {
            return Err(error);
        }
        if let Some(error) = checked.error {
            return Err(SourceServiceError::bad_link(error));
        }
        if checked.xsrcmd5 != tree.digest {
            return Err(SourceServiceError::internal(
                "source storage did not resolve the pinned expansion",
            ));
        }
        tree.view = TreeView::Expanded {
            serviced: checked.service.is_some(),
        };
        if matches!(purpose, Purpose::Download) {
            return Ok((tree, None));
        }
        let original = {
            let mut conn = db.pool().acquire().await?;
            files(&mut conn, tree.package_id, &local).await?
        };
        let link = read_link(storage, project, package, &original).await?;
        let mut info = link_info(project, package, link);
        info.srcmd5 = Some(DirectorySource::Digest(target));
        info.lsrcmd5 = Some(local);
        return Ok((tree, Some(info)));
    }
    if is_link_diagnostic(&tree.files, &tree.digest) {
        check_link_diagnostic(
            storage,
            project,
            package,
            tree.package_id,
            &tree.digest,
            purpose,
        )
        .await?;
        return Ok((tree, None));
    }
    if !contains_link(&tree.files) || (matches!(purpose, Purpose::Download) && !options.expand) {
        return Ok((tree, None));
    }

    let request = ExpandRequest {
        srcmd5: tree.digest.clone(),
        linkrev: options.linkrev.as_ref().map(ToString::to_string),
    };
    let (expansion, entries) = purpose
        .expand(storage, project, package, tree.package_id, request)
        .await?;
    if let Some(service) = &expansion.service
        && let Some(error) = services::blocked(service.state, service.error.as_deref())
    {
        if options.expand {
            return Err(error);
        }
        let info = link_error_info(storage, project, package, &tree.files, error.summary).await?;
        return Ok((tree, Some(info)));
    }
    if let Some(error) = expansion.error {
        if options.expand {
            return Err(SourceServiceError::bad_link(error));
        }
        let mut info = link_info(
            project,
            package,
            read_link(storage, project, package, &tree.files).await?,
        );
        info.error = Some(error);
        if expansion.xsrcmd5 != tree.digest {
            let mut conn = db.pool().acquire().await?;
            if PgSources
                .get_tree(&mut conn, tree.package_id, &expansion.xsrcmd5)
                .await?
                .is_some()
            {
                info.xsrcmd5 = Some(expansion.xsrcmd5);
            }
        }
        return Ok((tree, Some(info)));
    }
    let mut info = if purpose.is_listing() {
        link_info(
            project,
            package,
            read_link(storage, project, package, &tree.files).await?,
        )
    } else {
        LinkInfo::default()
    };
    // Both directory views report /LOCAL and /LINK. For a multi-hop link
    // /LINK is the target's expanded digest, not its revision's digest.
    let expanded = expanded_files(db, tree.package_id, &expansion.xsrcmd5, entries).await?;
    let (target, local) = expanded_origin(&expanded).ok_or_else(|| {
        SourceServiceError::internal("successful link expansion did not register /LINK and /LOCAL")
    })?;
    info.srcmd5 = Some(DirectorySource::Digest(target));
    if options.expand {
        tree.files = expanded;
        tree.rev = Some(wire_rev(expansion.xsrcmd5.as_str()));
        tree.digest = expansion.xsrcmd5;
        tree.vrev = expansion.vrev;
        tree.upload = false;
        tree.view = TreeView::Expanded {
            serviced: expansion.service.is_some(),
        };
        if matches!(purpose, Purpose::Download) {
            return Ok((tree, None));
        }
    } else {
        info.xsrcmd5 = Some(expansion.xsrcmd5);
    }
    info.lsrcmd5 = Some(local);
    Ok((tree, Some(info)))
}

fn expansion_changed() -> SourceServiceError {
    SourceServiceError::new(
        SourceErrorKind::Conflict,
        "expansion_changed",
        "source expansion no longer matches the selected snapshot",
    )
}

fn requires_expansion(entries: &[TreeEntry]) -> bool {
    services::marker(entries, PseudoEntry::LService).is_some()
        || services::marker(entries, PseudoEntry::Link).is_some()
            && services::marker(entries, PseudoEntry::Local).is_some()
}

fn is_link_diagnostic(entries: &[TreeEntry], digest: &SrcMd5) -> bool {
    matches!(entries, [TreeEntry::File { name, .. }] if name.as_str() == "_linkerror")
        && tree_digest(entries) != *digest
}

async fn check_link_diagnostic(
    storage: &StorageClient,
    project: &ProjectName,
    package: &PackageName,
    package_id: i64,
    digest: &SrcMd5,
    purpose: &mut Purpose<'_>,
) -> Result<(), SourceServiceError> {
    // A persisted error must not bypass current access to the entire chain.
    // Patch failures retain the resolved hops; failed lookups may not.
    let (checked, _) = purpose
        .expand(
            storage,
            project,
            package,
            package_id,
            ExpandRequest {
                srcmd5: digest.clone(),
                linkrev: None,
            },
        )
        .await?;
    if checked.hops.is_empty() {
        return Err(checked.error.map_or_else(
            || SourceServiceError::internal("cached link error has no resolved chain"),
            SourceServiceError::bad_link,
        ));
    }
    if checked.xsrcmd5 != *digest || checked.error.is_none() {
        if matches!(purpose, Purpose::Pure { .. }) {
            return Err(SourceServiceError::bad_link(
                "stored link diagnostic no longer matches the resolved chain",
            ));
        }
        return Err(SourceServiceError::internal(
            "source storage did not resolve the pinned diagnostic",
        ));
    }
    Ok(())
}

async fn expanded_files(
    db: &Db,
    package_id: i64,
    digest: &SrcMd5,
    entries: Option<Vec<ExpansionEntry>>,
) -> Result<Vec<TreeEntry>, SourceServiceError> {
    let Some(entries) = entries else {
        let mut conn = db.pool().acquire().await?;
        return files(&mut conn, package_id, digest).await;
    };
    entries
        .into_iter()
        .map(|entry| match entry {
            ExpansionEntry::File {
                name,
                md5,
                sha256,
                size,
            } => Ok(TreeEntry::File {
                name,
                md5,
                sha256,
                size,
            }),
            ExpansionEntry::Link { md5 } => expansion_marker(PseudoEntry::Link, &md5),
            ExpansionEntry::Local { md5 } => expansion_marker(PseudoEntry::Local, &md5),
        })
        .collect()
}

fn expansion_marker(kind: PseudoEntry, digest: &SrcMd5) -> Result<TreeEntry, SourceServiceError> {
    let md5 = digest
        .as_str()
        .parse()
        .map_err(SourceServiceError::internal)?;
    Ok(TreeEntry::Pseudo { kind, md5 })
}

async fn files(
    conn: &mut PgConnection,
    package_id: i64,
    digest: &SrcMd5,
) -> Result<Vec<TreeEntry>, SourceServiceError> {
    if digest.as_str() == EMPTY_SRCMD5 {
        return Ok(Vec::new());
    }
    PgSources
        .get_tree(conn, package_id, digest)
        .await?
        .ok_or_else(SourceServiceError::unknown_revision)
}

fn expanded_origin(files: &[TreeEntry]) -> Option<(SrcMd5, SrcMd5)> {
    let mut target = None;
    let mut local = None;
    for entry in files {
        match entry {
            TreeEntry::Pseudo {
                kind: PseudoEntry::Link,
                md5,
            } => target = Some(md5),
            TreeEntry::Pseudo {
                kind: PseudoEntry::Local,
                md5,
            } => local = Some(md5),
            _ => {}
        }
    }
    Some((target?.clone().into(), local?.clone().into()))
}

pub(super) fn contains_link(files: &[TreeEntry]) -> bool {
    files.iter().any(|entry| entry.name() == "_link")
}

pub(super) async fn read_blob(
    storage: &StorageClient,
    project: &ProjectName,
    package: &PackageName,
    request: BlobRead<'_>,
) -> Result<Option<Bytes>, SourceServiceError> {
    let slot = acquire_read_slot().await;
    let response = match storage
        .get_source_blob(project, package, request.md5, request.name, None)
        .await
    {
        Ok(response) => response,
        Err(ClientError::Http(error))
            if error.status() == StatusCode::NOT_FOUND
                && error
                    .body()
                    .is_some_and(|body| body.error == "blob_not_found") =>
        {
            return Ok(None);
        }
        Err(error) => return Err(error.into()),
    };
    let body = read_bounded(response, request.max_len, || {
        SourceServiceError::new(
            SourceErrorKind::BadRequest,
            "blob_too_large",
            "source blob exceeds the read size limit",
        )
    })
    .await?;
    let expected =
        u128::from_str_radix(request.md5.as_str(), 16).expect("model MD5 is exactly 32 hex digits");
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        if u128::from_be_bytes(Md5Hasher::digest(&body).into()) != expected {
            return Err(SourceServiceError::internal(
                "stored source blob does not match its requested MD5",
            ));
        }
        Ok(Some(Bytes::from(body)))
    })
    .await
    .map_err(SourceServiceError::internal)?
}

async fn read_link(
    storage: &StorageClient,
    project: &ProjectName,
    package: &PackageName,
    files: &[TreeEntry],
) -> Result<Option<Link>, SourceServiceError> {
    let Some(TreeEntry::File {
        name, md5, size, ..
    }) = files.iter().find(|entry| entry.name() == "_link")
    else {
        return Ok(None);
    };
    if *size > MAX_LINK_BYTES {
        return Ok(None);
    }
    let slot = acquire_read_slot().await;
    let response = storage
        .get_source_blob(project, package, md5, name, None)
        .await?;
    let body = read_bounded(response, *size, || {
        SourceServiceError::internal("stored _link length exceeds its tree entry")
    })
    .await?;
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        std::str::from_utf8(&body)
            .ok()
            .and_then(|xml| xml::from_str(xml).ok())
    })
    .await
    .map_err(SourceServiceError::internal)
}

async fn acquire_read_slot() -> SemaphorePermit<'static> {
    LINK_READS
        .acquire()
        .await
        .expect("link read limit is never closed")
}

async fn read_bounded(
    mut response: Response,
    max_len: u64,
    too_large: impl FnOnce() -> SourceServiceError,
) -> Result<Vec<u8>, SourceServiceError> {
    if response
        .content_length()
        .is_some_and(|length| length > max_len)
    {
        return Err(too_large());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(ClientError::from)? {
        if chunk.len() as u64 > max_len - body.len() as u64 {
            return Err(too_large());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn link_info(project: &ProjectName, package: &PackageName, link: Option<Link>) -> LinkInfo {
    let Some(link) = link else {
        return LinkInfo::default();
    };
    LinkInfo {
        project: Some(link.project.unwrap_or_else(|| project.clone())),
        package: link.package.or_else(|| package.as_str().parse().ok()),
        rev: link.rev,
        baserev: link.baserev,
        missingok: link.missingok.map(|_| true),
        ..LinkInfo::default()
    }
}

fn blob_extent(
    response: &Response,
    expected_size: Option<u64>,
) -> Result<(u64, u64, Option<ContentRange>), SourceServiceError> {
    let length = response.content_length().ok_or_else(|| {
        SourceServiceError::internal("source storage did not supply Content-Length")
    })?;
    if response.status() == StatusCode::PARTIAL_CONTENT {
        let range = response
            .headers()
            .get(header::CONTENT_RANGE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<WireContentRange>().ok());
        if let Some(WireContentRange::Satisfied {
            start,
            end,
            complete_length,
        }) = range
            && expected_size.is_none_or(|size| complete_length == size)
            && end - start + 1 == length
        {
            return Ok((complete_length, length, range.map(ContentRange::from_wire)));
        }
    } else if expected_size.is_none_or(|size| length == size) {
        return Ok((length, length, None));
    }
    Err(SourceServiceError::internal(
        "source storage length disagrees with selected tree",
    ))
}

fn empty_digest() -> SrcMd5 {
    EMPTY_SRCMD5.parse().expect("empty tree digest is valid")
}

fn wire_rev(value: impl AsRef<str>) -> DirectoryRevision {
    DirectoryRevision::Revision(
        value
            .as_ref()
            .parse()
            .expect("selected revision spellings are valid"),
    )
}

fn unix_time(timestamp: i64) -> Result<u64, SourceServiceError> {
    u64::try_from(timestamp).map_err(SourceServiceError::internal)
}

enum MetaSelection {
    Latest,
    Number(Rev),
    Digest(SrcMd5),
}

impl MetaSelection {
    fn parse(rev: Option<&RevSpec>) -> Result<Self, SourceServiceError> {
        match rev.map(RevSpec::as_str) {
            None | Some("latest") => Ok(Self::Latest),
            Some(value) if value.len() == 32 => value
                .parse()
                .map(Self::Digest)
                .map_err(|_| SourceServiceError::unknown_revision()),
            // BSRevision matches revision numbers as written, not as integers.
            Some(value) if !value.starts_with('0') => value
                .parse::<u64>()
                .ok()
                .filter(|number| i64::try_from(*number).is_ok())
                .map(|number| Self::Number(Rev::new(number)))
                .ok_or_else(SourceServiceError::unknown_revision),
            _ => Err(SourceServiceError::unknown_revision()),
        }
    }

    fn selector(&self) -> RevisionSelector<'_> {
        match self {
            Self::Latest => RevisionSelector::Latest,
            Self::Number(rev) => RevisionSelector::Number(*rev),
            Self::Digest(digest) => RevisionSelector::SrcMd5(digest),
        }
    }
}

async fn meta_owner(
    conn: &mut PgConnection,
    project: &ProjectName,
    package: &PackageName,
) -> Result<MetaOwner, SourceServiceError> {
    let project = metadata::project(conn, project).await?;
    if package.as_str() == PROJECT_PACKAGE {
        Ok(MetaOwner::Project(project.id))
    } else {
        let package = metadata::package(conn, project.id, package).await?;
        Ok(MetaOwner::Package(package.id))
    }
}

async fn meta_listing(
    db: &Db,
    project: &ProjectName,
    package: &PackageName,
    rev: Option<&RevSpec>,
) -> Result<Directory, SourceServiceError> {
    let selection = MetaSelection::parse(rev)?;
    let mut conn = db.pool().acquire().await?;
    let owner = meta_owner(&mut conn, project, package).await?;
    let tree = PgMetaRevisions
        .get_tree(&mut conn, owner, selection.selector())
        .await?;
    let mut directory = Directory {
        name: Some(package.to_string()),
        ..Directory::default()
    };
    let Some(tree) = tree else {
        if !matches!(selection, MetaSelection::Latest) {
            return Err(SourceServiceError::unknown_revision());
        }
        directory.srcmd5 = Some(DirectorySource::Digest(empty_digest()));
        return Ok(directory);
    };
    // Like getrev_meta, a digest selector supplies srcmd5 without a rev attribute.
    if !matches!(selection, MetaSelection::Digest(_)) {
        directory.rev = Some(wire_rev(tree.revision.rev.to_string()));
    }
    directory.srcmd5 = Some(DirectorySource::Digest(tree.revision.srcmd5));
    directory.items = tree
        .files
        .into_iter()
        .map(|file| {
            Ok(DirectoryItem::Entry(DirectoryEntry {
                name: Some(file.name.as_str().to_owned()),
                md5: Some(file.md5),
                size: Some(file.size),
                mtime: Some(unix_time(file.mtime.unix_timestamp())?),
                ..DirectoryEntry::default()
            }))
        })
        .collect::<Result<_, SourceServiceError>>()?;
    Ok(directory)
}

async fn open_meta(
    db: &Db,
    project: &ProjectName,
    package: &PackageName,
    name: &FileName,
    rev: Option<&RevSpec>,
    range: Option<ByteRange>,
) -> Result<FileDownload, SourceServiceError> {
    let selection = MetaSelection::parse(rev)?;
    let mut conn = db.pool().acquire().await?;
    let owner = meta_owner(&mut conn, project, package).await?;
    if name.as_str() != MetaFileName::Meta.as_str() {
        return Err(SourceServiceError::unknown_file(name));
    }
    let file = PgMetaRevisions
        .read_file(&mut conn, owner, selection.selector(), MetaFileName::Meta)
        .await?
        .ok_or_else(|| match selection {
            MetaSelection::Latest => SourceServiceError::unknown_file(name),
            _ => SourceServiceError::unknown_revision(),
        })?;
    bytes_download(file.info.md5, Bytes::from(file.content), range)
}

async fn select_config(
    db: &Db,
    project: &ProjectName,
    selector: &Selection,
) -> Result<Option<ProjectConfigRevision>, SourceServiceError> {
    if let Selection::Digest(digest) = selector {
        let mut conn = db.pool().acquire().await?;
        let project = metadata::project(&mut conn, project).await?;
        if digest.as_str() == EMPTY_SRCMD5 {
            return Ok(None);
        }
        return PgProjectConfigs
            .history(&mut conn, project.id)
            .await?
            .into_iter()
            .rev()
            .find(|revision| config_digest(revision) == *digest)
            .map(Some)
            .ok_or_else(SourceServiceError::unknown_revision);
    }
    let rev = match selector {
        Selection::Repository => Some(Rev::new(0)),
        Selection::Number(rev) => Some(*rev),
        _ => None,
    };
    let configuration = metadata::project_config(db, project, rev).await?;
    if configuration.is_none() && rev.is_some_and(|rev| rev.get() > 0) {
        return Err(SourceServiceError::unknown_revision());
    }
    Ok(configuration)
}

fn config_digest(revision: &ProjectConfigRevision) -> SrcMd5 {
    if revision.content.is_empty() {
        return empty_digest();
    }
    let mut hash = Md5Hasher::new();
    hash.update(revision.md5.as_str());
    hash.update(b"  _config\n");
    format!("{:032x}", u128::from_be_bytes(hash.finalize().into()))
        .try_into()
        .expect("hex MD5 is a valid tree digest")
}

async fn config_listing(
    db: &Db,
    project: &ProjectName,
    package: &PackageName,
    options: &ReadOptions,
) -> Result<Directory, SourceServiceError> {
    let selector = Selection::parse(options.rev.as_ref())?;
    let configuration = select_config(db, project, &selector).await?;
    let rev = match selector {
        Selection::Repository => Some(wire_rev("repository")),
        Selection::Digest(digest) => Some(wire_rev(digest.as_str())),
        _ => configuration
            .as_ref()
            .map(|revision| wire_rev(revision.rev.to_string())),
    };
    let srcmd5 = configuration
        .as_ref()
        .map_or_else(empty_digest, config_digest);
    let items = match configuration {
        Some(revision) if !revision.content.is_empty() => {
            vec![DirectoryItem::Entry(DirectoryEntry {
                name: Some(CONFIG.to_owned()),
                md5: Some(revision.md5),
                size: Some(revision.content.len() as u64),
                mtime: Some(unix_time(revision.time.unix_timestamp())?),
                ..DirectoryEntry::default()
            })]
        }
        _ => Vec::new(),
    };
    Ok(Directory {
        name: Some(package.to_string()),
        srcmd5: Some(DirectorySource::Digest(srcmd5)),
        rev,
        items,
        ..Directory::default()
    })
}

async fn open_config(
    db: &Db,
    project: &ProjectName,
    name: &FileName,
    options: &ReadOptions,
    range: Option<ByteRange>,
) -> Result<FileDownload, SourceServiceError> {
    let configuration =
        select_config(db, project, &Selection::parse(options.rev.as_ref())?).await?;
    let Some(configuration) =
        configuration.filter(|revision| name.as_str() == CONFIG && !revision.content.is_empty())
    else {
        return Err(SourceServiceError::unknown_file(name));
    };
    bytes_download(configuration.md5, Bytes::from(configuration.content), range)
}

async fn open_project_service(
    db: &Db,
    project: &ProjectName,
    name: &FileName,
    options: &ReadOptions,
    range: Option<ByteRange>,
) -> Result<FileDownload, SourceServiceError> {
    let rev = match Selection::parse(options.rev.as_ref())? {
        Selection::Number(rev) => Some(rev),
        Selection::Head | Selection::UploadOrHead => None,
        Selection::Digest(_) => return Err(SourceServiceError::unknown_revision()),
        Selection::Repository => return Err(SourceServiceError::unknown_file(name)),
    };
    let revision = services::project_definition(db, project, rev).await?;
    if revision.is_none() && rev.is_some_and(|rev| rev.get() > 0) {
        return Err(SourceServiceError::unknown_revision());
    }
    let Some(revision) = revision else {
        return Err(SourceServiceError::unknown_file(name));
    };
    let content = revision
        .content
        .ok_or_else(|| SourceServiceError::unknown_file(name))?;
    let md5 = format!(
        "{:032x}",
        u128::from_be_bytes(Md5Hasher::digest(&content).into())
    )
    .try_into()
    .expect("hex MD5 is a valid file digest");
    let mut download = bytes_download(md5, Bytes::from(content), range)?;
    download.sha256 = revision.sha256;
    Ok(download)
}

fn bytes_download(
    md5: Md5,
    mut body: Bytes,
    range: Option<ByteRange>,
) -> Result<FileDownload, SourceServiceError> {
    let size = body.len() as u64;
    let content_range = if let Some(range) = range {
        let (start, end) = range
            .wire()
            .resolve(size)
            .map_err(|_| SourceServiceError::unsatisfied_range(size))?
            .into_inner();
        body = body.slice(start as usize..=end as usize);
        Some(ContentRange::Satisfied {
            start,
            end,
            complete_length: size,
        })
    } else {
        None
    };
    Ok(FileDownload {
        md5,
        sha256: None,
        size,
        content_length: body.len() as u64,
        content_range,
        body: Box::pin(stream::once(async { Ok(body) })),
    })
}
