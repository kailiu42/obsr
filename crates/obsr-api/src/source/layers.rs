//! The OBS-compatible flat view of a package projected from an immutable Git snapshot.

use std::{collections::HashMap, sync::LazyLock};

use axum::http::StatusCode;
use futures_util::{StreamExt as _, TryStreamExt as _, stream};
use md5::{Digest as _, Md5 as Md5Hasher};
use moka::future::Cache;
use obsr_backend::source::{
    ByteRange, ContentRange, FileDownload, ReadOptions,
    layers::{LayerSource, LayerTreeEntryKind, TreePath},
};
use obsr_db::{
    source::scm,
    yocto::{layers, projects},
};
use obsr_model::{
    scm::CommitSha,
    types::{Md5, PackageName, ProjectName, Sha256, SrcMd5},
    xml::{
        Directory,
        directory::{DirectoryEntry, DirectoryItem, DirectoryRevision, DirectorySource},
    },
    yocto::YoctoRole,
};

use crate::{app::AppState, authz::Subject, error::ApiError, source::unsupported};

const MAX_FILES: usize = 256;
const MAX_BYTES: u64 = 16 * 1024 * 1024;
const READ_CONCURRENCY: usize = 8;
static CHECKSUMS: LazyLock<Cache<Sha256, Md5>> = LazyLock::new(|| Cache::new(16_384));

/// Accesses the shard-routed reader for immutable layer content.
pub(crate) fn storage(state: &AppState) -> Result<LayerSource<'_>, ApiError> {
    state
        .layers
        .as_ref()
        .map(|backend| backend.layers())
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "layer_storage_unavailable",
                "Layer storage is unavailable",
            )
        })
}

/// Checks a project's role for the projected-package source representation.
pub(crate) async fn is_layer(state: &AppState, project_id: i64) -> Result<bool, ApiError> {
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    Ok(projects::by_project(&mut conn, project_id)
        .await
        .map_err(ApiError::internal)?
        .is_some_and(|project| project.role == YoctoRole::Layer))
}

/// An authorized flat package view bound to one immutable snapshot.
pub(crate) struct FlatPackage {
    snapshot: Option<layers::LayerSnapshot>,
    files: Vec<FlatFile>,
    expected_digest: Option<SrcMd5>,
}

struct FlatFile {
    name: String,
    path: TreePath,
    sha256: Sha256,
    size: u64,
}

impl FlatPackage {
    /// Selects a snapshot and checks the entire package budget before reading any content.
    pub(crate) async fn select(
        state: &AppState,
        subject: &Subject,
        project: &ProjectName,
        package: &PackageName,
        rev: Option<&str>,
        options: &ReadOptions,
    ) -> Result<Option<Self>, ApiError> {
        Self::select_revision(state, subject, project, package, rev, options, None).await
    }

    pub(crate) async fn select_snapshot(
        state: &AppState,
        subject: &Subject,
        project: &ProjectName,
        package: &PackageName,
        snapshot_id: i64,
    ) -> Result<Option<Self>, ApiError> {
        Self::select_revision(
            state,
            subject,
            project,
            package,
            None,
            &ReadOptions::default(),
            Some(snapshot_id),
        )
        .await
    }

    pub(crate) fn snapshot_id(&self) -> Option<i64> {
        self.snapshot.as_ref().map(|snapshot| snapshot.id)
    }

    async fn select_revision(
        state: &AppState,
        subject: &Subject,
        project: &ProjectName,
        package: &PackageName,
        rev: Option<&str>,
        options: &ReadOptions,
        snapshot_id: Option<i64>,
    ) -> Result<Option<Self>, ApiError> {
        if options.meta || package.as_str() == "_project" {
            return Ok(None);
        }
        let scope = state.authz.project(subject, project).await?;
        if !is_layer(state, scope.id()).await? {
            return Ok(None);
        }
        scope.source_access()?;
        let deferred = options.deferred;
        for (active, name) in [
            (deferred.keeplink, "keeplink"),
            (deferred.repairlink, "repairlink"),
            (deferred.lastworking, "lastworking"),
            (deferred.emptylink, "emptylink"),
            (deferred.time.is_some(), "time"),
        ] {
            if active {
                return Err(unsupported(name));
            }
        }
        let revision = match rev {
            None | Some("" | "latest") => SnapshotRevision::Latest,
            Some(rev) if rev.len() == 40 => rev
                .parse::<CommitSha>()
                .map(SnapshotRevision::Commit)
                .map_err(|_| unknown_revision())?,
            Some(rev) => rev
                .parse::<SrcMd5>()
                .map(SnapshotRevision::Digest)
                .map_err(|_| unknown_revision())?,
        };
        let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
        let (snapshot, expected_digest) = if let Some(snapshot_id) = snapshot_id {
            let snapshot = layers::by_id(&mut conn, scope.id(), snapshot_id)
                .await
                .map_err(ApiError::internal)?
                .ok_or_else(unknown_revision)?;
            (Some(snapshot), None)
        } else {
            select_snapshot(&mut conn, scope.id(), revision).await?
        };
        let entries = match &snapshot {
            Some(snapshot) => {
                layers::entries_for_package(&mut conn, scope.id(), snapshot.id, package)
                    .await
                    .map_err(ApiError::internal)?
            }
            None => Vec::new(),
        };
        drop(conn);
        if entries.len() > MAX_FILES {
            return Err(package_limit());
        }
        let mut files = Vec::new();
        if let Some(snapshot) = &snapshot
            && !entries.is_empty()
        {
            let store = storage(state)?;
            let entries = &entries;
            let mut sizes = stream::iter((0..entries.len()).map(|index| async move {
                let path =
                    TreePath::parse(entries[index].path.as_str()).map_err(ApiError::internal)?;
                let tree = store.tree(project, snapshot.id, Some(&path)).await?;
                let [entry] = tree.entries.as_slice() else {
                    return Err(ApiError::internal("invalid layer recipe metadata"));
                };
                let (LayerTreeEntryKind::File { sha256, size }
                | LayerTreeEntryKind::Exec { sha256, size }) = &entry.kind
                else {
                    return Err(ApiError::internal("layer recipe is not a regular file"));
                };
                Ok((path, sha256.clone(), *size))
            }))
            .buffered(READ_CONCURRENCY);
            let mut total = 0_u64;
            let mut names = HashMap::new();
            for entry in entries {
                *names.entry(basename(entry.path.as_str())).or_insert(0) += 1;
            }
            files.reserve_exact(entries.len());
            while let Some((path, sha256, size)) = sizes.try_next().await? {
                total = total
                    .checked_add(size)
                    .filter(|&n| n <= MAX_BYTES)
                    .ok_or_else(package_limit)?;
                let base = basename(path.as_str());
                let name = if names.get(base) == Some(&1)
                    && !base.contains("%2F")
                    && !base.contains("%25")
                {
                    base.to_owned()
                } else {
                    path.as_str().replace('%', "%25").replace('/', "%2F")
                };
                files.push(FlatFile {
                    name,
                    path,
                    sha256,
                    size,
                });
            }
            files.sort_unstable_by(|left, right| left.name.cmp(&right.name));
        }
        Ok(Some(Self {
            snapshot,
            files,
            expected_digest,
        }))
    }

    /// Renders a flat listing with OBS checksums and the Git commit as its revision.
    pub(crate) async fn directory(
        self,
        state: &AppState,
        project: &ProjectName,
        package: &PackageName,
    ) -> Result<Directory, ApiError> {
        let (digest, checksums) = self.checksums(state, project).await?;
        let rev = self
            .snapshot
            .as_ref()
            .map(|snapshot| {
                let commit = snapshot.commit_sha.as_str();
                // OBS revision fields cannot carry a full SHA-256 Git commit; the
                // current directory's source digest is still a valid selector.
                let selector = if commit.len() == 40 {
                    commit
                } else {
                    digest.as_str()
                };
                selector
                    .parse()
                    .map(DirectoryRevision::Revision)
                    .map_err(ApiError::internal)
            })
            .transpose()?;
        let mtime = self.snapshot.as_ref().map(|snapshot| {
            u64::try_from(
                snapshot
                    .commit_time
                    .unwrap_or(snapshot.created_at)
                    .unix_timestamp(),
            )
            .unwrap_or_default()
        });
        Ok(Directory {
            name: Some(package.to_string()),
            rev,
            srcmd5: Some(DirectorySource::Digest(digest)),
            items: self
                .files
                .into_iter()
                .zip(checksums)
                .map(|(file, md5)| {
                    DirectoryItem::Entry(DirectoryEntry {
                        name: Some(file.name),
                        md5: Some(md5),
                        size: Some(file.size),
                        mtime,
                        ..DirectoryEntry::default()
                    })
                })
                .collect(),
            ..Directory::default()
        })
    }

    /// Looks up the exact advertised name, never treating it as a storage path.
    pub(crate) async fn open(
        self,
        state: &AppState,
        project: &ProjectName,
        name: &str,
        range: Option<ByteRange>,
    ) -> Result<FileDownload, ApiError> {
        let index = self
            .files
            .binary_search_by(|file| file.name.as_str().cmp(name))
            .map_err(|_| ApiError::missing())?;
        let snapshot = self.snapshot.as_ref().ok_or_else(ApiError::missing)?;
        let file = &self.files[index];
        let store = storage(state)?;
        let md5 = if self.expected_digest.is_some() {
            let (_, mut checksums) = self.checksums(state, project).await?;
            checksums.swap_remove(index)
        } else {
            file.checksum(store, project, snapshot.id).await?
        };
        let download = store
            .open_file(project, snapshot.id, &file.path, range)
            .await?;
        Ok(FileDownload {
            md5,
            sha256: Some(file.sha256.clone()),
            size: file.size,
            content_length: download.len,
            content_range: download.content_range.map(|range| ContentRange::Satisfied {
                start: range.start,
                end: range.end,
                complete_length: range.complete_length,
            }),
            body: download.body,
        })
    }

    async fn checksums(
        &self,
        state: &AppState,
        project: &ProjectName,
    ) -> Result<(SrcMd5, Vec<Md5>), ApiError> {
        let checksums: Vec<_> = if let Some(snapshot) = &self.snapshot
            && !self.files.is_empty()
        {
            let store = storage(state)?;
            stream::iter(
                (0..self.files.len())
                    .map(|index| self.files[index].checksum(store, project, snapshot.id)),
            )
            .buffered(READ_CONCURRENCY)
            .try_collect()
            .await?
        } else {
            Vec::new()
        };
        // OBS manifest lines are sorted by name, with two spaces after the file MD5.
        let mut hash = Md5Hasher::new();
        for (file, checksum) in self.files.iter().zip(&checksums) {
            hash.update(checksum.as_str());
            hash.update(b"  ");
            hash.update(file.name.as_bytes());
            hash.update(b"\n");
        }
        let digest = format!("{:032x}", u128::from_be_bytes(hash.finalize().into()))
            .parse()
            .map_err(ApiError::internal)?;
        if self
            .expected_digest
            .as_ref()
            .is_some_and(|expected| *expected != digest)
        {
            return Err(unknown_revision());
        }
        Ok((digest, checksums))
    }
}

impl FlatFile {
    async fn checksum(
        &self,
        store: LayerSource<'_>,
        project: &ProjectName,
        snapshot: i64,
    ) -> Result<Md5, ApiError> {
        CHECKSUMS
            .try_get_with(self.sha256.clone(), async {
                let download = store.open_file(project, snapshot, &self.path, None).await?;
                if download.len != self.size {
                    return Err(ApiError::internal("layer recipe size changed"));
                }
                let mut hash = Md5Hasher::new();
                let mut remaining = self.size;
                let mut body = download.body;
                while let Some(bytes) = body.try_next().await.map_err(ApiError::internal)? {
                    remaining = remaining
                        .checked_sub(bytes.len() as u64)
                        .ok_or_else(|| ApiError::internal("layer recipe exceeded declared size"))?;
                    hash.update(bytes);
                }
                if remaining != 0 {
                    return Err(ApiError::internal("layer recipe was truncated"));
                }
                format!("{:032x}", u128::from_be_bytes(hash.finalize().into()))
                    .parse()
                    .map_err(ApiError::internal)
            })
            .await
            .map_err(|error| (*error).clone())
    }
}

enum SnapshotRevision {
    Latest,
    Commit(CommitSha),
    Digest(SrcMd5),
}

async fn select_snapshot(
    conn: &mut sqlx::PgConnection,
    project_id: i64,
    revision: SnapshotRevision,
) -> Result<(Option<layers::LayerSnapshot>, Option<SrcMd5>), ApiError> {
    let current = layers::current(conn, project_id)
        .await
        .map_err(ApiError::internal)?;
    match revision {
        SnapshotRevision::Latest => Ok((current, None)),
        SnapshotRevision::Digest(digest) => Ok((current, Some(digest))),
        SnapshotRevision::Commit(commit)
            if current
                .as_ref()
                .is_some_and(|snapshot| snapshot.commit_sha == commit) =>
        {
            Ok((current, None))
        }
        SnapshotRevision::Commit(commit) => {
            let source = scm::find_source(conn, project_id, None)
                .await
                .map_err(ApiError::internal)?;
            let source_url = source
                .as_ref()
                .map(|source| source.url.for_layer())
                .transpose()
                .map_err(ApiError::internal)?;
            let subdir = match &source_url {
                Some(url) => url.subdir(),
                None => current
                    .as_ref()
                    .and_then(|snapshot| snapshot.subdir.as_ref()),
            };
            let snapshot = layers::by_commit(conn, project_id, &commit, subdir)
                .await
                .map_err(ApiError::internal)?
                .ok_or_else(unknown_revision)?;
            Ok((Some(snapshot), None))
        }
    }
}

fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn package_limit() -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "layer_package_too_large",
        "A layer package may contain at most 256 files and 16 MiB",
    )
}

fn unknown_revision() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "unknown_revision",
        "no such revision",
    )
}
