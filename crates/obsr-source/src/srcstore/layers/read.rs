use std::cmp::Ordering;
use std::collections::BTreeMap;

use axum::body::{Body, Bytes, to_bytes};
use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use obsr_db::yocto::layers::{self, LayerSnapshot};
use obsr_filestore::ObjectReader;
use obsr_model::types::{ProjectName, Sha256};
use obsr_proto::capability::StorageAccess;
use obsr_storage_client::routes::{
    LAYER_BLOB_PATH, LAYER_DIFF_PATH, LAYER_FILE_PATH, LAYER_MANIFEST_PATH, LAYER_TREE_PATH,
};
use obsr_storage_client::server::auth::{
    AuthError, ServiceCaller, ServiceOrWorkerCaller, WorkerCaller,
};
use obsr_storage_client::server::response::{ApiError, BlobRead, ReadMethod, ReadSelection};
use obsr_storage_client::v1::layers::{
    LayerDiffChange, LayerDiffChangeKind, LayerDiffQuery, LayerDiffSummary, LayerEntry,
    LayerEntryKind, LayerFileDiff, LayerFileQuery, LayerManifest, LayerTree, LayerTreeEntry,
    LayerTreeEntryKind, LayerTreeQuery, TreePath,
};
use sha2::Digest as _;
use sqlx::PgConnection;

use crate::srcstore::diff::{MAX_BLOB_BYTES, layer_file_diff, limit_error};
use crate::srcstore::routes::{invalid_path, lower_hex, store_error};
use crate::srcstore::state::{database_error, not_found};
use crate::srcstore::{SrcstoreState, cpu};

use super::{blob_path, load_manifest};

type SnapshotPath = Result<Path<(ProjectName, i64)>, PathRejection>;
type BlobPath = Result<Path<(ProjectName, i64, Sha256)>, PathRejection>;

pub(in crate::srcstore) fn router(external_prefix: &str) -> Router<SrcstoreState> {
    let mut routes = Router::new()
        .without_v07_checks()
        .route(LAYER_MANIFEST_PATH, get(manifest))
        .route(LAYER_BLOB_PATH, get(blob).head(blob))
        .route(LAYER_TREE_PATH, get(tree))
        .route(LAYER_FILE_PATH, get(file).head(file))
        .route(LAYER_DIFF_PATH, get(diff));
    if !external_prefix.is_empty() {
        routes = routes
            .route(
                &format!("{external_prefix}{LAYER_MANIFEST_PATH}"),
                get(worker_manifest),
            )
            .route(
                &format!("{external_prefix}{LAYER_BLOB_PATH}"),
                get(worker_blob).head(worker_blob),
            );
    }
    routes
}

async fn snapshot(
    conn: &mut PgConnection,
    project: i64,
    id: i64,
) -> Result<LayerSnapshot, ApiError> {
    layers::by_id(conn, project, id)
        .await
        .map_err(database_error)?
        .ok_or_else(|| not_found("snapshot_not_found", "layer snapshot not found"))
}

async fn project_snapshot(
    state: &SrcstoreState,
    project: &ProjectName,
    id: i64,
) -> Result<LayerSnapshot, ApiError> {
    let mut conn = state.db().pool().acquire().await.map_err(database_error)?;
    let project = state.owned_project(&mut conn, project).await?;
    snapshot(&mut conn, project.id, id).await
}

async fn manifest(
    caller: ServiceOrWorkerCaller,
    State(state): State<SrcstoreState>,
    route: SnapshotPath,
) -> axum::response::Result<Response> {
    read_manifest(&caller, &state, route).await
}

async fn worker_manifest(
    WorkerCaller(capability): WorkerCaller,
    State(state): State<SrcstoreState>,
    route: SnapshotPath,
) -> axum::response::Result<Response> {
    read_manifest(&ServiceOrWorkerCaller::Worker(capability), &state, route).await
}

async fn read_manifest(
    caller: &ServiceOrWorkerCaller,
    state: &SrcstoreState,
    route: SnapshotPath,
) -> axum::response::Result<Response> {
    let Path((project, id)) = route.map_err(invalid_path)?;
    authorize_layer(caller, &project, id)?;
    let snapshot = project_snapshot(state, &project, id).await?;
    let manifest = load_manifest(state, &snapshot.manifest_sha256).await?;
    Ok(Json(&manifest.manifest).into_response())
}

async fn blob(
    caller: ServiceOrWorkerCaller,
    State(state): State<SrcstoreState>,
    route: BlobPath,
    method: Method,
    headers: HeaderMap,
) -> axum::response::Result<Response> {
    read_blob(&caller, &state, route, &method, &headers).await
}

async fn worker_blob(
    WorkerCaller(capability): WorkerCaller,
    State(state): State<SrcstoreState>,
    route: BlobPath,
    method: Method,
    headers: HeaderMap,
) -> axum::response::Result<Response> {
    read_blob(
        &ServiceOrWorkerCaller::Worker(capability),
        &state,
        route,
        &method,
        &headers,
    )
    .await
}

async fn read_blob(
    caller: &ServiceOrWorkerCaller,
    state: &SrcstoreState,
    route: BlobPath,
    method: &Method,
    headers: &HeaderMap,
) -> axum::response::Result<Response> {
    let Path((project, id, digest)) = route.map_err(invalid_path)?;
    authorize_layer(caller, &project, id)?;
    let snapshot = project_snapshot(state, &project, id).await?;
    let manifest = load_manifest(state, &snapshot.manifest_sha256).await?;
    let size = manifest
        .blob_size(&digest)
        .ok_or_else(|| not_found("blob_not_found", "blob not found in layer snapshot"))?;
    Ok(serve_blob(state, &digest, size, method, headers).await?)
}

fn authorize_layer(
    caller: &ServiceOrWorkerCaller,
    project: &ProjectName,
    snapshot_id: i64,
) -> Result<(), AuthError> {
    match caller {
        ServiceOrWorkerCaller::Service => Ok(()),
        ServiceOrWorkerCaller::Worker(capability) => capability
            .authorize(&StorageAccess::ReadLayer {
                project: project.as_str(),
                snapshot_id,
            })
            .map_err(|_| AuthError::Forbidden),
    }
}

async fn tree(
    _caller: ServiceCaller,
    State(state): State<SrcstoreState>,
    route: SnapshotPath,
    query: Result<Query<LayerTreeQuery>, QueryRejection>,
) -> Result<Json<LayerTree>, ApiError> {
    let Path((project, id)) = route.map_err(invalid_path)?;
    let Query(query) = query.map_err(invalid_query)?;
    let snapshot = project_snapshot(&state, &project, id).await?;
    let manifest = load_manifest(&state, &snapshot.manifest_sha256).await?;
    let root = snapshot.subdir.as_ref().map(|path| path.as_str());
    LayerView::new(&manifest.manifest, root)
        .tree(query.path.as_ref())
        .map(Json)
}

async fn file(
    _caller: ServiceCaller,
    State(state): State<SrcstoreState>,
    route: SnapshotPath,
    method: Method,
    headers: HeaderMap,
    query: Result<Query<LayerFileQuery>, QueryRejection>,
) -> Result<Response, ApiError> {
    let Path((project, id)) = route.map_err(invalid_path)?;
    let Query(query) = query.map_err(invalid_query)?;
    let snapshot = project_snapshot(&state, &project, id).await?;
    let manifest = load_manifest(&state, &snapshot.manifest_sha256).await?;
    let root = snapshot.subdir.as_ref().map(|path| path.as_str());
    let view = LayerView::new(&manifest.manifest, root);
    match view.entry(&query.path).ok_or_else(file_not_found)? {
        LayerEntryKind::File { sha256, size } | LayerEntryKind::Exec { sha256, size } => {
            serve_blob(&state, sha256, *size, &method, &headers).await
        }
        LayerEntryKind::Symlink { target } => serve_link(target, &method, &headers),
        LayerEntryKind::Gitlink => Err(invalid_manifest()),
    }
}

async fn diff(
    _caller: ServiceCaller,
    State(state): State<SrcstoreState>,
    route: Result<Path<ProjectName>, PathRejection>,
    query: Result<Query<LayerDiffQuery>, QueryRejection>,
) -> Result<Response, ApiError> {
    let Path(project) = route.map_err(invalid_path)?;
    let Query(query) = query.map_err(invalid_query)?;
    let (old, new) = {
        let mut conn = state.db().pool().acquire().await.map_err(database_error)?;
        let project = state.owned_project(&mut conn, &project).await?;
        let old = snapshot(&mut conn, project.id, query.from).await?;
        let new = if query.from == query.to {
            None
        } else {
            Some(snapshot(&mut conn, project.id, query.to).await?)
        };
        (old, new)
    };

    let new = new.as_ref().unwrap_or(&old);
    let left = load_manifest(&state, &old.manifest_sha256).await?;
    let right = if old.manifest_sha256 == new.manifest_sha256 {
        None
    } else {
        Some(load_manifest(&state, &new.manifest_sha256).await?)
    };
    let left_view = LayerView::new(
        &left.manifest,
        old.subdir.as_ref().map(|path| path.as_str()),
    );
    let right_view = LayerView::new(
        &right.as_deref().unwrap_or(&left).manifest,
        new.subdir.as_ref().map(|path| path.as_str()),
    );
    if let Some(path) = query.path {
        let patch = selected_diff(&state, path, &left_view, &right_view).await?;
        Ok(Json(patch).into_response())
    } else if right.is_none() && old.subdir == new.subdir {
        Ok(Json(LayerDiffSummary {
            changes: Vec::new(),
        })
        .into_response())
    } else {
        Ok(Json(summary(&left_view, &right_view)).into_response())
    }
}

async fn open_blob(
    state: &SrcstoreState,
    digest: &Sha256,
    size: u64,
) -> Result<ObjectReader, ApiError> {
    let reader = state
        .volume()
        .open_object(&blob_path(digest))
        .await
        .map_err(store_error)?;
    if reader.len() != size {
        tracing::error!(%digest, expected_size = size, actual_size = reader.len(), "layer blob size disagrees with manifest");
        return Err(invalid_manifest());
    }
    Ok(reader)
}

async fn serve_blob(
    state: &SrcstoreState,
    digest: &Sha256,
    size: u64,
    method: &Method,
    headers: &HeaderMap,
) -> Result<Response, ApiError> {
    let reader = open_blob(state, digest, size).await?;
    let read = representation(method, headers, size, digest)?;
    let body = match read.selection() {
        ReadSelection::Head => Body::empty(),
        ReadSelection::Body { offset, length } => {
            Body::from_stream(reader.range(offset, length).await.map_err(store_error)?)
        }
    };
    Ok(read.into_response(body))
}

fn serve_link(target: &str, method: &Method, headers: &HeaderMap) -> Result<Response, ApiError> {
    let target = target.as_bytes();
    let digest = lower_hex(&sha2::Sha256::digest(target))
        .parse()
        .expect("32 digest bytes form a valid SHA-256");
    let read = representation(method, headers, target.len() as u64, &digest)?;
    let body = match read.selection() {
        ReadSelection::Head => Body::empty(),
        ReadSelection::Body { offset, length } => {
            let offset = offset as usize;
            Body::from(Bytes::copy_from_slice(
                &target[offset..offset + length as usize],
            ))
        }
    };
    Ok(read.into_response(body))
}

fn representation(
    method: &Method,
    headers: &HeaderMap,
    size: u64,
    digest: &Sha256,
) -> Result<BlobRead, ApiError> {
    let method = if method == Method::HEAD {
        ReadMethod::Head
    } else {
        ReadMethod::Get
    };
    let etag = HeaderValue::try_from(format!("\"{digest}\""))
        .expect("a quoted SHA-256 digest is a valid header");
    BlobRead::with_etag(method, headers, size, etag, Some(digest))
}

struct LayerView<'a> {
    entries: &'a [LayerEntry],
    prefix: String,
}

impl<'a> LayerView<'a> {
    fn new(manifest: &'a LayerManifest, root: Option<&str>) -> Self {
        let prefix = root.map_or_else(String::new, |root| format!("{root}/"));
        Self {
            entries: descendants(&manifest.entries, &prefix),
            prefix,
        }
    }

    fn entry(&self, path: &TreePath) -> Option<&'a LayerEntryKind> {
        self.entries
            .binary_search_by(|entry| entry.path.as_str()[self.prefix.len()..].cmp(path.as_str()))
            .ok()
            .map(|index| &self.entries[index].kind)
    }

    fn relative_entries(&self) -> impl Iterator<Item = (&'a str, &'a LayerEntryKind)> {
        let prefix_len = self.prefix.len();
        self.entries
            .iter()
            .map(move |entry| (&entry.path.as_str()[prefix_len..], &entry.kind))
    }

    fn tree(&self, path: Option<&TreePath>) -> Result<LayerTree, ApiError> {
        if let Some(path) = path
            && let Some(kind) = self.entry(path)
        {
            return Ok(LayerTree {
                entries: vec![LayerTreeEntry {
                    path: path.clone(),
                    kind: tree_kind(kind)?,
                }],
            });
        }
        let (entries, parent_len) = if let Some(path) = path {
            let prefix = format!("{}{}/", self.prefix, path.as_str());
            let entries = descendants(self.entries, &prefix);
            if entries.is_empty() {
                return Err(file_not_found());
            }
            (entries, path.as_str().len() + 1)
        } else {
            (self.entries, 0)
        };
        let mut children = BTreeMap::new();
        for entry in entries {
            let relative = &entry.path.as_str()[self.prefix.len()..];
            if let Some(slash) = relative[parent_len..].find('/') {
                children
                    .entry(&relative[..parent_len + slash])
                    .or_insert(LayerTreeEntryKind::Directory);
            } else {
                children.insert(relative, tree_kind(&entry.kind)?);
            }
        }
        Ok(LayerTree {
            entries: children
                .into_iter()
                .map(|(path, kind)| LayerTreeEntry {
                    path: relative_path(path),
                    kind,
                })
                .collect(),
        })
    }
}

fn descendants<'a>(entries: &'a [LayerEntry], prefix: &str) -> &'a [LayerEntry] {
    if prefix.is_empty() {
        return entries;
    }
    let start = entries.partition_point(|entry| entry.path.as_str() < prefix);
    let tail = &entries[start..];
    let end = tail.partition_point(|entry| entry.path.as_str().starts_with(prefix));
    &tail[..end]
}

fn relative_path(path: &str) -> TreePath {
    TreePath::parse(path).expect("a component-aligned slice of a validated path is valid")
}

fn tree_kind(kind: &LayerEntryKind) -> Result<LayerTreeEntryKind, ApiError> {
    Ok(match kind {
        LayerEntryKind::File { sha256, size } => LayerTreeEntryKind::File {
            sha256: sha256.clone(),
            size: *size,
        },
        LayerEntryKind::Exec { sha256, size } => LayerTreeEntryKind::Exec {
            sha256: sha256.clone(),
            size: *size,
        },
        LayerEntryKind::Symlink { target } => LayerTreeEntryKind::Symlink {
            target: target.clone(),
        },
        LayerEntryKind::Gitlink => return Err(invalid_manifest()),
    })
}

fn summary(old: &LayerView<'_>, new: &LayerView<'_>) -> LayerDiffSummary {
    use LayerDiffChangeKind::{Added, Deleted, ModeChanged, Modified};

    let mut changes = Vec::new();
    let mut old = old.relative_entries().peekable();
    let mut new = new.relative_entries().peekable();
    let mut push = |path, kind| {
        changes.push(LayerDiffChange {
            path: relative_path(path),
            kind,
        });
    };
    while let (Some(&(left, before)), Some(&(right, after))) = (old.peek(), new.peek()) {
        match left.cmp(right) {
            Ordering::Less => {
                push(left, Deleted);
                old.next();
            }
            Ordering::Greater => {
                push(right, Added);
                new.next();
            }
            Ordering::Equal => {
                if before != after {
                    let kind = if same_blob(before, after) {
                        ModeChanged
                    } else {
                        Modified
                    };
                    push(left, kind);
                }
                old.next();
                new.next();
            }
        }
    }
    for (path, _) in old {
        push(path, Deleted);
    }
    for (path, _) in new {
        push(path, Added);
    }
    LayerDiffSummary { changes }
}

fn same_blob(before: &LayerEntryKind, after: &LayerEntryKind) -> bool {
    before.blob().is_some_and(|blob| after.blob() == Some(blob))
}

async fn selected_diff(
    state: &SrcstoreState,
    path: TreePath,
    old: &LayerView<'_>,
    new: &LayerView<'_>,
) -> Result<LayerFileDiff, ApiError> {
    let before = old.entry(&path);
    let after = new.entry(&path);
    if before.is_none() && after.is_none() {
        return Err(file_not_found());
    }
    if before == after {
        return Ok(LayerFileDiff::Unchanged);
    }
    if let (Some(before), Some(after)) = (before, after)
        && same_blob(before, after)
    {
        return layer_file_diff(
            path.as_str(),
            Some((git_mode(before)?, &[])),
            Some((git_mode(after)?, &[])),
        );
    }
    if before
        .into_iter()
        .chain(after)
        .filter_map(LayerEntryKind::blob)
        .any(|(_, size)| size > MAX_BLOB_BYTES as u64)
    {
        return Err(limit_error("layer file exceeds the diff input byte limit"));
    }
    let slot = cpu::acquire().await;
    let before = diff_input(state, before).await?;
    let after = diff_input(state, after).await?;
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        layer_file_diff(
            path.as_str(),
            before.as_ref().map(|(mode, bytes)| (*mode, bytes.as_ref())),
            after.as_ref().map(|(mode, bytes)| (*mode, bytes.as_ref())),
        )
    })
    .await
    .map_err(|error| {
        tracing::error!(%error, "layer diff worker failed");
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "layer diff worker failed",
        )
    })?
}

fn git_mode(kind: &LayerEntryKind) -> Result<u32, ApiError> {
    match kind {
        LayerEntryKind::File { .. } => Ok(0o100644),
        LayerEntryKind::Exec { .. } => Ok(0o100755),
        LayerEntryKind::Symlink { .. } => Ok(0o120000),
        LayerEntryKind::Gitlink => Err(invalid_manifest()),
    }
}

async fn diff_input(
    state: &SrcstoreState,
    kind: Option<&LayerEntryKind>,
) -> Result<Option<(u32, Bytes)>, ApiError> {
    let Some(kind) = kind else {
        return Ok(None);
    };
    let bytes = match kind {
        LayerEntryKind::File { sha256, size } | LayerEntryKind::Exec { sha256, size } => {
            let reader = open_blob(state, sha256, *size).await?;
            let stream = reader.range(0, *size).await.map_err(store_error)?;
            let bytes = to_bytes(Body::from_stream(stream), *size as usize)
                .await
                .map_err(|error| {
                    tracing::error!(%sha256, %error, "layer diff could not read stored file");
                    invalid_manifest()
                })?;
            if bytes.len() as u64 != *size {
                return Err(invalid_manifest());
            }
            bytes
        }
        LayerEntryKind::Symlink { target } => Bytes::copy_from_slice(target.as_bytes()),
        LayerEntryKind::Gitlink => return Err(invalid_manifest()),
    };
    Ok(Some((git_mode(kind)?, bytes)))
}

fn invalid_query(_: QueryRejection) -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "invalid_query",
        "invalid layer query",
    )
}

fn file_not_found() -> ApiError {
    not_found("file_not_found", "path not found in layer snapshot")
}

fn invalid_manifest() -> ApiError {
    ApiError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "invalid_layer_manifest",
        "stored layer content disagrees with layer manifest",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(entries: &[(&str, LayerEntryKind)]) -> LayerManifest {
        let mut entries: Vec<_> = entries
            .iter()
            .map(|(path, kind)| LayerEntry {
                path: relative_path(path),
                kind: kind.clone(),
            })
            .collect();
        entries.sort_unstable_by(|a, b| a.path.cmp(&b.path));
        let manifest = LayerManifest {
            version: 1,
            entries,
        };
        manifest.validate().expect("valid snapshot");
        manifest
    }

    fn link(target: &str) -> LayerEntryKind {
        LayerEntryKind::Symlink {
            target: target.to_owned(),
        }
    }

    #[test]
    fn browser_lists_immediate_children_without_following_links_or_crossing_root() {
        let snapshot = manifest(&[
            ("meta/recipes/one.bb", link("actual.bb")),
            ("meta/recipes/two.bb", link("one.bb")),
            ("meta/recipes-extra", link("../outside")),
            ("meta-mirror/not-visible", link("one.bb")),
            ("outside", link("missing")),
        ]);
        let view = LayerView::new(&snapshot, Some("meta"));
        assert_eq!(
            view.tree(None).expect("root listing").entries,
            vec![
                LayerTreeEntry {
                    path: relative_path("recipes"),
                    kind: LayerTreeEntryKind::Directory,
                },
                LayerTreeEntry {
                    path: relative_path("recipes-extra"),
                    kind: LayerTreeEntryKind::Symlink {
                        target: "../outside".into(),
                    },
                },
            ]
        );
        let entries = view
            .tree(Some(&relative_path("recipes")))
            .expect("directory listing")
            .entries;
        assert!(
            entries
                .iter()
                .map(|entry| entry.path.as_str())
                .eq(["recipes/one.bb", "recipes/two.bb"])
        );
        assert!(view.tree(Some(&relative_path("outside"))).is_err());
        assert!(
            view.tree(Some(&relative_path("recipes-extra/missing")))
                .is_err()
        );
    }

    #[test]
    fn summary_compares_each_layer_root_and_records_mode_changes_and_renames() {
        let sha256: Sha256 = "1234".repeat(16).parse().expect("digest");
        let old = manifest(&[
            ("old-root/identical", link("target")),
            ("old-root/old-name", link("target")),
            (
                "old-root/script",
                LayerEntryKind::File {
                    sha256: sha256.clone(),
                    size: 5,
                },
            ),
            ("new-root/unrelated", link("target")),
        ]);
        let new = manifest(&[
            ("new-root/identical", link("target")),
            ("new-root/new-name", link("target")),
            ("new-root/script", LayerEntryKind::Exec { sha256, size: 5 }),
            ("old-root/unrelated", link("target")),
        ]);
        let summary = summary(
            &LayerView::new(&old, Some("old-root")),
            &LayerView::new(&new, Some("new-root")),
        );
        assert!(
            summary
                .changes
                .iter()
                .map(|change| (change.path.as_str(), change.kind))
                .eq([
                    ("new-name", LayerDiffChangeKind::Added),
                    ("old-name", LayerDiffChangeKind::Deleted),
                    ("script", LayerDiffChangeKind::ModeChanged),
                ])
        );
    }

    #[test]
    fn selected_diff_shows_relative_unified_headers_and_mode() {
        let result = layer_file_diff(
            "recipes/one.bb",
            Some((0o100644, b"old\n")),
            Some((0o100755, b"new\n")),
        )
        .expect("text diff");
        let LayerFileDiff::Text { patch } = result else {
            panic!("expected unified text diff, got {result:?}");
        };
        assert!(patch.contains("old mode 100644\nnew mode 100755\n"));
        assert!(patch.contains("--- a/recipes/one.bb\n+++ b/recipes/one.bb\n"));
        assert!(patch.contains("@@ -1,1 +1,1 @@\n-old\n+new\n"));
    }

    #[test]
    fn selected_diff_marks_binary_and_limits_unmatched_text_work() {
        assert_eq!(
            layer_file_diff("file", Some((0o100644, b"\0a")), Some((0o100644, b"\0b")))
                .expect("binary result"),
            LayerFileDiff::Binary
        );
        let old = "x\n".repeat(5_000);
        let new = "y\n".repeat(5_000);
        let (status, body) = layer_file_diff(
            "file",
            Some((0o100644, old.as_bytes())),
            Some((0o100644, new.as_bytes())),
        )
        .expect_err("unmatched text exceeds the comparison budget")
        .into_parts();
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(body.error, "diff_too_large");
    }
}
