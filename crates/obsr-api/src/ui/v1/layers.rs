//! Browse immutable source trees and compare snapshots within a single project.

use axum::{
    Extension, Json,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, Method, header},
    response::Response,
};
use obsr_backend::source::layers::{
    LayerDiffChange, LayerDiffChangeKind, LayerFileDiff, LayerTreeEntry, LayerTreeEntryKind,
    TreePath,
};
use obsr_db::{
    source::projects::PageLimit,
    yocto::{layers as snapshots, projects},
};
use obsr_model::{types::ProjectName, yocto::YoctoRole};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::{
    app::AppState,
    auth::Principal,
    error::ApiError,
    routes::{build::binaries::stream_download, files::byte_range},
    source::{invalid, layers},
    ui::{UiError, problem::Problem},
};

const SNAPSHOTS: &str = "/ui-api/v1/projects/{project}/layer/snapshots";
const TREE: &str = "/ui-api/v1/projects/{project}/layer/snapshots/{id}/tree";
const FILE: &str = "/ui-api/v1/projects/{project}/layer/snapshots/{id}/file";
const DIFF: &str = "/ui-api/v1/projects/{project}/layer/diff";
const MAX_ITEMS: usize = 10_000;

pub(crate) fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(snapshot_page))
        .routes(routes!(tree))
        .routes(routes!(file))
        .routes(routes!(diff))
}

#[derive(Deserialize, IntoParams)]
struct SnapshotQuery {
    /// The previous page's next_before.
    before: Option<i64>,
    #[param(minimum = 1, maximum = 500, default = 100)]
    limit: Option<u16>,
}

#[derive(Serialize, ToSchema)]
struct SnapshotPage {
    items: Vec<Snapshot>,
    #[schema(required)]
    next_before: Option<i64>,
}

#[derive(Serialize, ToSchema)]
struct Snapshot {
    id: i64,
    commit_sha: String,
    #[schema(required)]
    subdir: Option<String>,
    manifest_sha256: String,
    /// Git commit time in Unix seconds.
    #[schema(required)]
    commit_time: Option<i64>,
    #[schema(required)]
    commit_author: Option<String>,
    #[schema(required)]
    commit_subject: Option<String>,
    /// Snapshot creation time in Unix seconds.
    created_at: i64,
}

impl From<snapshots::LayerSnapshot> for Snapshot {
    fn from(snapshot: snapshots::LayerSnapshot) -> Self {
        Self {
            id: snapshot.id,
            commit_sha: snapshot.commit_sha.to_string(),
            subdir: snapshot.subdir.map(|path| path.to_string()),
            manifest_sha256: snapshot.manifest_sha256.into(),
            commit_time: snapshot.commit_time.map(|time| time.unix_timestamp()),
            commit_author: snapshot.commit_author,
            commit_subject: snapshot.commit_subject,
            created_at: snapshot.created_at.unix_timestamp(),
        }
    }
}

/// List this project's immutable snapshots, newest snapshot ID first.
#[utoipa::path(
    get, path = SNAPSHOTS, operation_id = "listLayerSnapshots",
    params(("project" = String, Path), SnapshotQuery),
    security((), ("sessionCookie" = [])),
    responses(
        (status = 200, body = SnapshotPage),
        (status = 403, description = "Project sources are protected"),
        (status = 404, description = "Layer or BitBake project is not visible or does not exist")
    )
)]
async fn snapshot_page(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(project): Path<ProjectName>,
    Query(query): Query<SnapshotQuery>,
) -> Result<Json<SnapshotPage>, UiError> {
    let project_id = project_source(&state, &principal, &project).await?;
    let limit = PageLimit::new(query.limit.unwrap_or(100)).ok_or_else(|| invalid("limit"))?;
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    let role = projects::by_project(&mut conn, project_id)
        .await
        .map_err(ApiError::internal)?;
    if !role.is_some_and(|project| matches!(project.role, YoctoRole::Layer | YoctoRole::Bitbake)) {
        return Err(ApiError::missing().into());
    }
    let page = snapshots::snapshot_page(&mut conn, project_id, query.before, limit)
        .await
        .map_err(ApiError::internal)?;
    Ok(Json(SnapshotPage {
        items: page.items.into_iter().map(Into::into).collect(),
        next_before: page.next_before,
    }))
}

#[derive(Deserialize, IntoParams)]
struct TreeQuery {
    /// Layer-relative directory or file; omit to list the root.
    path: Option<String>,
}

#[derive(Serialize, ToSchema)]
struct TreeView {
    entries: Vec<TreeEntry>,
    /// True if more than 10,000 entries matched.
    truncated: bool,
}

#[derive(Serialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum TreeEntry {
    Directory {
        path: String,
    },
    File {
        path: String,
        sha256: String,
        size: u64,
    },
    Exec {
        path: String,
        sha256: String,
        size: u64,
    },
    Symlink {
        path: String,
        target: String,
    },
}

impl TryFrom<LayerTreeEntry> for TreeEntry {
    type Error = ApiError;

    fn try_from(entry: LayerTreeEntry) -> Result<Self, Self::Error> {
        let path = entry.path.as_str().to_owned();
        Ok(match entry.kind {
            LayerTreeEntryKind::Directory => Self::Directory { path },
            LayerTreeEntryKind::File { sha256, size } => Self::File {
                path,
                sha256: sha256.into(),
                size,
            },
            LayerTreeEntryKind::Exec { sha256, size } => Self::Exec {
                path,
                sha256: sha256.into(),
                size,
            },
            LayerTreeEntryKind::Symlink { target } => Self::Symlink { path, target },
            _ => return Err(ApiError::internal("unknown layer tree entry kind")),
        })
    }
}

/// List a directory's children in path order, or return a single file's metadata.
#[utoipa::path(
    get, path = TREE, operation_id = "getLayerTree",
    params(("project" = String, Path), ("id" = i64, Path), TreeQuery),
    security((), ("sessionCookie" = [])),
    responses(
        (status = 200, body = TreeView),
        (status = 400, description = "Invalid layer-relative path"),
        (status = 403, description = "Project sources are protected"),
        (status = 404, description = "Project, snapshot or path not found")
    )
)]
async fn tree(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path((project, id)): Path<(ProjectName, i64)>,
    Query(query): Query<TreeQuery>,
) -> Result<Json<TreeView>, UiError> {
    require_snapshots(&state, &principal, &project, id, id).await?;
    let path = query.path.as_deref().map(TreePath::parse).transpose()?;
    let tree = layers::storage(&state)?
        .tree(&project, id, path.as_ref())
        .await?;
    let truncated = tree.entries.len() > MAX_ITEMS;
    let entries = tree
        .entries
        .into_iter()
        .take(MAX_ITEMS)
        .map(TreeEntry::try_from)
        .collect::<Result<_, _>>()?;
    Ok(Json(TreeView { entries, truncated }))
}

#[derive(Deserialize, IntoParams)]
struct FilePathQuery {
    /// Required layer-relative file path.
    path: String,
}

/// Stream a single file. Symbolic links return their literal target, never the target file.
#[utoipa::path(
    get, path = FILE, operation_id = "getLayerFile",
    params(
        ("project" = String, Path), ("id" = i64, Path), FilePathQuery,
        ("Range" = Option<String>, Header, description = "A single byte range")
    ),
    security((), ("sessionCookie" = [])),
    responses(
        (status = 200, content_type = "application/octet-stream",
            headers(("Accept-Ranges" = String), ("ETag" = String),
                ("X-Content-Type-Options" = String), ("Content-Security-Policy" = String))),
        (status = 206, content_type = "application/octet-stream",
            headers(("Accept-Ranges" = String), ("ETag" = String), ("Content-Range" = String),
                ("X-Content-Type-Options" = String), ("Content-Security-Policy" = String))),
        (status = 400, description = "Invalid layer-relative path"),
        (status = 403, description = "Project sources are protected"),
        (status = 404, description = "Project, snapshot or file not found"),
        (status = 416, description = "Unsatisfiable range", body = Problem<'_>,
            content_type = "application/problem+json", headers(("Content-Range" = String)))
    )
)]
async fn file(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path((project, id)): Path<(ProjectName, i64)>,
    Query(query): Query<FilePathQuery>,
    method: Method,
    headers: HeaderMap,
) -> Result<Response, UiError> {
    require_snapshots(&state, &principal, &project, id, id).await?;
    let path = TreePath::parse(&query.path)?;
    let store = layers::storage(&state)?;
    let range = byte_range(&headers);
    let download = if method == Method::HEAD {
        store.head_file(&project, id, &path, range).await?
    } else {
        store.open_file(&project, id, &path, range).await?
    };
    let mut response = stream_download(download, "application/octet-stream")?;
    let headers = response.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("sandbox"),
    );
    Ok(response)
}

#[derive(Deserialize, IntoParams)]
struct DiffQuery {
    /// The earlier snapshot ID.
    from: i64,
    /// The later snapshot ID.
    to: i64,
    /// Layer-relative file to compare; omit for a summary of changed paths.
    path: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(untagged)]
enum DiffView {
    Summary(DiffSummary),
    File(FileDiff),
}

#[derive(Serialize, ToSchema)]
struct DiffSummary {
    changes: Vec<DiffChange>,
    /// True if more than 10,000 paths changed.
    truncated: bool,
}

#[derive(Serialize, ToSchema)]
struct DiffChange {
    path: String,
    kind: DiffKind,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
enum DiffKind {
    Added,
    Deleted,
    Modified,
    ModeChanged,
}

impl TryFrom<LayerDiffChange> for DiffChange {
    type Error = ApiError;

    fn try_from(change: LayerDiffChange) -> Result<Self, Self::Error> {
        let kind = match change.kind {
            LayerDiffChangeKind::Added => DiffKind::Added,
            LayerDiffChangeKind::Deleted => DiffKind::Deleted,
            LayerDiffChangeKind::Modified => DiffKind::Modified,
            LayerDiffChangeKind::ModeChanged => DiffKind::ModeChanged,
            _ => return Err(ApiError::internal("unknown layer diff change")),
        };
        Ok(Self {
            path: change.path.as_str().to_owned(),
            kind,
        })
    }
}

#[derive(Serialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum FileDiff {
    Unchanged,
    Text { patch: String },
    Binary,
}

/// Compare two snapshots of the same project, optionally producing a unified diff for one file.
#[utoipa::path(
    get, path = DIFF, operation_id = "getLayerDiff",
    params(("project" = String, Path), DiffQuery),
    security((), ("sessionCookie" = [])),
    responses(
        (status = 200, body = DiffView),
        (status = 400, description = "Invalid layer-relative path or diff exceeds storage limits"),
        (status = 403, description = "Project sources are protected"),
        (status = 404, description = "Project, snapshot or file not found")
    )
)]
async fn diff(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(project): Path<ProjectName>,
    Query(query): Query<DiffQuery>,
) -> Result<Json<DiffView>, UiError> {
    require_snapshots(&state, &principal, &project, query.from, query.to).await?;
    let store = layers::storage(&state)?;
    let view = if let Some(path) = query.path {
        let path = TreePath::parse(&path)?;
        let file = match store
            .file_diff(&project, query.from, query.to, &path)
            .await?
        {
            LayerFileDiff::Unchanged => FileDiff::Unchanged,
            LayerFileDiff::Text { patch } => FileDiff::Text { patch },
            LayerFileDiff::Binary => FileDiff::Binary,
            _ => return Err(ApiError::internal("unknown layer file diff").into()),
        };
        DiffView::File(file)
    } else {
        let summary = store.diff(&project, query.from, query.to).await?;
        let truncated = summary.changes.len() > MAX_ITEMS;
        let changes = summary
            .changes
            .into_iter()
            .take(MAX_ITEMS)
            .map(DiffChange::try_from)
            .collect::<Result<_, _>>()?;
        DiffView::Summary(DiffSummary { changes, truncated })
    };
    Ok(Json(view))
}

async fn project_source(
    state: &AppState,
    principal: &Principal,
    project: &ProjectName,
) -> Result<i64, ApiError> {
    crate::source::yocto::require_source_access(state, principal, project).await
}

async fn require_snapshots(
    state: &AppState,
    principal: &Principal,
    project: &ProjectName,
    from: i64,
    to: i64,
) -> Result<(), ApiError> {
    let project_id = project_source(state, principal, project).await?;
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    for id in [Some(from), (from != to).then_some(to)]
        .into_iter()
        .flatten()
    {
        snapshots::by_id(&mut conn, project_id, id)
            .await
            .map_err(ApiError::internal)?
            .ok_or_else(ApiError::missing)?;
    }
    Ok(())
}
