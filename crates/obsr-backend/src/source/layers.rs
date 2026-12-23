//! Shard-routed layer browser reads for callers that have authorized the project.

use obsr_model::types::{ProjectName, Sha256};
use obsr_storage_client::StorageClient;
use obsr_storage_client::v1::layers as wire;
use serde::{Deserialize, Serialize};

use super::{ByteRange, SourceErrorKind, SourceServiceError};
use crate::Download;

/// A validated path relative to the layer root.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TreePath(wire::TreePath);

impl TreePath {
    /// Parses a layer path without normalizing its spelling.
    ///
    /// # Errors
    ///
    /// Returns an error if the path is not a confined, nonempty relative path.
    pub fn parse(path: &str) -> Result<Self, SourceServiceError> {
        wire::TreePath::parse(path).map(Self).map_err(|_| {
            SourceServiceError::new(
                SourceErrorKind::BadRequest,
                "invalid_path",
                "Invalid layer path",
            )
        })
    }

    /// Returns the original layer-relative spelling.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

/// The children of a layer directory, or the metadata for a single selected file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct LayerTree {
    /// Entries in layer-relative path order.
    pub entries: Vec<LayerTreeEntry>,
}

/// A visible entry in a Layer snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct LayerTreeEntry {
    /// Path relative to the layer root.
    pub path: TreePath,
    /// File type and content metadata.
    #[serde(flatten)]
    pub kind: LayerTreeEntryKind,
}

/// The type of an entry in a Layer snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[non_exhaustive]
pub enum LayerTreeEntryKind {
    /// An implicit directory.
    Directory,
    /// A regular file.
    File {
        /// SHA-256 content digest.
        sha256: Sha256,
        /// Size in bytes.
        size: u64,
    },
    /// An executable file.
    Exec {
        /// SHA-256 content digest.
        sha256: Sha256,
        /// Size in bytes.
        size: u64,
    },
    /// A symbolic link.
    Symlink {
        /// The original link target, never dereferenced.
        target: String,
    },
}

impl From<wire::LayerTree> for LayerTree {
    fn from(tree: wire::LayerTree) -> Self {
        use wire::LayerTreeEntryKind as Kind;
        Self {
            entries: tree
                .entries
                .into_iter()
                .map(|entry| LayerTreeEntry {
                    path: TreePath(entry.path),
                    kind: match entry.kind {
                        Kind::Directory => LayerTreeEntryKind::Directory,
                        Kind::File { sha256, size } => LayerTreeEntryKind::File { sha256, size },
                        Kind::Exec { sha256, size } => LayerTreeEntryKind::Exec { sha256, size },
                        Kind::Symlink { target } => LayerTreeEntryKind::Symlink { target },
                    },
                })
                .collect(),
        }
    }
}

/// Changed paths in a comparison of two Layer snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct LayerDiffSummary {
    /// Changes in layer-relative path order.
    pub changes: Vec<LayerDiffChange>,
}

/// The difference at one path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct LayerDiffChange {
    /// Path relative to each snapshot's layer root.
    pub path: TreePath,
    /// Effect of the change on the path.
    pub kind: LayerDiffChangeKind,
}

/// How one path changed between snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum LayerDiffChangeKind {
    /// Only present in the later snapshot.
    Added,
    /// Only present in the earlier snapshot.
    Deleted,
    /// The content or file type changed.
    Modified,
    /// Only the executable bit changed.
    ModeChanged,
}

impl From<wire::LayerDiffSummary> for LayerDiffSummary {
    fn from(summary: wire::LayerDiffSummary) -> Self {
        use wire::LayerDiffChangeKind as Kind;
        Self {
            changes: summary
                .changes
                .into_iter()
                .map(|change| LayerDiffChange {
                    path: TreePath(change.path),
                    kind: match change.kind {
                        Kind::Added => LayerDiffChangeKind::Added,
                        Kind::Deleted => LayerDiffChangeKind::Deleted,
                        Kind::Modified => LayerDiffChangeKind::Modified,
                        Kind::ModeChanged => LayerDiffChangeKind::ModeChanged,
                    },
                })
                .collect(),
        }
    }
}

/// The diff for a single layer-relative file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[non_exhaustive]
pub enum LayerFileDiff {
    /// The file contents and mode are identical.
    Unchanged,
    /// A unified diff, including mode changes where applicable.
    Text {
        /// Unified diff text.
        patch: String,
    },
    /// Binary content changed; there is no text patch.
    Binary,
}

impl From<wire::LayerFileDiff> for LayerFileDiff {
    fn from(diff: wire::LayerFileDiff) -> Self {
        match diff {
            wire::LayerFileDiff::Unchanged => Self::Unchanged,
            wire::LayerFileDiff::Text { patch } => Self::Text { patch },
            wire::LayerFileDiff::Binary => Self::Binary,
        }
    }
}

/// Reads files and differences relative to each snapshot's configured layer root.
///
/// The API must authorize read access to the project before making these calls.
#[derive(Debug, Clone, Copy)]
pub struct LayerSource<'a> {
    storage: &'a StorageClient,
}

impl<'a> LayerSource<'a> {
    pub(super) fn new(storage: &'a StorageClient) -> Self {
        Self { storage }
    }

    /// Lists a layer directory's children, or returns metadata for a selected file.
    ///
    /// # Errors
    ///
    /// Returns an error if the snapshot or path does not exist, or storage is unavailable.
    pub async fn tree(
        &self,
        project: &ProjectName,
        snapshot: i64,
        path: Option<&TreePath>,
    ) -> Result<LayerTree, SourceServiceError> {
        Ok(self
            .storage
            .layer_tree(project, snapshot, path.map(|path| &path.0))
            .await?
            .into())
    }

    /// Opens a file for streaming; a symlink is served as its literal target bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if the file or requested interval is unavailable.
    pub async fn open_file(
        &self,
        project: &ProjectName,
        snapshot: i64,
        path: &TreePath,
        range: Option<ByteRange>,
    ) -> Result<Download, SourceServiceError> {
        let response = self
            .storage
            .layer_file(project, snapshot, &path.0, range.map(ByteRange::wire))
            .await?;
        Download::from_response(response).map_err(SourceServiceError::internal)
    }

    /// Retrieves file representation metadata without opening a response body.
    ///
    /// # Errors
    ///
    /// Returns an error if the file or requested interval is unavailable.
    pub async fn head_file(
        &self,
        project: &ProjectName,
        snapshot: i64,
        path: &TreePath,
        range: Option<ByteRange>,
    ) -> Result<Download, SourceServiceError> {
        let response = self
            .storage
            .head_layer_file(project, snapshot, &path.0, range.map(ByteRange::wire))
            .await
            .map_err(SourceServiceError::layer_head)?;
        Download::from_response(response).map_err(SourceServiceError::internal)
    }

    /// Summarizes paths changed between snapshots of the same layer project.
    ///
    /// # Errors
    ///
    /// Returns an error if either snapshot or its tree is unavailable.
    pub async fn diff(
        &self,
        project: &ProjectName,
        from: i64,
        to: i64,
    ) -> Result<LayerDiffSummary, SourceServiceError> {
        Ok(self.storage.layer_diff(project, from, to).await?.into())
    }

    /// Returns a bounded unified diff or a binary marker for one layer-relative file.
    ///
    /// # Errors
    ///
    /// Returns an error if neither snapshot contains the file, storage is unavailable,
    /// or the comparison exceeds storage limits.
    pub async fn file_diff(
        &self,
        project: &ProjectName,
        from: i64,
        to: i64,
        path: &TreePath,
    ) -> Result<LayerFileDiff, SourceServiceError> {
        Ok(self
            .storage
            .layer_file_diff(project, from, to, &path.0)
            .await?
            .into())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use futures_util::TryStreamExt as _;
    use obsr_storage_client::{
        CatalogFuture, ProjectPlacement, ServiceToken, ShardCatalog, ShardEndpoint, ShardId,
        ShardKind, ShardRouter,
    };
    use wiremock::matchers::{header, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::source::ContentRange;

    struct Catalog(ShardEndpoint);

    impl ShardCatalog for Catalog {
        fn endpoints(&self) -> CatalogFuture<'_, Vec<ShardEndpoint>> {
            Box::pin(async { Ok(vec![self.0.clone()]) })
        }

        fn placement<'a>(
            &'a self,
            project: &'a ProjectName,
        ) -> CatalogFuture<'a, Option<ProjectPlacement>> {
            Box::pin(async move {
                Ok((project.as_str() == "Layer").then_some(ProjectPlacement {
                    src: self.0.id,
                    repo: ShardId(25),
                }))
            })
        }
    }

    #[tokio::test]
    async fn layer_facade_preserves_ranges_and_head_errors_from_the_source_shard() {
        let shard = MockServer::start().await;
        let url = shard.uri().parse::<reqwest::Url>().expect("shard URL");
        let dir = tempfile::tempdir().expect("token directory");
        let token_path = dir.path().join("token");
        std::fs::write(&token_path, "test-storage-token\n").expect("write storage token");
        let storage = StorageClient::new(
            ShardRouter::new(Arc::new(Catalog(ShardEndpoint {
                id: ShardId(41),
                kind: ShardKind::Source,
                name: "layer-source".into(),
                internal_url: url.clone(),
                external_url: url,
            }))),
            ServiceToken::new(token_path),
        )
        .expect("storage client");
        let layers = LayerSource::new(&storage);
        let project = "Layer".parse().expect("project name");
        let relative = TreePath::parse(r"conf/a\x2db").expect("file path");
        let endpoint = "/v1/layers/Layer/88/file";
        Mock::given(method("GET"))
            .and(path(endpoint))
            .and(query_param("path", relative.as_str()))
            .and(header("authorization", "Bearer test-storage-token"))
            .and(header("range", "bytes=1-2"))
            .respond_with(
                ResponseTemplate::new(206)
                    .insert_header("content-range", "bytes 1-2/5")
                    .insert_header("etag", "\"file-etag\"")
                    .set_body_bytes("bc"),
            )
            .expect(1)
            .mount(&shard)
            .await;
        Mock::given(method("HEAD"))
            .and(path(endpoint))
            .and(query_param("path", relative.as_str()))
            .and(header("range", "bytes=5-"))
            .respond_with(ResponseTemplate::new(416).insert_header("content-range", "bytes */5"))
            .expect(1)
            .mount(&shard)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/layers/Layer/88/tree"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "entries": [{"path": "conf", "kind": "directory"}]
            })))
            .expect(1)
            .mount(&shard)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/layers/Layer/diff"))
            .and(query_param("from", "87"))
            .and(query_param("to", "88"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "changes": [{"path": "bin/run", "kind": "mode_changed"}]
            })))
            .expect(1)
            .mount(&shard)
            .await;

        let download = layers
            .open_file(
                &project,
                88,
                &relative,
                Some(ByteRange::Inclusive { start: 1, end: 2 }),
            )
            .await
            .expect("open partial file");
        assert_eq!(download.etag.as_deref(), Some("\"file-etag\""));
        let selected = download.content_range.expect("range metadata");
        assert_eq!(
            (selected.start, selected.end, selected.complete_length),
            (1, 2, 5)
        );
        let bytes = download
            .body
            .try_fold(Vec::new(), |mut body, chunk| async move {
                body.extend_from_slice(&chunk);
                Ok(body)
            })
            .await
            .expect("download range");
        assert_eq!(bytes.as_slice(), b"bc");

        let error = layers
            .head_file(&project, 88, &relative, Some(ByteRange::From(5)))
            .await
            .expect_err("unsatisfiable range");
        assert_eq!(error.kind, SourceErrorKind::BadRequest);
        assert_eq!(error.code, "range_not_satisfiable");
        assert_eq!(
            error.content_range(),
            Some(ContentRange::Unsatisfied { complete_length: 5 })
        );
        let tree = layers.tree(&project, 88, None).await.expect("root listing");
        let [entry] = tree.entries.as_slice() else {
            panic!("expected a single root entry");
        };
        assert_eq!(entry.path.as_str(), "conf");
        assert_eq!(entry.kind, LayerTreeEntryKind::Directory);
        let diff = layers.diff(&project, 87, 88).await.expect("diff summary");
        let [change] = diff.changes.as_slice() else {
            panic!("expected a single path change");
        };
        assert_eq!(change.path.as_str(), "bin/run");
        assert_eq!(change.kind, LayerDiffChangeKind::ModeChanged);
    }
}
