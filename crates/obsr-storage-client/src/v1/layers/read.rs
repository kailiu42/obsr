use obsr_model::types::Sha256;
use serde::{Deserialize, Deserializer, Serialize, de};

use super::{TreePath, UNSAFE_LAYER_PATH_MESSAGE, validate_path};

/// The direct children of a layer directory, or the one entry for a requested file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerTree {
    /// Entries in path order, relative to the layer root.
    pub entries: Vec<LayerTreeEntry>,
}

/// A file, link or implicit directory in the browser view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerTreeEntry {
    /// Path relative to the layer root, not the repository root.
    pub path: TreePath,
    /// Type and content metadata.
    #[serde(flatten)]
    pub kind: LayerTreeEntryKind,
}

/// Browser-visible entry types and their content metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LayerTreeEntryKind {
    /// An implicit directory with files beneath it.
    Directory,
    /// A regular file with mode 0644.
    File {
        /// Digest of the stored blob.
        sha256: Sha256,
        /// Length in bytes.
        size: u64,
    },
    /// A regular file with mode 0755.
    Exec {
        /// Digest of the stored blob.
        sha256: Sha256,
        /// Length in bytes.
        size: u64,
    },
    /// A symbolic link; its target is reported verbatim, never followed.
    Symlink {
        /// Link target recorded in Git.
        target: String,
    },
}

/// Paths that differ between two layer snapshots, without loading any file bodies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerDiffSummary {
    /// Changed paths in path order, relative to each snapshot's own layer root.
    pub changes: Vec<LayerDiffChange>,
}

/// How one path changed between snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerDiffChange {
    /// Path relative to the layer root.
    pub path: TreePath,
    /// Classification of the difference.
    pub kind: LayerDiffChangeKind,
}

/// Layer diff summary classifications. Renames are deletions and additions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LayerDiffChangeKind {
    /// The path exists only in the new snapshot.
    Added,
    /// The path exists only in the old snapshot.
    Deleted,
    /// The contents or file type differ.
    Modified,
    /// Only the executable bit differs.
    ModeChanged,
}

/// The result of comparing a selected file in two layer snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LayerFileDiff {
    /// The contents and mode are unchanged.
    Unchanged,
    /// A unified patch for text, including mode changes.
    Text {
        /// The patch body.
        patch: String,
    },
    /// Binary content differs; no patch is available.
    Binary,
}

/// Selects a layer-root-relative path for a tree listing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerTreeQuery {
    /// Omit the path or pass an empty value to list the root.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "root_path"
    )]
    pub path: Option<TreePath>,
}

fn root_path<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<TreePath>, D::Error> {
    let value = String::deserialize(deserializer)?;
    if value.is_empty() {
        Ok(None)
    } else {
        validate_path(&value).map_err(|_| de::Error::custom(UNSAFE_LAYER_PATH_MESSAGE))?;
        Ok(Some(TreePath(value)))
    }
}

/// Selects a single file relative to the layer root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerFileQuery {
    /// File whose bytes, or link target, are requested.
    pub path: TreePath,
}

/// Selects two snapshots from one project and optionally a file to compare.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerDiffQuery {
    /// Old snapshot ID.
    pub from: i64,
    /// New snapshot ID.
    pub to: i64,
    /// File relative to the layer root; omitted for the change summary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<TreePath>,
}
