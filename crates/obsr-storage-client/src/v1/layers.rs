//! Wire types and shared layout validation for immutable Yocto layer snapshots.

use std::collections::HashMap;
use std::fmt;
use std::str::FromStr;

use obsr_model::types::Sha256;
use serde::{Deserialize, Deserializer, Serialize};
use thiserror::Error;

mod read;

pub use read::{
    LayerDiffChange, LayerDiffChangeKind, LayerDiffQuery, LayerDiffSummary, LayerFileDiff,
    LayerFileQuery, LayerTree, LayerTreeEntry, LayerTreeEntryKind, LayerTreeQuery,
};

/// The supported canonical layer manifest format.
pub const LAYER_MANIFEST_VERSION: u8 = 1;
/// Maximum JSON body size for layer negotiation and settlement.
pub const MAX_LAYER_JSON_BYTES: usize = 32 * 1024 * 1024;
/// Maximum decoded Git commit object size.
pub const MAX_LAYER_COMMIT_BYTES: usize = 1024 * 1024;
/// Diagnostic identifying path validation failures during JSON deserialization.
pub const UNSAFE_LAYER_PATH_MESSAGE: &str = "unsafe layer path";

// Linux NAME_MAX and PATH_MAX (excluding the terminating NUL).
const MAX_COMPONENT_BYTES: usize = 255;
const MAX_PATH_BYTES: usize = 4095;
const MAX_SYMLINK_HOPS: usize = 40;

/// A nonempty, repository-relative UTF-8 pathname using Unix separators.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct TreePath(String);

impl TreePath {
    /// Parses a relative path without normalizing its spelling.
    ///
    /// # Errors
    ///
    /// Returns [`LayerRejection::UnsafePath`] for invalid paths or components.
    pub fn parse(path: &str) -> Result<Self, LayerRejection> {
        validate_path(path)?;
        Ok(Self(path.to_owned()))
    }

    /// Returns the original spelling of the path.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for TreePath {
    type Err = LayerRejection;

    fn from_str(path: &str) -> Result<Self, Self::Err> {
        Self::parse(path)
    }
}

impl fmt::Display for TreePath {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for TreePath {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let path = String::deserialize(deserializer)?;
        validate_path(&path).map_err(|_| serde::de::Error::custom(UNSAFE_LAYER_PATH_MESSAGE))?;
        Ok(Self(path))
    }
}

fn validate_path(path: &str) -> Result<(), LayerRejection> {
    if path.len() > MAX_PATH_BYTES
        || path
            .split('/')
            .any(|part| matches!(part, "" | "." | "..") || !valid_component(part))
    {
        return Err(LayerRejection::UnsafePath);
    }
    Ok(())
}

fn valid_component(part: &str) -> bool {
    part.len() <= MAX_COMPONENT_BYTES
        && !part.eq_ignore_ascii_case(".git")
        && !part.chars().any(char::is_control)
}

/// The complete repository tree, independent of the layer's selected subdirectory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LayerManifest {
    /// Manifest format version.
    pub version: u8,
    /// Leaf entries in strictly increasing pathname order.
    pub entries: Vec<LayerEntry>,
}

/// A single path and its contents or symbolic link target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerEntry {
    /// Repository-relative leaf path.
    pub path: TreePath,
    /// Leaf type and its representation.
    #[serde(flatten)]
    pub kind: LayerEntryKind,
}

/// File types representable in a layer manifest; directories are implicit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum LayerEntryKind {
    /// A regular non-executable file.
    File {
        /// Content digest independent of file mode.
        sha256: Sha256,
        /// Raw file size in bytes.
        size: u64,
    },
    /// A regular executable file.
    Exec {
        /// Content digest independent of file mode.
        sha256: Sha256,
        /// Raw file size in bytes.
        size: u64,
    },
    /// A symbolic link, stored without a blob.
    Symlink {
        /// Literal target relative to the link's parent.
        target: String,
    },
    /// A reported Git submodule, rejected before publication.
    Gitlink,
}

impl LayerEntryKind {
    /// Returns the content identity and size for a regular or executable file.
    #[must_use]
    pub fn blob(&self) -> Option<(&Sha256, u64)> {
        match self {
            Self::File { sha256, size } | Self::Exec { sha256, size } => Some((sha256, *size)),
            Self::Symlink { .. } | Self::Gitlink => None,
        }
    }
}

impl LayerManifest {
    /// Checks canonical ordering, file layout, blob metadata and symlink confinement.
    ///
    /// # Errors
    ///
    /// Rejects unsupported versions or entries and noncanonical or unsafe trees.
    pub fn validate(&self) -> Result<(), LayerRejection> {
        if self.version != LAYER_MANIFEST_VERSION {
            return Err(LayerRejection::InvalidResult);
        }

        let mut leaves = HashMap::with_capacity(self.entries.len());
        let mut sizes = HashMap::new();
        let mut previous = None;
        for LayerEntry { path, kind } in &self.entries {
            let path = path.as_str();
            if let Some(previous) = previous {
                if previous == path {
                    return Err(LayerRejection::UnsafePath);
                }
                if previous > path {
                    return Err(LayerRejection::InvalidResult);
                }
            }
            if path
                .match_indices('/')
                .any(|(end, _)| leaves.contains_key(&path[..end]))
            {
                return Err(LayerRejection::UnsafePath);
            }
            if let Some((hash, size)) = kind.blob()
                && *sizes.entry(hash).or_insert(size) != size
            {
                return Err(LayerRejection::InvalidResult);
            }
            match kind {
                LayerEntryKind::Gitlink => return Err(LayerRejection::Submodule),
                LayerEntryKind::Symlink { target } => validate_target(target)?,
                LayerEntryKind::File { .. } | LayerEntryKind::Exec { .. } => {}
            }
            leaves.insert(path, kind);
            previous = Some(path);
        }

        for LayerEntry { path, kind } in &self.entries {
            if let LayerEntryKind::Symlink { target } = kind {
                validate_link(path.as_str(), target, &leaves)?;
            }
        }
        Ok(())
    }

    /// Serializes the version and entries as compact, deterministic JSON.
    ///
    /// Call [`Self::validate`] before persisting or hashing an untrusted manifest.
    ///
    /// # Errors
    ///
    /// Returns any serialization failure.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(self)
    }
}

fn validate_target(target: &str) -> Result<(), LayerRejection> {
    if target.is_empty()
        || target.len() > MAX_PATH_BYTES
        || target.starts_with('/')
        || !target.split('/').all(valid_component)
    {
        return Err(LayerRejection::UnsafePath);
    }
    Ok(())
}

fn validate_link<'a>(
    link: &str,
    target: &'a str,
    leaves: &HashMap<&str, &'a LayerEntryKind>,
) -> Result<(), LayerRejection> {
    let parent = link.rsplit_once('/').map_or("", |(parent, _)| parent);
    let mut resolved = String::from(parent);
    // Each iterator is the unconsumed suffix where a symlink was encountered.
    // Resolving the target first, relative to that link's parent, matters for `..`.
    let mut pending = vec![target.split('/')];
    let mut hops = 1;
    while let Some(parts) = pending.last_mut() {
        match parts.next() {
            None => {
                pending.pop();
            }
            Some("" | ".") => {}
            Some("..") => {
                if resolved.is_empty() {
                    return Err(LayerRejection::UnsafePath);
                }
                resolved.truncate(resolved.rfind('/').unwrap_or(0));
            }
            Some(part) => {
                let parent_len = resolved.len();
                if parent_len != 0 {
                    resolved.push('/');
                }
                resolved.push_str(part);
                if resolved.len() > MAX_PATH_BYTES {
                    return Err(LayerRejection::UnsafePath);
                }
                if let Some(LayerEntryKind::Symlink { target }) = leaves.get(resolved.as_str()) {
                    hops += 1;
                    if hops > MAX_SYMLINK_HOPS {
                        return Err(LayerRejection::UnsafePath);
                    }
                    resolved.truncate(parent_len);
                    pending.push(target.split('/'));
                }
            }
        }
    }
    Ok(())
}

/// Stable layer upload rejection classes safe to return to a runner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Error)]
#[serde(rename_all = "snake_case")]
pub enum LayerRejection {
    /// The repository contains a Git submodule.
    #[error("layer repository contains a submodule")]
    Submodule,
    /// The repository contains a Git LFS pointer.
    #[error("layer repository contains a Git LFS pointer")]
    Lfs,
    /// A path or symbolic link is unsafe.
    #[error("unsafe layer path")]
    UnsafePath,
    /// A configured or wire-format limit was exceeded.
    #[error("layer upload exceeds a limit")]
    LimitExceeded,
    /// The expected layer or BitBake marker is missing.
    #[error("required layer layout is missing")]
    MissingLayout,
    /// The project is locked against synchronization.
    #[error("layer project is locked")]
    ProjectLocked,
    /// The submitted result does not describe a valid snapshot.
    #[error("invalid layer upload result")]
    InvalidResult,
    /// Storage could not process the result.
    #[error("layer storage operation failed")]
    Storage,
    /// The runner no longer holds the synchronization lease.
    #[error("layer upload lease was lost")]
    LeaseLost,
}

impl LayerRejection {
    /// Returns the machine-readable storage error code.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::Submodule => "submodule",
            Self::Lfs => "lfs",
            Self::UnsafePath => "unsafe_path",
            Self::LimitExceeded => "limit_exceeded",
            Self::MissingLayout => "missing_layout",
            Self::ProjectLocked => "project_locked",
            Self::InvalidResult => "invalid_result",
            Self::Storage => "storage",
            Self::LeaseLost => "lease_lost",
        }
    }
}

/// The runner's identical payload for negotiating and settling a layer attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LayerUpload {
    /// Lowercase Git commit object ID (SHA-1 or SHA-256).
    pub commit_sha: String,
    /// Raw Git commit bytes represented as standard base64 in JSON.
    #[serde(with = "commit_base64")]
    pub commit: Vec<u8>,
    /// Complete repository manifest.
    pub manifest: LayerManifest,
}

/// Blob identities the runner must upload before the snapshot can be settled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LayerMissing {
    /// Unavailable content digests, deduplicated across modes and pathnames.
    pub missing: Vec<Sha256>,
}

/// A committed layer snapshot and any entries skipped during recipe projection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LayerFinish {
    /// Persisted snapshot ID.
    pub snapshot_id: i64,
    /// Recipe paths that could not be mapped to package names.
    pub skipped: Vec<TreePath>,
}

mod commit_base64 {
    use std::borrow::Cow;

    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use serde::{Deserialize, Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&STANDARD.encode(bytes))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<u8>, D::Error> {
        #[derive(Deserialize)]
        struct Encoded<'a>(#[serde(borrow)] Cow<'a, str>);

        let Encoded(encoded) = Encoded::deserialize(deserializer)?;
        STANDARD
            .decode(encoded.as_bytes())
            .map_err(serde::de::Error::custom)
    }
}
