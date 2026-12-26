//! Wire types and shared layout validation for immutable Yocto layer snapshots.

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::str::FromStr;

use obsr_model::types::Sha256;
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest as _, Sha256 as Sha256Hasher};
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
// Bound expanded path work independently of the number of links and the
// compressed representation of their shared targets in the manifest.
const MAX_SYMLINK_WORK: usize = 64 * 1024 * 1024;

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
    /// Returns [`LayerRejection::LimitExceeded`] if symlink resolution exceeds
    /// the manifest-wide work budget.
    pub fn validate(&self) -> Result<(), LayerRejection> {
        self.validate_with_symlink_budget(MAX_SYMLINK_WORK)
    }

    fn validate_with_symlink_budget(&self, mut budget: usize) -> Result<(), LayerRejection> {
        if self.version != LAYER_MANIFEST_VERSION {
            return Err(LayerRejection::InvalidResult);
        }

        let mut prefixes: Vec<&str> = Vec::new();
        let mut symlinks = HashMap::new();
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
            // Sorted paths sharing a prefix are contiguous. Each failed prefix
            // comparison pops a leaf, and each path has at most one successful
            // comparison. The scan below visits at most one leaf per byte offset.
            while prefixes.pop_if(|leaf| !path.starts_with(*leaf)).is_some() {}
            if prefixes
                .iter()
                .any(|leaf| path.as_bytes()[leaf.len()] == b'/')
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
                LayerEntryKind::Symlink { target } => {
                    validate_target(target)?;
                    symlinks.insert(path, target.as_str());
                }
                LayerEntryKind::File { .. } | LayerEntryKind::Exec { .. } => {}
            }
            prefixes.push(path);
            previous = Some(path);
        }

        for LayerEntry { path, kind } in &self.entries {
            if let LayerEntryKind::Symlink { target } = kind {
                validate_link(path.as_str(), target, &symlinks, &mut budget)?;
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

    /// Derives the content address of the tree from its canonical manifest.
    ///
    /// Call [`Self::validate`] before hashing an untrusted manifest.
    ///
    /// # Errors
    ///
    /// Returns any serialization failure.
    pub fn tree_key(&self) -> Result<Sha256, serde_json::Error> {
        struct HashWriter(Sha256Hasher);

        impl io::Write for HashWriter {
            fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
                self.0.update(buffer);
                Ok(buffer.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let mut hash = HashWriter(Sha256Hasher::new());
        serde_json::to_writer(&mut hash, self)?;
        let digest = hash.0.finalize();
        Ok(super::lower_hex(&digest)
            .try_into()
            .expect("a lowercase SHA-256 digest is a valid tree key"))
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
    symlinks: &HashMap<&str, &'a str>,
    budget: &mut usize,
) -> Result<(), LayerRejection> {
    charge(budget, link.len())?;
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
            Some("" | ".") => charge(budget, 1)?,
            Some("..") => {
                charge(budget, resolved.len() + 1)?;
                if resolved.is_empty() {
                    return Err(LayerRejection::UnsafePath);
                }
                resolved.truncate(resolved.rfind('/').unwrap_or(0));
            }
            Some(part) => {
                let parent_len = resolved.len();
                // Hashing a candidate reads its whole path, not just the new segment.
                charge(budget, parent_len + part.len() + 1)?;
                if parent_len != 0 {
                    resolved.push('/');
                }
                resolved.push_str(part);
                if resolved.len() > MAX_PATH_BYTES {
                    return Err(LayerRejection::UnsafePath);
                }
                if let Some(&target) = symlinks.get(resolved.as_str()) {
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

fn charge(budget: &mut usize, work: usize) -> Result<(), LayerRejection> {
    *budget = budget
        .checked_sub(work)
        .ok_or(LayerRejection::LimitExceeded)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symlink_work_budget_is_shared_across_links() {
        fn link(path: &str, target: &str) -> LayerEntry {
            LayerEntry {
                path: TreePath::parse(path).expect("valid path"),
                kind: LayerEntryKind::Symlink {
                    target: target.to_owned(),
                },
            }
        }

        let mut manifest = LayerManifest {
            version: LAYER_MANIFEST_VERSION,
            entries: vec![
                link("alias", "shared"),
                link("shared", "nested/link"),
                link("nested/link", "../missing"),
            ],
        };
        manifest
            .entries
            .sort_unstable_by(|left, right| left.path.cmp(&right.path));
        assert_eq!(manifest.validate_with_symlink_budget(256), Ok(()));
        for alias in 0..32 {
            manifest
                .entries
                .push(link(&format!("shortcut-{alias:02}"), "shared"));
        }
        assert_eq!(manifest.validate(), Ok(()));
        assert_eq!(
            manifest.validate_with_symlink_budget(256),
            Err(LayerRejection::LimitExceeded)
        );
    }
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
