//! Internal storage representation of the exact inputs selected for an SCC job.

use obsr_model::{
    scc::ArtifactRef,
    types::{FileName, Producer, Prpa, Sha256},
};
use serde::{Deserialize, Serialize};

use crate::ShardId;

/// Maximum size of a serialized job input manifest.
pub const MAX_INPUT_MANIFEST_BYTES: usize = 16 * 1024 * 1024;
/// Maximum size of an immutable repository view manifest.
pub const MAX_VIEW_MANIFEST_BYTES: usize = 64 * 1024 * 1024;
/// Maximum size of a single freeze or verification request and its response.
pub const MAX_INPUT_OPERATION_BYTES: usize = 8 * 1024;

/// Exact public catalog selection whose bytes are not yet immutable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyInput {
    /// Solver package name, as recorded in the job's dependency.
    pub name: String,
    /// Origin of the selected file, including its repository architecture.
    pub prpa: Prpa,
    /// Producer selected by the solver.
    pub producer: Producer,
    /// Full stored basename, not a `:full` alias.
    pub filename: FileName,
    /// SHA-256 recorded in the selected catalog entry.
    pub sha256: Sha256,
    /// Exact length recorded in the selected catalog entry.
    pub size: u64,
    /// Owning repository shard from the solver's view.
    pub shard: ShardId,
}

impl LegacyInput {
    /// Checks metadata that must be valid before the source is opened.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        !self.name.is_empty() && self.shard.0 > 0 && i64::try_from(self.size).is_ok()
    }

    /// Checks that a frozen reference preserves the exact catalog selection.
    #[must_use]
    pub fn matches(&self, input: &FixedInput) -> bool {
        input.is_valid()
            && input.name == self.name
            && input.prpa == self.prpa
            && input.producer == self.producer
            && input.filename == self.filename
            && input.sha256 == self.sha256
            && input.size == self.size
            && input.shard == self.shard.0
    }
}

/// Source of an exact dependency in a newly assembled SCC job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputSelection {
    /// Bootstrap from the current legacy catalog, only if the selected entry still matches.
    Legacy(LegacyInput),
    /// Reuse and verify an existing immutable object.
    Fixed(FixedInput),
}

/// One immutable file selected in the solve recorded for a bounded job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FixedInput {
    /// Solver package name, as recorded in the job's dependency.
    pub name: String,
    /// Origin of the selected file, including its repository architecture.
    pub prpa: Prpa,
    /// Producer selected by the solver.
    pub producer: Producer,
    /// Full stored basename, not a `:full` alias.
    pub filename: FileName,
    /// SHA-256 expected in the worker's response.
    pub sha256: Sha256,
    /// Exact length in bytes.
    pub size: u64,
    /// Immutable object to serve, on `shard`.
    pub artifact: ArtifactRef,
    /// Repository shard holding the immutable object.
    pub shard: i64,
}

impl FixedInput {
    /// Checks that the advertised file matches the reference and its storage class.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        !self.name.is_empty()
            && self.shard > 0
            && self.artifact.is_valid()
            && self.artifact.key.strip_prefix("scc/objects/") == Some(self.sha256.as_str())
            && self.artifact.sha256 == self.sha256.as_str()
            && u64::try_from(self.artifact.size_bytes) == Ok(self.size)
    }
}
