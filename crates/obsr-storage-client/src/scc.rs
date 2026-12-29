//! Internal storage representation of the exact inputs selected for an SCC job.

use obsr_model::{
    scc::ArtifactRef,
    types::{FileName, Producer, Prpa, Sha256},
};
use serde::{Deserialize, Serialize};

/// Maximum size of a serialized job input manifest.
pub const MAX_INPUT_MANIFEST_BYTES: usize = 16 * 1024 * 1024;
/// Maximum size of an immutable repository view manifest.
pub const MAX_VIEW_MANIFEST_BYTES: usize = 64 * 1024 * 1024;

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
