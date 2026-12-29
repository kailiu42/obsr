//! Durable identifiers and policy for bounded SCC convergence.

mod policy;

pub use policy::*;
use serde::{Deserialize, Serialize};

/// Persistent external-input generation, independent of scheduler leadership.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Generation(pub i64);

/// Immutable repository view version, interpreted with its repository and architecture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ViewRevision(pub i64);

/// Checked reference to an externally stored, immutable artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactRef {
    /// Opaque storage key; never interpreted as a local path by the data layer.
    pub key: String,
    /// Lowercase hexadecimal SHA-256 of the stored bytes.
    pub sha256: String,
    /// Number of stored bytes.
    pub size_bytes: i64,
}

impl ArtifactRef {
    /// Checks the reference envelope; the storage owner verifies the content itself.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        !self.key.is_empty()
            && !self.key.contains('\0')
            && self.size_bytes >= 0
            && self.sha256.len() == 64
            && self
                .sha256
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    }
}

/// Durable state of one component within a generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunState {
    /// The component may consume remaining slots or wait for inputs.
    Running,
    /// A fixed point was committed to the stable view.
    Stable,
    /// Observation ended without modifying the real repository or dispatch budget.
    Observed,
    /// The budget was exhausted; retain the private candidate.
    Held,
    /// The budget was exhausted; release the private candidate.
    Discarded,
    /// A new external input or a topology reconciliation replaced this run.
    Superseded,
    /// The graph can no longer be assigned to this budget safely.
    GraphChanged,
    /// The run cannot continue because a logical build failed.
    Failed,
}
