use serde::{Deserialize, Serialize};

/// Reason artifacts are imported into a target repository.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferKind {
    /// Manual release from a source package revision.
    Release,
    /// Materialization of configured aggregate inputs.
    Aggregate,
}

impl TransferKind {
    /// Returns the stable name used on the wire and in the database.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Release => "release",
            Self::Aggregate => "aggregate",
        }
    }
}

/// Durable phase of an artifact transfer.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferState {
    /// Registered; the active attempt has not verified all targets.
    Preparing,
    /// The active attempt has verified all targets.
    Verified,
    /// All targets have been imported in one transaction.
    Committed,
    /// Stopped without importing any targets.
    Aborted,
}

impl TransferState {
    /// Returns the stable name used on the wire and in the database.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Preparing => "preparing",
            Self::Verified => "verified",
            Self::Committed => "committed",
            Self::Aborted => "aborted",
        }
    }
}
