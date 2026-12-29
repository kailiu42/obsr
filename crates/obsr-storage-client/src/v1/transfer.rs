//! Attempt-bound requests for the internal artifact transfer protocol.

use obsr_model::scc::{ArtifactRef, ViewRevision};
use obsr_model::types::Arch;
use serde::{Deserialize, Serialize};

/// Immutable stable-view replacement prepared by a repository shard.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreparedView {
    /// Destination repository identity.
    pub repository_id: i64,
    /// Destination architecture.
    pub arch: Arch,
    /// Revision from which this manifest was prepared.
    pub expected: ViewRevision,
    /// Complete immutable destination manifest.
    pub manifest: ArtifactRef,
}

/// Identifies a registered transfer and the lease allowed to prepare its receipts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransferAttempt {
    /// Durable database transfer identity.
    pub transfer_id: i64,
    /// Lease epoch; a takeover advances it before staging again.
    pub attempt: i64,
    /// Coordinator identity recorded on the lease.
    pub owner: String,
}

/// Prepares the source tree on the srcstore responsible for the destination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseTreeRequest {
    /// Lease for the operation whose registered selection is authoritative.
    pub attempt: TransferAttempt,
    /// Destination project from the registered plan.
    pub target_project_id: i64,
}

/// Durable marker for the transfer that installed the readable package view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferView {
    /// Committed transfer identity.
    pub transfer_id: i64,
    /// Winning transfer attempt.
    pub attempt: i64,
    /// Settlement generation of this target, not its current live generation.
    pub generation: i64,
}

/// The coordinator and owning shards renew the same bounded lease.
pub const TRANSFER_LEASE_SECONDS: i32 = 120;
