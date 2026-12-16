//! Attempt-bound requests for the internal artifact transfer protocol.

use serde::{Deserialize, Serialize};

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
