//! Shared attempt-fencing types for durable PostgreSQL work queues.
//!
//! Increment `attempt` on claim, and fence running-row updates by ID, attempt,
//! and an unexpired `lease_expires_at` measured against the database clock.
//! Clear `lease_owner` and `lease_expires_at` when leaving the running state.

use time::OffsetDateTime;

/// Fencing token obtained when work is claimed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Attempt(i32);

impl Attempt {
    /// Wraps an attempt number read from the durable queue.
    #[must_use]
    pub const fn new(number: i32) -> Self {
        Self(number)
    }

    /// Returns the attempt number used in fenced writes.
    #[must_use]
    pub const fn number(self) -> i32 {
        self.0
    }
}

/// A work item and the lease that authorizes this attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim<T> {
    /// Queue-assigned identity of the work item.
    pub id: i64,
    /// Fencing token for this attempt.
    pub attempt: Attempt,
    /// Database time at which this lease expires, unless renewed.
    pub lease_expires_at: OffsetDateTime,
    /// Claimed work.
    pub item: T,
}

/// The attempt no longer holds a live lease on the work item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("lease lost for item {id}, attempt {}", .attempt.number())]
pub struct LeaseLost {
    /// Identity of the work item.
    pub id: i64,
    /// The attempt that no longer holds the lease.
    pub attempt: Attempt,
}
