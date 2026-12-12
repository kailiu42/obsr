use std::time::Duration;

const CAPABILITY_GRACE_SECONDS: u64 = 60;
const MAX_CAPABILITY_TTL_SECONDS: u64 = 24 * 60 * 60;

/// Whether at most two thirds of the configured lease duration remains.
#[must_use]
pub const fn renew_due(remaining: Duration, duration: Duration) -> bool {
    remaining.as_nanos() * 3 <= duration.as_nanos() * 2
}

/// Adds grace to the lease deadline, capped by the maximum capability lifetime.
///
/// `issued` and `deadline` are Unix seconds; `deadline` is not already padded.
#[must_use]
pub fn not_after(issued: u64, deadline: u64) -> u64 {
    deadline
        .saturating_add(CAPABILITY_GRACE_SECONDS)
        .min(issued.saturating_add(MAX_CAPABILITY_TTL_SECONDS))
}
