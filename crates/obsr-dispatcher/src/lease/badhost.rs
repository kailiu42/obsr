use obsr_db::build::jobs::BADHOST_PENALTY;

/// Returns the exclusive end of an accepted bad-host result's exclusion window.
#[must_use]
pub const fn badhost_deadline(accepted_at: i64) -> i64 {
    accepted_at.saturating_add_unsigned(BADHOST_PENALTY.as_secs())
}

/// Whether this worker is excluded at `now`; it becomes eligible at the deadline.
#[must_use]
pub const fn badhost_excluded(until: i64, now: i64) -> bool {
    now < until
}
