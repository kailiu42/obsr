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

// Executable reference for PostgreSQL's effective-window rule. The stored
// deadline of an unversioned entry was accepted_at + 24h, not +15m.
#[cfg(any(test, kani))]
pub(super) fn effective_badhost_excluded(
    deadline: Option<i64>,
    recorded_generation: Option<i64>,
    current_generation: i64,
    now: i64,
) -> bool {
    deadline.is_some_and(|deadline| {
        if recorded_generation.unwrap_or(0) != current_generation {
            return false;
        }
        let until = if recorded_generation.is_none() {
            deadline.saturating_sub_unsigned(24 * 60 * 60 - BADHOST_PENALTY.as_secs())
        } else {
            deadline
        };
        badhost_excluded(until, now)
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{badhost_deadline, effective_badhost_excluded};

    proptest! {
        #[test]
        fn current_and_legacy_windows_expire_at_the_same_boundary(
            accepted_at in 0i64..=i64::MAX - 86_400,
            generation in 0i64..i64::MAX,
        ) {
            let end = accepted_at + 900;
            let current = Some(badhost_deadline(accepted_at));
            let legacy = Some(accepted_at + 86_400);

            prop_assert!(effective_badhost_excluded(current, Some(generation), generation, end - 1));
            prop_assert!(!effective_badhost_excluded(current, Some(generation), generation, end));
            prop_assert!(!effective_badhost_excluded(current, Some(generation), generation + 1, end - 1));
            prop_assert!(effective_badhost_excluded(legacy, None, 0, end - 1));
            prop_assert!(!effective_badhost_excluded(legacy, None, 0, end));
            prop_assert!(!effective_badhost_excluded(legacy, None, 1, end - 1));
            prop_assert!(!effective_badhost_excluded(None, Some(generation), generation, end - 1));
        }
    }
}
