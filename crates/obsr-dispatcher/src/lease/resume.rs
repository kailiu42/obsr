//! Selection of requested leases before checking their ownership.

use std::cmp::Reverse;
use std::fmt;

use obsr_proto::worker::v1::ResumeJob;

/// What to do with a distinct attempt in a resume request.
#[derive(Debug, PartialEq)]
pub(crate) enum Action {
    /// Check ownership and try to hand over the newest entry for this job.
    Candidate(ResumeJob),
    /// Discard this older attempt without checking ownership.
    Discard(ResumeJob),
}

/// The number of resume entries exceeds the advertised slots.
#[derive(Debug)]
pub(crate) struct TooManyEntries;

impl fmt::Display for TooManyEntries {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("resume entry count exceeds slots")
    }
}

impl std::error::Error for TooManyEntries {}

/// Picks the greatest `(attempt, lease_id)` for each job and discards older attempts.
///
/// A duplicate of the same attempt gets no reply of its own: a `CancelJob`
/// names the attempt, not the lease, so it could cancel the resumed assignment.
///
/// # Errors
///
/// Returns [`TooManyEntries`] if the raw entry count exceeds `slots`.
pub(crate) fn select(
    mut jobs: Vec<ResumeJob>,
    slots: u32,
) -> Result<impl ExactSizeIterator<Item = Action>, TooManyEntries> {
    if jobs.len() > usize::try_from(slots).unwrap_or(usize::MAX) {
        return Err(TooManyEntries);
    }

    jobs.sort_unstable_by_key(|job| (job.job_id, Reverse((job.attempt, job.lease_id))));
    jobs.dedup_by_key(|job| (job.job_id, job.attempt));

    let mut previous_job = None;
    Ok(jobs.into_iter().map(move |job| {
        if previous_job.replace(job.job_id) == Some(job.job_id) {
            Action::Discard(job)
        } else {
            Action::Candidate(job)
        }
    }))
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use proptest::prelude::*;

    use super::{Action, ResumeJob, TooManyEntries, select};

    fn entry(job_id: u64, attempt: u32, lease_id: u64) -> ResumeJob {
        ResumeJob {
            job_id,
            attempt,
            lease_id,
        }
    }

    #[test]
    fn counts_duplicate_entries_against_slots() {
        let jobs = vec![entry(1, 1, 1), entry(1, 1, 1)];
        assert!(matches!(select(jobs, 1), Err(TooManyEntries)));
    }

    #[test]
    fn newest_attempt_wins_before_lease_generation() {
        let jobs = vec![
            entry(1, 1, 9),
            entry(1, 2, 1),
            entry(1, 2, 3),
            entry(1, 1, 8),
        ];
        let candidates: Vec<_> = select(jobs, 4)
            .expect("four slots")
            .filter_map(|action| match action {
                Action::Candidate(job) => Some(job),
                Action::Discard(_) => None,
            })
            .collect();
        assert_eq!(candidates, [entry(1, 2, 3)]);
    }

    proptest! {
        #[test]
        fn selects_one_newest_entry_per_job_and_discards_only_older_attempts(
            entries in prop::collection::vec((0u64..6, 0u32..6, 0u64..6), 0..64),
        ) {
            let jobs: Vec<_> = entries
                .iter()
                .map(|&(job, attempt, lease)| entry(job, attempt, lease))
                .collect();
            let slots = u32::try_from(entries.len()).expect("small resume list");
            let actions = select(jobs, slots).expect("one slot per entry");
            prop_assert!(actions.len() <= entries.len());

            let mut selected = BTreeMap::new();
            let mut discarded = BTreeSet::new();
            for action in actions {
                match action {
                    Action::Candidate(job) => {
                        let newest = entries
                            .iter()
                            .filter(|&&(id, _, _)| id == job.job_id)
                            .map(|&(_, attempt, lease)| (attempt, lease))
                            .max();
                        prop_assert_eq!(Some((job.attempt, job.lease_id)), newest);
                        prop_assert_eq!(selected.insert(job.job_id, job.attempt), None);
                    }
                    Action::Discard(job) => {
                        prop_assert!(discarded.insert((job.job_id, job.attempt)));
                    }
                }
            }

            let mut expected_discards = BTreeSet::new();
            for (job, attempt, _) in entries {
                let selected_attempt = selected.get(&job).copied();
                prop_assert!(selected_attempt.is_some(), "missing candidate for job {}", job);
                if selected_attempt != Some(attempt) {
                    expected_discards.insert((job, attempt));
                }
            }
            prop_assert_eq!(discarded, expected_discards);
        }
    }
}
