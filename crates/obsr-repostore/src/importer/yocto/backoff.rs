use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use obsr_db::build::jobs::JobAttempt;
use tokio::time::Instant;

use crate::state::RepostoreState;

const MAX_SECONDS: u64 = 5 * 60;
// The seventh failure reaches the cap (5 * 2^6 >= 300).
const MAX_FAILURES: u32 = 7;
static REVISION: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Backoff {
    failures: u32,
    retry_at: Instant,
    // A scan must not prune an entry that another scan removed and reinserted.
    revision: u64,
}

impl Backoff {
    fn next(previous: Option<&Self>, now: Instant) -> Self {
        let failures = previous.map_or(1, |old| (old.failures + 1).min(MAX_FAILURES));
        Self {
            failures,
            retry_at: now + Self::delay(failures),
            revision: REVISION.fetch_add(1, Ordering::Relaxed),
        }
    }

    fn delay(failures: u32) -> Duration {
        Duration::from_secs((5 << (failures - 1)).min(MAX_SECONDS))
    }

    fn ready(self, now: Instant) -> bool {
        now >= self.retry_at
    }
}

pub(super) fn snapshot(state: &RepostoreState) -> HashMap<JobAttempt, Backoff> {
    state
        .yocto_backoff
        .lock()
        .expect("Yocto backoff map poisoned")
        .clone()
}

pub(super) fn ready(state: &RepostoreState, job: JobAttempt) -> bool {
    state
        .yocto_backoff
        .lock()
        .expect("Yocto backoff map poisoned")
        .get(&job)
        .is_none_or(|backoff| backoff.ready(Instant::now()))
}

pub(super) fn defer(state: &RepostoreState, job: JobAttempt) {
    let mut entries = state
        .yocto_backoff
        .lock()
        .expect("Yocto backoff map poisoned");
    let next = Backoff::next(entries.get(&job), Instant::now());
    entries.insert(job, next);
    record_count(entries.len());
}

pub(super) fn remove(state: &RepostoreState, job: JobAttempt) {
    let mut entries = state
        .yocto_backoff
        .lock()
        .expect("Yocto backoff map poisoned");
    if entries.remove(&job).is_some() {
        record_count(entries.len());
    }
}

pub(super) fn prune(state: &RepostoreState, unseen: HashMap<JobAttempt, Backoff>) {
    if unseen.is_empty() {
        return;
    }
    let mut entries = state
        .yocto_backoff
        .lock()
        .expect("Yocto backoff map poisoned");
    let before = entries.len();
    prune_unchanged(&mut entries, unseen);
    if entries.len() != before {
        record_count(entries.len());
    }
}

fn prune_unchanged(
    entries: &mut HashMap<JobAttempt, Backoff>,
    unseen: HashMap<JobAttempt, Backoff>,
) {
    for (job, previous) in unseen {
        if let Entry::Occupied(entry) = entries.entry(job)
            && entry.get() == &previous
        {
            entry.remove();
        }
    }
}

fn record_count(count: usize) {
    metrics::gauge!("obsr_repostore_yocto_imports_deferred").set(count as f64);
}

#[cfg(test)]
mod tests {
    use obsr_model::types::{Attempt, JobId};

    use super::*;

    #[test]
    fn retries_at_the_deadline_and_caps_exponential_delay() {
        let mut now = Instant::now();
        let mut previous = None;
        for seconds in [5, 10, 20, 40, 80, 160, 300, 300] {
            let backoff = Backoff::next(previous.as_ref(), now);
            let deadline = now + Duration::from_secs(seconds);
            assert!(!backoff.ready(deadline - Duration::from_millis(1)));
            assert!(backoff.ready(deadline));
            previous = Some(backoff);
            now = deadline;
        }
    }

    #[test]
    fn pruning_respects_changes_made_during_discovery() {
        let job = |id| JobAttempt {
            id: JobId::new(id),
            attempt: Attempt::new(1),
        };
        let stale = job(1);
        let updated = job(2);
        let added = job(3);
        let now = Instant::now();
        let mut entries = HashMap::from([
            (stale, Backoff::next(None, now)),
            (updated, Backoff::next(None, now)),
        ]);
        let unseen = entries.clone();
        // Even a replacement at the same exact clock instant is a new entry.
        entries.insert(updated, Backoff::next(None, now));
        entries.insert(added, Backoff::next(None, now));
        prune_unchanged(&mut entries, unseen);
        assert!(!entries.contains_key(&stale));
        assert!(entries.contains_key(&updated));
        assert!(entries.contains_key(&added));
    }
}
