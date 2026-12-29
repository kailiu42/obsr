//! Durable bookkeeping for a bounded run waiting without ledger progress.

use std::{collections::BTreeMap, time::Duration};

use obsr_db::build::scc::ledger::{Run, RunVersion};
use obsr_model::types::Prpa;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

#[derive(Deserialize, Serialize)]
pub(super) struct Progress {
    revision: i64,
    since_us: i64,
    warned: bool,
}

pub(super) struct Observation {
    pub(super) remaining: Option<Duration>,
    pub(super) stalled: Option<Stalled>,
}

pub(super) struct Stalled {
    pub(super) run: RunVersion,
    wave: i16,
    elapsed: Duration,
    timeout: Duration,
}

impl Progress {
    pub(super) fn observe(
        entries: &mut BTreeMap<i64, Self>,
        run: &Run,
        now: OffsetDateTime,
        timeout: Duration,
    ) -> Observation {
        let now_us = now.unix_timestamp() * 1_000_000 + i64::from(now.microsecond());
        let interval = || Self {
            revision: run.version.revision,
            since_us: now_us,
            warned: false,
        };
        let progress = entries.entry(run.version.id).or_insert_with(interval);
        // Dispatch, slot settlement and wave advancement all bump the run's
        // ledger revision. Physical attempt retries do not reset this interval.
        if progress.revision != run.version.revision {
            *progress = interval();
        }
        if progress.warned {
            return Observation {
                remaining: None,
                stalled: None,
            };
        }
        let elapsed = Duration::from_micros(
            u64::try_from(now_us.saturating_sub(progress.since_us)).unwrap_or_default(),
        );
        if elapsed < timeout {
            return Observation {
                remaining: Some(timeout - elapsed),
                stalled: None,
            };
        }
        progress.warned = true;
        Observation {
            remaining: None,
            stalled: Some(Stalled {
                run: run.version,
                wave: run.wave,
                elapsed,
                timeout,
            }),
        }
    }
}

impl Stalled {
    pub(super) fn emit(&self, target: &Prpa) {
        tracing::warn!(
            prpa = %target,
            run = self.run.id,
            generation = self.run.generation.0,
            revision = self.run.revision,
            wave = self.wave,
            elapsed_secs = self.elapsed.as_secs_f64(),
            timeout_secs = self.timeout.as_secs_f64(),
            "SCC run made no progress for the site job timeout"
        );
    }
}

#[cfg(test)]
mod tests {
    use obsr_model::scc::{Generation, PolicyRevision, RunState};

    use super::*;

    fn run(id: i64) -> Run {
        Run {
            version: RunVersion {
                id,
                generation: Generation(1),
                revision: 0,
            },
            component: String::new(),
            graph_hash: String::new(),
            wave: 1,
            state: RunState::Running,
            policy_revision: PolicyRevision(0),
            effective_policy_revision: PolicyRevision(0),
            policy: Default::default(),
            base_view: None,
            candidate_view: None,
            diagnostic: None,
        }
    }

    #[test]
    fn warns_once_at_timeout_per_run_revision_across_restoration() -> anyhow::Result<()> {
        let mut first = run(1);
        let second = run(2);
        let mut entries = BTreeMap::new();
        let timeout = Duration::from_secs(5);
        let now = OffsetDateTime::UNIX_EPOCH;
        let deadline = now + timeout;

        assert_eq!(
            Progress::observe(&mut entries, &first, now, timeout).remaining,
            Some(timeout)
        );
        let mut entries = serde_json::from_str(&serde_json::to_string(&entries)?)?;
        let pending = Progress::observe(
            &mut entries,
            &first,
            deadline - Duration::from_micros(1),
            timeout,
        );
        assert_eq!(pending.remaining, Some(Duration::from_micros(1)));
        assert!(pending.stalled.is_none());

        let stalled = Progress::observe(&mut entries, &first, deadline, timeout)
            .stalled
            .expect("stall at timeout");
        assert_eq!(stalled.run, first.version);
        assert_eq!(stalled.elapsed, timeout);
        assert_eq!(
            Progress::observe(&mut entries, &second, deadline, timeout).remaining,
            Some(timeout)
        );

        let mut entries = serde_json::from_str(&serde_json::to_string(&entries)?)?;
        let unchanged = Progress::observe(&mut entries, &first, deadline + timeout, timeout);
        assert!(unchanged.remaining.is_none());
        assert!(unchanged.stalled.is_none());
        assert!(
            Progress::observe(&mut entries, &second, deadline + timeout, timeout)
                .stalled
                .is_some()
        );

        first.version.revision += 1;
        let resumed = deadline + timeout;
        assert_eq!(
            Progress::observe(&mut entries, &first, resumed, timeout).remaining,
            Some(timeout)
        );
        assert!(
            Progress::observe(&mut entries, &first, resumed + timeout, timeout)
                .stalled
                .is_some()
        );
        Ok(())
    }
}
