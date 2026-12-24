//! Scheduling check conflicts and leader-local conflict telemetry.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use obsr_db::build::BuildError;

/// Why a check could not commit a clean repository snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ConflictCause {
    /// The active job set or cancellation mode changed.
    Jobs,
    /// A dependency no longer matches the binary producer in its repository snapshot.
    Producers,
    /// The checked repository's binary generation changed.
    Generation,
    /// A repository on the search path changed its binary generation.
    PathGeneration,
    /// A check wiped binaries still needed by newly planned jobs.
    Wipe,
    /// Build metadata changed during the check.
    Meta,
    /// Configuration, visibility, or signing policy changed during the check.
    Policy,
    /// The source revision or floating expansion changed during the check.
    Source,
    /// The persisted snapshot was superseded during the check.
    Snapshot,
    /// Another build state conflict occurred.
    Other,
}

impl ConflictCause {
    /// Returns the stable metric label for this cause.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Jobs => "jobs",
            Self::Producers => "producers",
            Self::Generation => "generation",
            Self::PathGeneration => "path_generation",
            Self::Wipe => "wipe",
            Self::Meta => "meta",
            Self::Policy => "policy",
            Self::Source => "source",
            Self::Snapshot => "snapshot",
            Self::Other => "other",
        }
    }
}

/// A conflict requiring the scheduling check to be retried.
#[derive(Debug, thiserror::Error)]
#[error("prpa check conflict: {}", .cause.as_str())]
pub struct CheckConflict {
    /// The specific cause of the conflict.
    pub cause: ConflictCause,
    #[source]
    source: BuildError,
}

impl CheckConflict {
    /// Creates a classified conflict while preserving the build error source.
    #[must_use]
    pub fn new(cause: ConflictCause) -> Self {
        Self {
            cause,
            source: BuildError::Conflict,
        }
    }
}

pub(crate) fn conflict_cause(error: &anyhow::Error) -> Option<ConflictCause> {
    error.chain().find_map(|error| {
        if let Some(conflict) = error.downcast_ref::<CheckConflict>() {
            Some(conflict.cause)
        } else if matches!(
            error.downcast_ref::<BuildError>(),
            Some(BuildError::Conflict)
        ) {
            Some(ConflictCause::Other)
        } else {
            None
        }
    })
}

pub(crate) struct ConflictStreaks {
    by_repository: BTreeMap<i64, u32>,
    max: u32,
    gauge: metrics::Gauge,
    histogram: metrics::Histogram,
}

impl ConflictStreaks {
    pub(crate) fn new() -> Self {
        Self {
            by_repository: BTreeMap::new(),
            max: 0,
            gauge: metrics::gauge!("obsr_scheduler_check_conflict_streak_max"),
            histogram: metrics::histogram!("obsr_scheduler_check_conflict_streak"),
        }
    }

    pub(crate) fn retried(
        &mut self,
        repository_id: i64,
        prpa: fmt::Arguments<'_>,
        cause: ConflictCause,
    ) {
        let streak = self.by_repository.entry(repository_id).or_default();
        *streak = streak.saturating_add(1);
        let streak = *streak;
        if streak > self.max {
            self.set_max(streak);
        }
        record_conflict(repository_id, prpa, cause, "retried", streak);
        if streak >= 4 && streak.is_power_of_two() {
            tracing::warn!(
                repository_id,
                prpa = %prpa,
                cause = cause.as_str(),
                streak,
                "prpa check repeatedly conflicted"
            );
        }
    }

    pub(crate) fn committed(
        &mut self,
        repository_id: i64,
        prpa: fmt::Arguments<'_>,
        stale: &BTreeSet<ConflictCause>,
    ) {
        let streak = self.clear(repository_id);
        self.histogram.record(f64::from(streak));
        for &cause in stale {
            record_conflict(repository_id, prpa, cause, "degraded", streak);
        }
    }

    pub(crate) fn clear(&mut self, repository_id: i64) -> u32 {
        let Some(streak) = self.by_repository.remove(&repository_id) else {
            return 0;
        };
        if streak == self.max {
            self.refresh_max();
        }
        streak
    }

    pub(crate) fn retain(&mut self, mut live: impl FnMut(i64) -> bool) {
        let previous = self.by_repository.len();
        self.by_repository.retain(|&id, _| live(id));
        if self.by_repository.len() != previous {
            self.refresh_max();
        }
    }

    fn refresh_max(&mut self) {
        let max = self.by_repository.values().copied().max().unwrap_or(0);
        self.set_max(max);
    }

    fn set_max(&mut self, max: u32) {
        if max != self.max {
            self.max = max;
            self.gauge.set(f64::from(max));
        }
    }
}

impl Drop for ConflictStreaks {
    fn drop(&mut self) {
        self.gauge.set(0.0);
    }
}

fn record_conflict(
    repository_id: i64,
    prpa: fmt::Arguments<'_>,
    cause: ConflictCause,
    outcome: &'static str,
    streak: u32,
) {
    let cause = cause.as_str();
    metrics::counter!(
        "obsr_scheduler_check_conflicts_total",
        "cause" => cause,
        "outcome" => outcome
    )
    .increment(1);
    tracing::debug!(repository_id, prpa = %prpa, cause, outcome, streak, "prpa check conflicted");
}

#[cfg(test)]
mod tests {
    use metrics_exporter_prometheus::PrometheusBuilder;

    use super::*;
    use crate::leader::build_error;

    #[test]
    fn causes_have_stable_metric_labels() {
        for (cause, label) in [
            (ConflictCause::Jobs, "jobs"),
            (ConflictCause::Producers, "producers"),
            (ConflictCause::Generation, "generation"),
            (ConflictCause::PathGeneration, "path_generation"),
            (ConflictCause::Wipe, "wipe"),
            (ConflictCause::Meta, "meta"),
            (ConflictCause::Policy, "policy"),
            (ConflictCause::Source, "source"),
            (ConflictCause::Snapshot, "snapshot"),
            (ConflictCause::Other, "other"),
        ] {
            assert_eq!(cause.as_str(), label);
        }
    }

    #[test]
    fn classified_conflict_keeps_its_build_error_source() {
        let error = anyhow::Error::from(CheckConflict::new(ConflictCause::Meta))
            .context("commit scheduling check");

        assert_eq!(conflict_cause(&error), Some(ConflictCause::Meta));
        assert!(matches!(build_error(&error), Some(BuildError::Conflict)));
        assert_eq!(
            conflict_cause(&BuildError::Conflict.into()),
            Some(ConflictCause::Other)
        );
        assert_eq!(conflict_cause(&BuildError::Fenced.into()), None);
    }

    #[test]
    fn commit_records_and_clears_the_streak_including_on_degradation() {
        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        metrics::with_local_recorder(&recorder, || {
            let mut streaks = ConflictStreaks::new();
            for _ in 0..3 {
                streaks.retried(
                    1,
                    format_args!("Project/standard/x86_64"),
                    ConflictCause::Jobs,
                );
            }
            for _ in 0..2 {
                streaks.retried(2, format_args!("Project/extra/x86_64"), ConflictCause::Meta);
            }
            let scrape = handle.render();
            assert!(scrape.contains("obsr_scheduler_check_conflict_streak_max 3\n"));

            streaks.committed(
                1,
                format_args!("Project/standard/x86_64"),
                &BTreeSet::from([ConflictCause::Producers, ConflictCause::Generation]),
            );
            let scrape = handle.render();
            assert!(scrape.contains("obsr_scheduler_check_conflict_streak_max 2\n"));
            assert!(scrape.contains("obsr_scheduler_check_conflict_streak_sum 3\n"));
            assert!(scrape.contains("obsr_scheduler_check_conflict_streak_count 1\n"));
            assert!(scrape.contains(
                "obsr_scheduler_check_conflicts_total{cause=\"producers\",outcome=\"degraded\"} 1\n"
            ));
            assert!(scrape.contains(
                "obsr_scheduler_check_conflicts_total{cause=\"generation\",outcome=\"degraded\"} 1\n"
            ));
            assert!(scrape.contains(
                "obsr_scheduler_check_conflicts_total{cause=\"jobs\",outcome=\"retried\"} 3\n"
            ));

            streaks.committed(1, format_args!("Project/standard/x86_64"), &BTreeSet::new());
            let scrape = handle.render();
            assert!(scrape.contains("obsr_scheduler_check_conflict_streak_sum 3\n"));
            assert!(scrape.contains("obsr_scheduler_check_conflict_streak_count 2\n"));
        });
        let scrape = handle.render();
        assert!(scrape.contains("obsr_scheduler_check_conflict_streak_max 0\n"));
    }
}
