//! Leadership and queue statistics for one scheduler instance.

use std::time::Instant;

/// The scheduler's current leadership state.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SchedulerStatus {
    /// This instance does not hold leadership.
    Standby,
    /// This instance owns scheduling for its architecture.
    Leader(LeaderStatus),
}

/// The latest snapshot from the current leadership session.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LeaderStatus {
    /// Epoch acquired through the scheduler election.
    pub epoch: i64,
    /// Whether the leader is still restoring scheduling state.
    pub booting: bool,
    /// Number of high-priority entries.
    pub high: u64,
    /// Number of medium-priority entries.
    pub med: u64,
    /// Number of low-priority entries.
    pub low: u64,
    /// Number of entries queued for the next pass.
    pub next: u64,
    /// Number of scheduled or blocked packages across the architecture.
    pub notready: u64,
    /// Monotonic enqueue time of the oldest entry, within this leadership session.
    pub oldest_queued_at: Option<Instant>,
    /// Exponentially weighted mean time from job readiness to result import, in seconds.
    pub buildavg: f64,
}

pub(crate) struct BuildAverage(f64);

impl Default for BuildAverage {
    fn default() -> Self {
        Self(1200.0)
    }
}

impl BuildAverage {
    pub(crate) fn value(&self) -> f64 {
        self.0
    }

    pub(crate) fn record(&mut self, jobtime_secs: i64) {
        // Match the upstream scheduler's weighting (BSSched/BuildJob.pm).
        self.0 = 0.1 * jobtime_secs as f64 + 0.9 * self.0;
    }
}

#[cfg(test)]
mod tests {
    use super::BuildAverage;

    #[test]
    fn completed_jobs_update_the_upstream_weighted_average() {
        let mut average = BuildAverage::default();
        assert!((average.value() - 1200.0).abs() < 1e-9);
        for (seconds, expected) in [(600, 1140.0), (300, 1056.0), (2000, 1150.4)] {
            average.record(seconds);
            let actual = average.value();
            assert!((actual - expected).abs() < 1e-9, "{seconds}s: {actual}");
        }
    }
}
