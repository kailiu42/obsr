use obsr_db::build::diagnostic_queue::{HeartbeatFreshness, scheduler_queue_evidence};
use obsr_db::build::diagnostics::{DecisionInput, SchedulerReason, read_decision};
use obsr_db::build::jobs::JobAttempt;
use obsr_db::build::prpa_state::{PgPrpaState, PrpaStateRepository};
use obsr_db::build::resolve_target;
use obsr_model::types::{
    Arch, Attempt, JobId, MultibuildName, PackageCode, Prpa, Rev, Sha256, SrcMd5,
};
use serde::{Deserialize, Serialize};
use time::{OffsetDateTime, SignedDuration};

use super::{DiagnosticError, Diagnostics, SchedulerQueueAge, Snapshot, Source, SourceState};
use crate::{BuildInfoRequest, BuildInfoSubject};

/// A durable job and an exact dispatch attempt, with zero meaning not yet assigned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct JobReference {
    /// Job identity.
    pub id: JobId,
    /// Attempt number within this job.
    pub attempt: Attempt,
}

impl From<JobAttempt> for JobReference {
    fn from(job: JobAttempt) -> Self {
        Self {
            id: job.id,
            attempt: job.attempt,
        }
    }
}

/// Historical scheduling evidence for a requested package revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct Explain {
    /// Revision requested, not the current source head.
    pub rev: Rev,
    /// Input version saved by the scheduler for this revision, if known.
    pub input_version: Option<Sha256>,
    /// Result code paired with the saved evidence.
    pub result_code: Option<PackageCode>,
    /// Leadership epoch that produced the saved evidence.
    pub epoch: Option<i64>,
    /// Edges and constraints observed at scheduling time.
    pub reasons: Vec<SchedulerReason>,
    /// True if the scheduler could not save the entire list of reasons.
    pub truncated: bool,
    /// Related job at the time of scheduling.
    pub job: Option<JobReference>,
    /// Current buildinfo, a separate observation that does not establish historical inputs.
    pub current_buildinfo: Option<BuildInfoObservation>,
}

/// Allowlisted summary of the current on-demand buildinfo, not a historical explanation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct BuildInfoObservation {
    /// Checksum returned by the scheduler for this observation.
    pub srcmd5: Option<SrcMd5>,
    /// Number of build dependencies returned.
    pub dependency_count: usize,
    /// The calculation itself reported a problem; raw error text is not included.
    pub calculation_failed: bool,
}

/// Queue sizes reported by a heartbeat for the current PostgreSQL election epoch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct SchedulerQueue {
    /// Epoch of the reporting leader.
    pub epoch: i64,
    /// High-priority work.
    pub high: u64,
    /// Medium-priority work.
    pub med: u64,
    /// Low-priority work.
    pub low: u64,
    /// Work scheduled for a later pass.
    pub next: u64,
    /// Packages not ready to build.
    pub notready: u64,
    /// Age of the oldest queue entry from a recent status report for this epoch.
    /// Check source freshness to distinguish an empty queue from missing evidence.
    pub oldest_wait_seconds: Option<u64>,
}

#[derive(Deserialize)]
struct CheckpointInput {
    rev: Rev,
    version: Sha256,
}

impl Diagnostics<'_> {
    /// Reads persisted evidence for exactly `rev`, without running another scheduling pass.
    ///
    /// Buildinfo is on-demand and deliberately returned as a separate, current observation.
    /// The PostgreSQL reads use one read-only snapshot so a concurrent check cannot replace
    /// the checkpoint between selecting the version and consuming its reasons.
    ///
    /// # Errors
    ///
    /// Returns not found for an unknown target and unavailable for a PostgreSQL failure.
    pub async fn explain(
        &self,
        prpa: &Prpa,
        package: &MultibuildName,
        rev: Rev,
    ) -> Result<Snapshot<Explain>, DiagnosticError> {
        let unavailable = |_| DiagnosticError::Unavailable;
        let mut tx = self.backend.db.pool().begin().await.map_err(unavailable)?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *tx)
            .await
            .map_err(unavailable)?;
        let target = resolve_target(&mut tx, prpa)
            .await
            .map_err(|_| DiagnosticError::Unavailable)?
            .ok_or(DiagnosticError::NotFound)?;
        let state = PgPrpaState
            .load(&mut tx, &target)
            .await
            .map_err(|_| DiagnosticError::Unavailable)?;
        let mut data = Explain {
            rev,
            input_version: None,
            result_code: None,
            epoch: None,
            reasons: Vec::new(),
            truncated: false,
            job: None,
            current_buildinfo: None,
        };
        let (mut freshness, mut observed_at) = (SourceState::Unavailable, None);
        if let Some(state) = state {
            observed_at = Some(state.checked_at);
            if state.content.dirty {
                freshness = SourceState::Stale;
            } else if let Some(input) = state
                .content
                .lastcheck
                .and_then(|mut checkpoint| {
                    checkpoint
                        .get_mut("diagnostics_v1")?
                        .as_object_mut()?
                        .remove(package.as_str())
                })
                .and_then(|input| serde_json::from_value::<CheckpointInput>(input).ok())
            {
                freshness = SourceState::Stale;
                if input.rev == rev {
                    let key = DecisionInput {
                        rev,
                        version: input.version,
                    };
                    let decision = read_decision(&mut tx, &target, package, &key)
                        .await
                        .map_err(|_| DiagnosticError::Unavailable)?;
                    data.input_version = Some(key.version);
                    if let Some(decision) = decision {
                        freshness = SourceState::Fresh;
                        observed_at = Some(decision.observed_at);
                        data.result_code = Some(decision.code);
                        data.epoch = Some(decision.epoch);
                        data.reasons = decision.reasons;
                        data.truncated = decision.truncated;
                        data.job = decision.job.map(JobReference::from);
                    }
                }
            }
        }
        tx.commit().await.map_err(unavailable)?;

        let mut sources = vec![Source::new("scheduler_decision", observed_at, freshness)];
        if let Some(service) = self.buildinfo
            && let Ok(info) = service
                .buildinfo(
                    prpa,
                    BuildInfoSubject::Package(package.clone()),
                    BuildInfoRequest::default(),
                )
                .await
        {
            data.current_buildinfo = Some(BuildInfoObservation {
                srcmd5: info.srcmd5,
                dependency_count: info.build_dependencies.len(),
                calculation_failed: info.error.is_some(),
            });
            sources.push(Source::new(
                "current_buildinfo",
                Some(OffsetDateTime::now_utc()),
                SourceState::Fresh,
            ));
        } else {
            sources.push(Source::new(
                "current_buildinfo",
                None,
                SourceState::Unavailable,
            ));
        }
        Ok(self.snapshot(data, sources, None))
    }

    /// Reads scheduler queue counts only when a live leader matches the durable election epoch.
    ///
    /// `ages` contains optional reports from configured scheduler management listeners.
    /// Ages are usable only for the requested architecture and the same validated epoch.
    ///
    /// # Errors
    ///
    /// Returns unavailable if PostgreSQL could not validate a reported epoch.
    pub async fn scheduler_queues(
        &self,
        arch: &Arch,
        ages: &[SchedulerQueueAge],
    ) -> Result<Snapshot<Option<SchedulerQueue>>, DiagnosticError> {
        let evidence =
            scheduler_queue_evidence(&self.backend.db, self.backend.redis.as_ref(), arch)
                .await
                .map_err(|_| DiagnosticError::Unavailable)?;
        let state = match evidence.freshness {
            HeartbeatFreshness::Fresh => SourceState::Fresh,
            HeartbeatFreshness::Stale => SourceState::Stale,
            HeartbeatFreshness::Unavailable => SourceState::Unavailable,
        };
        let epoch = evidence.stats.as_ref().map(|stats| stats.epoch);
        let (age_source, oldest_wait_seconds) =
            queue_age(ages, arch, epoch, OffsetDateTime::now_utc());
        let data = evidence.stats.map(|stats| SchedulerQueue {
            epoch: stats.epoch,
            high: stats.high,
            med: stats.med,
            low: stats.low,
            next: stats.next,
            notready: stats.notready,
            oldest_wait_seconds,
        });
        Ok(self.snapshot(
            data,
            vec![
                Source::new("scheduler_heartbeat", evidence.observed_at, state),
                age_source,
            ],
            None,
        ))
    }
}

fn queue_age(
    ages: &[SchedulerQueueAge],
    arch: &Arch,
    epoch: Option<i64>,
    now: OffsetDateTime,
) -> (Source, Option<u64>) {
    let name = "scheduler_queue_age";
    let mut stale = None;
    let mut fresh = None;
    for report in ages.iter().filter(|report| &report.arch == arch) {
        let Some(observed_at) = i64::try_from(report.observed_at_unix_seconds)
            .ok()
            .and_then(|seconds| OffsetDateTime::from_unix_timestamp(seconds).ok())
        else {
            continue;
        };
        if Some(report.epoch) == epoch
            && (SignedDuration::ZERO..=SignedDuration::minutes(1)).contains(&(now - observed_at))
        {
            if fresh.is_none_or(|(current, _)| observed_at > current) {
                fresh = Some((observed_at, report.oldest_queued_age_seconds));
            }
        } else {
            stale = stale.max(Some(observed_at));
        }
    }
    match fresh {
        Some((observed_at, age)) => (
            Source::new(name, Some(observed_at), SourceState::Fresh),
            age,
        ),
        None => (
            Source::new(
                name,
                stale,
                if epoch.is_some() && stale.is_some() {
                    SourceState::Stale
                } else {
                    SourceState::Unavailable
                },
            ),
            None,
        ),
    }
}
