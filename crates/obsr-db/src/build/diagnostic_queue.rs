//! Dispatcher queue and exact-attempt evidence from PostgreSQL, plus optional scheduler heartbeat evidence.

use obsr_model::types::{Arch, BuildOutcome, JobId, LeaseId, MultibuildName, Prpa, WaitReason};
use time::{Duration, OffsetDateTime};

use super::jobs::{BuildJobState, JobAttempt};
#[cfg(feature = "redis")]
use super::{BuildError, SchedulerEpoch};
#[cfg(feature = "redis")]
use crate::pool::Db;
#[cfg(feature = "redis")]
use crate::redis::{DaemonKind, Redis, RedisOp, SchedulerStats, best_effort};

/// Maximum row count for a dispatcher diagnostics page.
pub const MAX_QUEUE_PAGE: u32 = 100;

/// Filters applied both to the dispatcher page and its waiting summary.
#[derive(Debug, Default, Clone, Copy)]
pub struct QueueFilter<'a> {
    /// Restrict to this build architecture, not the worker's host architecture.
    pub arch: Option<&'a Arch>,
    /// Restrict to this required pool for waiting jobs or registered pool for assigned jobs.
    pub pool: Option<&'a str>,
    /// Restrict to this durable job ID.
    pub job_id: Option<JobId>,
}

/// An exclusive queue page boundary in ascending job ID order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueueCursor {
    /// Last job ID seen in the previous page.
    pub after: JobId,
}

/// A point-in-time PostgreSQL page; the waiting summary spans the whole filtered queue.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct QueuePage {
    /// Time of the PostgreSQL statement that produced the summary and rows.
    pub observed_at: OffsetDateTime,
    /// Eligible scheduled jobs, independent of the cursor and page size.
    pub waiting: u64,
    /// Age of the oldest eligible job's ready timestamp, or `None` for an empty waiting queue.
    pub oldest_wait: Option<Duration>,
    /// Eligible scheduled jobs and worker assignments, ordered by job ID.
    pub jobs: Vec<QueueJob>,
    /// Present only if another matching row was observed beyond this page.
    pub next_cursor: Option<QueueCursor>,
}

/// One waiting or assigned dispatcher job.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct QueueJob {
    /// Job and last issued attempt; attempt zero means no assignment has been issued.
    pub job: JobAttempt,
    /// Build target with its wire names.
    pub prpa: Prpa,
    /// Package, including a multibuild flavor when applicable.
    pub package_name: MultibuildName,
    /// Scheduled, dispatched, or building.
    pub state: BuildJobState,
    /// Required pool if waiting; assigned worker's registered pool otherwise.
    pub pool: Option<String>,
    /// Time the job originally became ready.
    pub ready_at: OffsetDateTime,
    /// Last recorded matching rejection, if the dispatcher classified the job.
    pub wait_reason: Option<WaitReason>,
    /// Database assignment token, including assignments whose deadline has passed.
    pub lease: Option<LeaseEvidence>,
    /// Assigned worker, if leased.
    pub worker_id: Option<String>,
}

/// PostgreSQL lease evidence, not proof that the worker is online.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct LeaseEvidence {
    /// Generation fencing this assignment.
    pub id: LeaseId,
    /// Deadline used by the dispatcher reaper.
    pub expires_at: OffsetDateTime,
}

/// The exact attempt located in the current job or retained attempt history.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AttemptEvidence {
    /// The requested nonzero attempt.
    pub job: JobAttempt,
    /// Time of the PostgreSQL statement that located the attempt.
    pub observed_at: OffsetDateTime,
    /// Current target names or names captured by history.
    pub prpa: Prpa,
    /// Package, including a multibuild flavor when applicable.
    pub package_name: MultibuildName,
    /// Worker recorded for this attempt, if available.
    pub worker_id: Option<String>,
    /// Time the job became ready.
    pub ready_at: OffsetDateTime,
    /// Time this attempt started, if reported.
    pub started_at: Option<OffsetDateTime>,
    /// Time this attempt finished, if recorded.
    pub finished_at: Option<OffsetDateTime>,
    /// Outcome reported or retained for this attempt, if available.
    pub outcome: Option<BuildOutcome>,
    /// Distinguishes a current job observation from retained history.
    pub source: AttemptSource,
}

/// Where a matching attempt was found.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AttemptSource {
    /// The durable job row still describes this attempt.
    Current {
        /// State of the job at the time of the read.
        state: BuildJobState,
        /// Assignment generation and deadline, if the current attempt is leased.
        lease: Option<LeaseEvidence>,
        /// Shard assigned to this job, not the project's current placement.
        repo_shard_id: i64,
    },
    /// The attempt was found in retained history, which does not store the assigned shard.
    History,
}

/// Freshness of optional scheduler heartbeat evidence.
#[cfg(feature = "redis")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeartbeatFreshness {
    /// A live heartbeat reported statistics for the PostgreSQL election epoch.
    Fresh,
    /// The scheduler registration outlived its heartbeats, or the reported epoch no longer matches.
    Stale,
    /// No leader statistics could be observed or validated.
    Unavailable,
}

/// Valkey scheduler queue evidence validated against the durable election epoch.
#[cfg(feature = "redis")]
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct SchedulerQueueEvidence {
    /// Whether the heartbeat statistics can be used.
    pub freshness: HeartbeatFreshness,
    /// Valkey's scheduler-role observation time, which may reflect a different instance
    /// from the one that reported `stats`.
    pub observed_at: Option<OffsetDateTime>,
    /// Live values for the matching epoch; missing, expired, or mismatched values are never zero-filled.
    pub stats: Option<SchedulerStats>,
}

/// Reads scheduler heartbeat evidence without affecting independent PostgreSQL queue reads.
///
/// Valkey's daemon TTL defines liveness. An expired registration or live report for
/// another epoch is stale; a missing registration or standby-only heartbeats provide
/// no statistics. Validation reads the election epoch after observing the heartbeat
/// and does not acquire an election lock. This is not a fencing token.
///
/// # Errors
///
/// Returns an error if PostgreSQL fails to validate an observed report. A Valkey
/// error, including a disconnection, returns unavailable evidence instead.
#[cfg(feature = "redis")]
pub async fn scheduler_queue_evidence(
    db: &Db,
    redis: Option<&Redis>,
    arch: &Arch,
) -> Result<SchedulerQueueEvidence, BuildError> {
    let unavailable = SchedulerQueueEvidence {
        freshness: HeartbeatFreshness::Unavailable,
        observed_at: None,
        stats: None,
    };
    let Some(redis) = redis else {
        return Ok(unavailable);
    };
    let Some(snapshot) = best_effort(RedisOp::DaemonSnapshot, redis.daemon_snapshot().await) else {
        return Ok(unavailable);
    };
    let Some(status) = snapshot
        .into_iter()
        .find(|status| status.kind == DaemonKind::Scheduler && status.arch.as_ref() == Some(arch))
    else {
        return Ok(unavailable);
    };

    let observed_at = i64::try_from(status.last_seen)
        .ok()
        .and_then(|seconds| OffsetDateTime::from_unix_timestamp(seconds).ok());
    let has_live_instances = !status.instances.is_empty();
    let mut reports = status
        .instances
        .into_iter()
        .filter_map(|instance| instance.scheduler)
        .peekable();
    if reports.peek().is_none() {
        let freshness = if has_live_instances {
            HeartbeatFreshness::Unavailable
        } else {
            HeartbeatFreshness::Stale
        };
        return Ok(SchedulerQueueEvidence {
            freshness,
            observed_at,
            stats: None,
        });
    }

    let epoch = sqlx::query_scalar!(
        "SELECT epoch FROM leader_epochs WHERE name = $1",
        SchedulerEpoch::election_name(arch),
    )
    .fetch_optional(db.pool())
    .await?;
    let stats = reports.find(|report| Some(report.epoch) == epoch);
    let freshness = if stats.is_some() {
        HeartbeatFreshness::Fresh
    } else if epoch.is_some() {
        HeartbeatFreshness::Stale
    } else {
        HeartbeatFreshness::Unavailable
    };
    Ok(SchedulerQueueEvidence {
        freshness,
        observed_at,
        stats,
    })
}
