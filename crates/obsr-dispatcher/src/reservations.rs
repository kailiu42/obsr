//! Dispatch reservation windows and leader-owned maintenance.

use std::time::Duration;

use obsr_db::build::{
    BuildError, ReaperEpoch,
    jobs::{BuildJobRepository, BuildJobState, PgBuildJobs},
    policies,
    reservations::{self, ReservationRequest, WorkerReservation},
    workers::{PgWorkers, WorkerHello, WorkerRepository},
};
use obsr_db::leader;
use obsr_model::types::{JobId, ResourceVector, SizingMode};
use obsr_sizing::packing;
use time::OffsetDateTime;

use crate::{Gateway, lease, liveness::Heartbeat, matching, sizing};

const OVERDUE_MS: u64 = 60_000;
const CLEANUP_LIMIT: u32 = 64;

pub(crate) fn record(pool: &str, result: &'static str) {
    record_count(pool, result, 1);
}

fn record_count(pool: &str, result: &'static str, count: u64) {
    metrics::counter!(
        "obsr_dispatcher_reservations_total",
        "pool" => pool.to_owned(),
        "result" => result
    )
    .increment(count);
}

pub(crate) async fn create(
    g: &Gateway,
    worker: &WorkerHello,
    worker_incarnation: Option<&str>,
    job: JobId,
    free: ResourceVector,
    capacity: ResourceVector,
    demand: ResourceVector,
) -> Result<Option<WorkerReservation>, BuildError> {
    let mut tx = g.0.db.pool().begin().await?;
    let now = g.0.clock.now();
    let default_ms =
        g.0.sizing
            .params
            .default_duration_seconds()
            .saturating_mul(1_000);
    let active = PgBuildJobs.active_jobs(&mut tx).await?;
    let mut completions = Vec::new();
    let mut drain_delay = None;
    for active in active
        .into_iter()
        .filter(|active| active.worker_id == worker.worker_id)
    {
        let grant = PgBuildJobs.resource_grant(&mut tx, active.job).await?;
        let prediction = grant.as_ref().and_then(sizing::predicted_duration_ms);
        let started = active.started_at.unwrap_or(active.dispatched_at);
        let remaining = remaining_ms(now, started, prediction, default_ms);
        drain_delay = drain_delay.max(Some(remaining));
        if let Some(grant) = grant {
            completions.push((remaining, grant.actual.charged));
        }
    }
    // Ready can include per-build overhead absent from the stored grants.
    // If their releases cannot explain the gap, wait for the worker to drain.
    // Assignment still requires the full charge to fit the latest Ready.
    let delay = packing::earliest_start(free, demand, capacity, &mut completions)
        .or_else(|| drain_delay.filter(|_| lease::fits(demand, capacity)));
    let Some(delay) = delay else {
        tx.rollback().await?;
        return Ok(None);
    };
    let starts_at = checked_add(now, Duration::from_millis(delay))?;
    let expires_at = checked_add(starts_at, grace(g).max(Duration::from_millis(delay)))?;
    let hold = reservations::reserve(
        &mut tx,
        &ReservationRequest {
            worker_id: &worker.worker_id,
            worker_incarnation,
            job_id: job,
            reserved: demand,
            starts_at,
            expires_at,
        },
    )
    .await?;
    tx.commit().await?;
    if let Some(hold) = hold.as_ref() {
        record(&hold.pool, "created");
    }
    Ok(hold)
}

fn remaining_ms(
    now: OffsetDateTime,
    started: OffsetDateTime,
    prediction: Option<u64>,
    default_ms: u64,
) -> u64 {
    let elapsed_ms = u64::try_from((now - started).whole_milliseconds().max(0)).unwrap_or(u64::MAX);
    let duration_ms = prediction.unwrap_or(default_ms);
    match duration_ms.checked_sub(elapsed_ms) {
        Some(remaining) if remaining > 0 => remaining,
        _ => OVERDUE_MS,
    }
}

fn checked_add(now: OffsetDateTime, duration: Duration) -> Result<OffsetDateTime, BuildError> {
    let duration = time::Duration::try_from(duration).map_err(|_| BuildError::InvalidInput)?;
    now.checked_add(duration).ok_or(BuildError::InvalidInput)
}

fn grace(g: &Gateway) -> Duration {
    Duration::from_secs(g.0.sizing.params.reservation_grace_seconds)
}

pub(crate) async fn maintain(
    g: &Gateway,
    fence: &ReaperEpoch,
    interval: Duration,
) -> Result<(), BuildError> {
    loop {
        let mut tx = g.0.db.pool().begin().await?;
        leader::fence(&mut tx, ReaperEpoch::ELECTION_NAME, fence.epoch).await?;
        let expired = reservations::cleanup_expired(&mut tx, CLEANUP_LIMIT).await?;
        tx.commit().await?;
        if expired > 0 {
            // The cleanup API reports a count, not the deleted holds' pools.
            record_count("unknown", "expired", expired);
        }
        if expired < u64::from(CLEANUP_LIMIT) {
            break;
        }
        tokio::task::yield_now().await;
    }

    let holds = {
        let mut conn = g.0.db.pool().acquire().await?;
        reservations::list_active(&mut conn).await?
    };
    let grace = grace(g);
    for hold in holds {
        // A Redis outage is not evidence that the registered worker went offline.
        let release = !eligible(g, &hold).await?
            || matches!(
                g.0.live.heartbeat(&hold.worker_id).await,
                Heartbeat::Missing
            );
        let new_expiry = if release {
            None
        } else {
            renewal_expiry(hold.expires_at, g.0.clock.now(), grace, interval)?
        };
        if !release && new_expiry.is_none() {
            continue;
        }
        let mut tx = g.0.db.pool().begin().await?;
        leader::fence(&mut tx, ReaperEpoch::ELECTION_NAME, fence.epoch).await?;
        let released = if let Some(new_expiry) = new_expiry {
            // Don't reopen the backfill window even if the reserved job is late.
            reservations::renew(&mut tx, &hold, hold.starts_at, new_expiry).await?;
            false
        } else {
            reservations::release(&mut tx, &hold).await?
        };
        tx.commit().await?;
        if released {
            record(&hold.pool, "released");
        }
    }
    Ok(())
}

async fn eligible(g: &Gateway, hold: &WorkerReservation) -> Result<bool, BuildError> {
    let mut conn = g.0.db.pool().acquire().await?;
    let Some(worker) = PgWorkers.get(&mut conn, &hold.worker_id).await? else {
        return Ok(false);
    };
    if worker.disabled_at.is_some()
        || worker.hello.pool != hold.pool
        || !worker.hello.build_arches.contains(&hold.arch)
        || g.0.sizing.mode(
            &g.0.settings.sizing,
            &hold.pool,
            worker.hello.protocol_revision,
        ) != SizingMode::Enforce
        || !worker
            .hello
            .effective_capacity()
            .is_some_and(|capacity| lease::fits(hold.reserved, capacity))
    {
        return Ok(false);
    }
    let Some(job) = PgBuildJobs.locate(&mut conn, hold.job_id).await? else {
        return Ok(false);
    };
    if job.state != BuildJobState::Scheduled
        || job.cancel_mode.is_some()
        || job.target.arch != hold.arch
    {
        return Ok(false);
    }
    let policies =
        policies::load_effective_batch(&mut conn, &[(job.target.repository_id, &job.package_name)])
            .await?;
    Ok(matching::JobLane::Package
        .admit(&policies[0], &worker.hello)
        .is_ok())
}

fn renewal_expiry(
    expires_at: OffsetDateTime,
    now: OffsetDateTime,
    grace: Duration,
    interval: Duration,
) -> Result<Option<OffsetDateTime>, BuildError> {
    if expires_at > now && expires_at <= checked_add(now, interval.min(grace / 2))? {
        return checked_add(now, grace).map(Some);
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remaining_runtime_uses_elapsed_time_default_and_overdue_buffer() {
        let started = OffsetDateTime::UNIX_EPOCH;
        let now = started + Duration::from_secs(30);
        assert_eq!(remaining_ms(now, started, Some(35_000), 100_000), 5_000);
        assert_eq!(remaining_ms(now, started, None, 100_000), 70_000);
        assert_eq!(remaining_ms(now, started, Some(30_000), 100_000), 60_000);
        assert_eq!(remaining_ms(now, started, Some(4_000), 100_000), 60_000);
    }

    #[test]
    fn renewal_extends_only_a_live_hold_near_expiry() -> Result<(), BuildError> {
        let now = OffsetDateTime::UNIX_EPOCH;
        let interval = Duration::from_secs(15);
        let grace = Duration::from_secs(600);
        assert_eq!(renewal_expiry(now, now, grace, interval)?, None);
        assert_eq!(
            renewal_expiry(now + interval * 2, now, grace, interval)?,
            None
        );
        assert_eq!(
            renewal_expiry(now + interval, now, grace, interval)?,
            Some(now + grace)
        );
        Ok(())
    }
}
