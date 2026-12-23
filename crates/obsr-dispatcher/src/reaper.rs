//! Fenced recovery of expired build leases.

use std::collections::HashMap;
use std::time::Duration;

use obsr_db::build::jobs::PgBuildJobQueue;
use obsr_db::build::{BuildError, ReaperEpoch};
use obsr_db::dispatch::DispatchQueue;
use obsr_db::leader::LeaderElector;
use tokio::time::{self, MissedTickBehavior};
use uuid::Uuid;

use crate::Gateway;
use crate::lease::reap_ready;
use crate::liveness::Heartbeat;
use crate::logs;

const REAP_INTERVAL: Duration = Duration::from_secs(10);
const REAP_LIMIT: u32 = 64;

/// Runs one bounded reaper pass under an elected leader epoch.
///
/// # Errors
///
/// Returns [`BuildError::Fenced`] if the epoch no longer authorizes writes,
/// or a database error if the scan or recovery fails.
pub async fn tick(g: &Gateway, fence: &ReaperEpoch) -> Result<(), BuildError> {
    let queue = PgBuildJobQueue::new(&g.0.db);
    let expired = queue.expired_leases(REAP_LIMIT).await?;
    let now = g.0.clock.now().unix_timestamp();
    let ttl = g.0.settings.heartbeat_ttl.as_std().as_secs();
    let mut heartbeats = HashMap::new();
    let mut ready = Vec::new();
    for candidate in &expired {
        let worker = candidate.worker_id.as_str();
        let heartbeat = match heartbeats.entry(worker) {
            std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(g.0.live.heartbeat(worker).await)
            }
        };
        let seen = match heartbeat {
            Heartbeat::Unavailable => {
                // This PG-only path returns a count, not attempt identities.
                // Any unreachable live logs still have their append-time TTL.
                queue.requeue_expired(fence, REAP_LIMIT).await?;
                return Ok(());
            }
            Heartbeat::Missing => None,
            Heartbeat::Present(document) => document.last_seen(candidate.lease),
        };
        if reap_ready(true, seen, now, ttl) {
            ready.push(candidate.lease);
        }
    }
    if !ready.is_empty() {
        for recovered in queue.reap(fence, &ready).await? {
            logs::finish(g, recovered.job).await;
        }
    }
    Ok(())
}

/// Elects the global reaper and runs passes until shutdown or loss of leadership.
pub async fn run(g: Gateway) {
    let elector = LeaderElector::new(&g.0.db);
    let holder = Uuid::new_v4().to_string();
    let mut interval = time::interval(REAP_INTERVAL);
    interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            () = g.0.shutdown.cancelled() => return,
            _ = interval.tick() => {}
        }
        let elected = tokio::select! {
            biased;
            () = g.0.shutdown.cancelled() => return,
            result = elector.acquire(ReaperEpoch::ELECTION_NAME, &holder) => result,
        };
        let leadership = match elected {
            Ok(Some(leadership)) => leadership,
            Ok(None) => continue,
            Err(error) => {
                tracing::warn!(%error, "could not acquire dispatcher reaper leadership");
                continue;
            }
        };
        let fence = ReaperEpoch {
            epoch: leadership.epoch(),
        };
        tokio::select! {
            biased;
            () = g.0.shutdown.cancelled() => return,
            () = leadership.lost() => {}
            () = crate::maintenance::run(&g, &fence) => {}
            () = async {
                loop {
                    match tick(&g, &fence).await {
                        Ok(()) => {}
                        Err(BuildError::Fenced) => break,
                        Err(error) => tracing::warn!(%error, "dispatcher reaper pass failed"),
                    }
                    interval.tick().await;
                }
            } => {}
        }
    }
}
