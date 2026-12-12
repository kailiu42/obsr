//! Durable RPM signing claims for a repository shard.

mod rpm;
mod select;
#[cfg(not(feature = "testing"))]
pub(crate) mod steps;
#[cfg(feature = "testing")]
pub mod steps;

use std::time::{Duration, Instant};

use anyhow::{Context as _, Result};
use futures_util::stream::{FuturesUnordered, StreamExt as _};
use obsr_db::lease::Claim;
use obsr_db::sign::{PgSignTaskQueue, SignCompletion, SignTask, SignTaskError};
use obsr_db::wakeup::{PgWakeupBus, Subscription as _, Topic, Wakeup, WakeupBus as _};
use obsr_storage_client::sign::SignClient;
use tokio::time::{self, MissedTickBehavior};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::Repostore;

use self::steps::{Preparation, StepError, Task};

const CONCURRENCY: u32 = 4;
const RENEW_INTERVAL: Duration = Duration::from_secs(20);
const REAP_INTERVAL: Duration = Duration::from_secs(30);
const RESCAN_INTERVAL: Duration = Duration::from_secs(5);

pub(super) async fn run(
    store: &Repostore,
    client: &SignClient,
    shutdown: &CancellationToken,
) -> Result<()> {
    let state = &store.state;
    let shard = state.shard.id.0;
    let pod = match std::env::var("HOSTNAME") {
        Ok(hostname) if !hostname.is_empty() => hostname,
        _ => tokio::fs::read_to_string("/proc/sys/kernel/hostname")
            .await
            .context("reading signing worker hostname")?,
    };
    let owner = format!("{shard}/{}/{id}", pod.trim_end(), id = Uuid::new_v4());
    let hint = format!("sign:{shard}");
    let queue = PgSignTaskQueue::new(&state.db);
    let mut subscription = match PgWakeupBus::connect(&state.db).await {
        Ok(bus) => match bus.subscribe(&[Topic::Dispatch]).await {
            Ok(subscription) => Some(subscription),
            Err(error) => {
                tracing::warn!(%error, shard, "could not subscribe to signing wakeups; polling");
                None
            }
        },
        Err(error) => {
            tracing::warn!(%error, shard, "signing wakeups unavailable; polling");
            None
        }
    };

    let mut rescan = time::interval(RESCAN_INTERVAL);
    rescan.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut reap = time::interval_at(time::Instant::now() + REAP_INTERVAL, REAP_INTERVAL);
    reap.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut active = FuturesUnordered::new();
    let mut scan = false;
    metrics::describe_counter!(
        "obsr_repostore_sign_tasks_total",
        "Signing claims by result"
    );
    metrics::describe_histogram!("obsr_repostore_sign_file_seconds", "RPM file signing time");

    while !shutdown.is_cancelled() {
        if scan && active.len() < CONCURRENCY as usize {
            let limit =
                CONCURRENCY - u32::try_from(active.len()).expect("active signing count is bounded");
            // Let the claim transaction finish. Any leases returned after
            // shutdown will be recovered by the reaper.
            match steps::claim(&queue, shard, limit, &owner).await {
                Ok(claims) => {
                    scan = claims.len() == limit as usize;
                    for claim in claims {
                        active.push(run_claim(store, &queue, client, claim, shutdown));
                    }
                }
                Err(error) => {
                    tracing::error!(%error, shard, "could not claim signing tasks");
                    scan = false;
                }
            }
            continue;
        }

        tokio::select! {
            biased;
            () = shutdown.cancelled() => break,
            _ = reap.tick() => {
                match steps::reap(&queue).await {
                    Ok(count) => scan |= count != 0,
                    Err(error) => tracing::error!(%error, shard, "could not recover signing leases"),
                }
            }
            _ = active.next(), if !active.is_empty() => {}
            _ = rescan.tick() => scan = true,
            notification = async {
                match &mut subscription {
                    Some(subscription) => subscription.recv().await,
                    None => std::future::pending().await,
                }
            } => match notification {
                Some(Wakeup::Resync) => scan = true,
                Some(Wakeup::Hint { hint: received, .. }) if received == hint => scan = true,
                Some(_) => {}
                None => subscription = None,
            }
        }
    }
    while active.next().await.is_some() {}
    Ok(())
}

pub(crate) async fn run_claim(
    store: &Repostore,
    queue: &PgSignTaskQueue,
    client: &SignClient,
    claim: Claim<SignTask>,
    shutdown: &CancellationToken,
) {
    let mut renew = time::interval_at(time::Instant::now() + RENEW_INTERVAL, RENEW_INTERVAL);
    renew.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let lease_lost = CancellationToken::new();
    let work = process(store, queue, client, &claim, &lease_lost, shutdown);
    tokio::pin!(work);
    let result = loop {
        tokio::select! {
            biased;
            _ = renew.tick() => match steps::renew(queue, &claim).await {
                Ok(_) => {}
                Err(SignTaskError::LeaseLost(_)) => {
                    lease_lost.cancel();
                    break work.await;
                }
                Err(error) => {
                    tracing::warn!(%error, task = claim.id, "could not renew signing lease");
                }
            },
            result = &mut work => break result,
        }
    };
    let result = match result {
        Ok(ClaimResult::Settled(SignCompletion::Succeeded)) => "succeeded",
        Ok(ClaimResult::Settled(SignCompletion::Failed)) => "failed",
        Ok(ClaimResult::Settled(SignCompletion::Cancelled)) => {
            tracing::debug!(task = claim.id, "signing job was cancelled");
            "cancelled"
        }
        Ok(ClaimResult::LeaseLost) | Err(SignTaskError::LeaseLost(_)) => {
            tracing::debug!(task = claim.id, "signing lease was lost");
            "lease_lost"
        }
        Err(error) => {
            tracing::warn!(%error, task = claim.id, "could not settle signing claim");
            "abandoned"
        }
        Ok(ClaimResult::Abandoned) => "abandoned",
        Ok(ClaimResult::Settled(_)) => "unknown",
    };
    metrics::counter!("obsr_repostore_sign_tasks_total", "result" => result).increment(1);
}

enum ClaimResult {
    Settled(SignCompletion),
    LeaseLost,
    Abandoned,
}

async fn process(
    store: &Repostore,
    queue: &PgSignTaskQueue,
    client: &SignClient,
    claim: &Claim<SignTask>,
    lease_lost: &CancellationToken,
    shutdown: &CancellationToken,
) -> Result<ClaimResult, SignTaskError> {
    let result = sign_files(store, client, claim, lease_lost, shutdown).await;
    if lease_lost.is_cancelled() {
        return Ok(ClaimResult::LeaseLost);
    }
    match result {
        Ok(Some(task)) => steps::complete(queue, claim, task.fingerprint())
            .await
            .map(ClaimResult::Settled),
        Ok(None) if shutdown.is_cancelled() => Ok(ClaimResult::Abandoned),
        Ok(None) => steps::fail(queue, claim, "build attempt no longer needs signing")
            .await
            .map(ClaimResult::Settled),
        Err(StepError::Permanent(diagnostic)) => {
            tracing::warn!(task = claim.id, %diagnostic, "permanent signing failure");
            steps::fail(queue, claim, &diagnostic)
                .await
                .map(ClaimResult::Settled)
        }
        Err(StepError::Retry(error)) => {
            tracing::warn!(?error, task = claim.id, "signing claim abandoned");
            // No completion is written. Reap owns retries and exhaustion.
            Ok(ClaimResult::Abandoned)
        }
    }
}

// Return the task only when every file has been processed. For an incomplete
// task, the caller checks the stop tokens before attempting settlement.
async fn sign_files<'store>(
    store: &'store Repostore,
    client: &SignClient,
    claim: &Claim<SignTask>,
    lease_lost: &CancellationToken,
    shutdown: &CancellationToken,
) -> Result<Option<Task<'store>>, StepError> {
    if lease_lost.is_cancelled() || shutdown.is_cancelled() {
        return Ok(None);
    }
    let Some(task) = steps::load(store, claim, client).await? else {
        return Ok(None);
    };
    for name in task.files() {
        // Finish an in-flight file, but leave the lease to recovery if more
        // files remain. Shutdown must not interrupt an atomic replacement.
        if lease_lost.is_cancelled() || shutdown.is_cancelled() {
            return Ok(None);
        }
        let started = Instant::now();
        let result = sign_file(&task, name, client).await;
        if select::classify(name) == select::Artifact::Rpm {
            metrics::histogram!("obsr_repostore_sign_file_seconds")
                .record(started.elapsed().as_secs_f64());
        }
        result?;
    }
    Ok(Some(task))
}

async fn sign_file(task: &Task<'_>, name: &str, client: &SignClient) -> Result<(), StepError> {
    let Preparation::Prepared(file) = steps::prepare(task, name).await? else {
        return Ok(());
    };
    let signed = file
        .params(task, client)
        .await?
        .digest(file.header())?
        .sign(client)
        .await?;
    steps::write_back(task, file, signed).await
}
