//! Durable signing claims for a repository shard and attempt-scoped outputs.

mod breaker;
mod outputs;
mod pesign;
mod repackage;
mod rpm;
mod select;
#[cfg(not(feature = "testing"))]
pub(crate) mod steps;
#[cfg(feature = "testing")]
pub mod steps;
mod transfer;

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result};
use futures_util::stream::{FuturesUnordered, StreamExt as _};
use obsr_db::lease::Claim;
use obsr_db::sign::{
    FollowupError, FollowupManifest, PesignBinding, PgBuildFollowups, PgSignTaskQueue,
    SignCompletion, SignDeferral, SignDeferred, SignTask, SignTaskError,
};
use obsr_db::wakeup::{PgWakeupBus, Subscription as _, Topic, Wakeup, WakeupBus as _};
use obsr_storage_client::sign::SignClient;
use tokio::sync::RwLock;
use tokio::time::{self, MissedTickBehavior};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::Repostore;

use self::breaker::{Observation, SignerBreaker, Transition};
use self::outputs::{WrittenOutputs, write_loaded_outputs};
use self::repackage::Phase;
pub(crate) use self::repackage::verify_bound_key;
use self::select::{Artifact, Batch};
pub(crate) use self::select::{PESIGN_MD5_METADATA, pesign_marker};
use self::steps::{Preparation, StepError, Task};
pub(crate) use self::transfer::sign_transfer;

const CONCURRENCY: u32 = 4;
const RENEW_INTERVAL: Duration = Duration::from_secs(20);
const REAP_INTERVAL: Duration = Duration::from_secs(30);
const RESCAN_INTERVAL: Duration = Duration::from_secs(5);

pub(super) async fn run(
    store: &Repostore,
    client: &SignClient,
    shutdown: &CancellationToken,
) -> Result<()> {
    run_with_intervals(
        store,
        client,
        shutdown,
        RESCAN_INTERVAL,
        REAP_INTERVAL,
        Duration::from_secs(5),
    )
    .await
}

pub(crate) async fn run_with_intervals(
    store: &Repostore,
    client: &SignClient,
    shutdown: &CancellationToken,
    rescan_interval: Duration,
    reap_interval: Duration,
    first_probe: Duration,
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

    let mut breaker = SignerBreaker::new(first_probe);
    let mut rescan = time::interval(rescan_interval);
    rescan.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut reap = time::interval_at(time::Instant::now() + reap_interval, reap_interval);
    reap.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut active = FuturesUnordered::new();
    let mut scan = false;
    metrics::describe_counter!(
        "obsr_repostore_sign_tasks_total",
        "Signing claims by result"
    );
    metrics::describe_histogram!("obsr_repostore_sign_file_seconds", "Package signing time");
    metrics::describe_counter!(
        "obsr_repostore_signer_unavailable_total",
        "Unavailable signer RPCs by status code"
    );
    metrics::describe_gauge!(
        "obsr_repostore_signer_available",
        "One when the signing circuit is closed"
    );
    metrics::describe_gauge!(
        "obsr_repostore_sign_backlog_tasks",
        "Outstanding signing tasks; deferred is a subset of pending"
    );
    metrics::describe_gauge!(
        "obsr_repostore_sign_backlog_oldest_seconds",
        "Age of the oldest outstanding signing task"
    );
    metrics::gauge!("obsr_repostore_signer_available").set(1.0);

    while !shutdown.is_cancelled() {
        let capacity = breaker.capacity();
        if scan && active.len() < capacity as usize {
            let limit =
                capacity - u32::try_from(active.len()).expect("active signing count is bounded");
            // Finish the transaction even during shutdown; the drain below
            // releases newly acquired leases without charging a retry.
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
                record_backlog(&queue, shard).await;
            }
            Some(observation) = active.next(), if !active.is_empty() => {
                match breaker.observe(observation) {
                    Transition::Opened { code, delay } => {
                        metrics::gauge!("obsr_repostore_signer_available").set(0.0);
                        tracing::warn!(shard, code, probe_in = ?delay, "signer unavailable; pausing claims");
                    }
                    Transition::Recovered { downtime } => {
                        metrics::gauge!("obsr_repostore_signer_available").set(1.0);
                        tracing::info!(shard, ?downtime, "signer recovered");
                    }
                    Transition::Unchanged => {}
                }
            }
            () = breaker.wait_for_probe(), if active.is_empty() => {
                breaker.half_open();
                scan = true;
            }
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

async fn record_backlog(queue: &PgSignTaskQueue, shard: i64) {
    let backlog = match queue.backlog(shard).await {
        Ok(backlog) => backlog,
        Err(error) => {
            tracing::warn!(%error, shard, "could not read signing backlog");
            return;
        }
    };
    for (state, count) in [
        ("pending", backlog.pending),
        ("deferred", backlog.deferred),
        ("running", backlog.running),
    ] {
        metrics::gauge!("obsr_repostore_sign_backlog_tasks", "state" => state).set(count as f64);
    }
    let age = backlog.oldest_created_at.map_or(0.0, |created| {
        (::time::OffsetDateTime::now_utc() - created)
            .as_seconds_f64()
            .max(0.0)
    });
    metrics::gauge!("obsr_repostore_sign_backlog_oldest_seconds").set(age);
}

pub(crate) async fn run_claim(
    store: &Repostore,
    queue: &PgSignTaskQueue,
    client: &SignClient,
    claim: Claim<SignTask>,
    shutdown: &CancellationToken,
) -> Observation {
    let mut renew = time::interval_at(time::Instant::now() + RENEW_INTERVAL, RENEW_INTERVAL);
    renew.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let lease_lost = CancellationToken::new();
    let mut observation = Observation::Inconclusive;
    let result = {
        let work = process(
            store,
            queue,
            client,
            &claim,
            &lease_lost,
            shutdown,
            &mut observation,
        );
        tokio::pin!(work);
        loop {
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
        }
    };
    let result = match result {
        Ok(ClaimResult::Settled(SignCompletion::Succeeded)) => "succeeded",
        Ok(ClaimResult::Followup) => "followup",
        Ok(ClaimResult::Settled(SignCompletion::Failed)) => "failed",
        Ok(ClaimResult::Settled(SignCompletion::Cancelled)) => {
            observation = Observation::Inconclusive;
            tracing::debug!(task = claim.id, "signing job was cancelled");
            "cancelled"
        }
        Ok(ClaimResult::LeaseLost) | Err(SignTaskError::LeaseLost(_)) => {
            observation = Observation::Inconclusive;
            tracing::debug!(task = claim.id, "signing lease was lost");
            "lease_lost"
        }
        Err(error) => {
            tracing::warn!(%error, task = claim.id, "could not settle signing claim");
            "abandoned"
        }
        Ok(ClaimResult::Abandoned) => "abandoned",
        Ok(ClaimResult::Deferred) => "deferred",
        Ok(ClaimResult::Released) => "released",
        Ok(ClaimResult::Settled(_)) => "unknown",
    };
    metrics::counter!("obsr_repostore_sign_tasks_total", "result" => result).increment(1);
    observation
}

enum ClaimResult {
    Settled(SignCompletion),
    Followup,
    LeaseLost,
    Abandoned,
    Deferred,
    Released,
}

async fn process(
    store: &Repostore,
    queue: &PgSignTaskQueue,
    client: &SignClient,
    claim: &Claim<SignTask>,
    lease_lost: &CancellationToken,
    shutdown: &CancellationToken,
    observation: &mut Observation,
) -> Result<ClaimResult, SignTaskError> {
    // Keep the RPM claim fence alive from observing the seal through settlement.
    let job = claim.item;
    let attempt = store.state.attempt_lock(job.job_id, job.job_attempt);
    let result = sign_files(store, client, claim, &attempt, observation, || {
        lease_lost.is_cancelled() || shutdown.is_cancelled()
    })
    .await;
    if lease_lost.is_cancelled() {
        return Ok(ClaimResult::LeaseLost);
    }
    let result = match result {
        Ok(Some(Completed::Followup(binding, manifest))) => {
            if shutdown.is_cancelled() {
                return release(queue, claim, SignDeferral::Shutdown).await;
            }
            match queue
                .complete_for_followup(claim, &binding, &manifest)
                .await
            {
                Ok(_) => return Ok(ClaimResult::Followup),
                Err(FollowupError::Fenced) => return Ok(ClaimResult::LeaseLost),
                Err(FollowupError::Database(error)) => {
                    // A lost response must not turn a committed handoff into a failed build.
                    let committed = PgBuildFollowups::new(&store.state.db).get(job.job_id).await;
                    if committed.ok().flatten().is_some_and(|record| {
                        record.source_attempt == job.job_attempt
                            && record.source_task_id == claim.id
                            && record.source_claim_attempt == claim.attempt.number()
                            && record.binding == binding
                            && record.manifest == manifest
                    }) {
                        return Ok(ClaimResult::Followup);
                    }
                    Err(StepError::retry(error))
                }
                Err(error) => Err(repackage::handoff_error(error)),
            }
        }
        result => result,
    };
    match result {
        Ok(Some(Completed::Embedded(fingerprint))) => steps::complete(queue, claim, &fingerprint)
            .await
            .map(ClaimResult::Settled),
        Ok(Some(Completed::Private(written))) => {
            steps::complete_with_outputs(queue, claim, &written)
                .await
                .map(ClaimResult::Settled)
        }
        Ok(Some(Completed::Followup(..))) => unreachable!("follow-up settlement handled above"),
        Ok(None) if shutdown.is_cancelled() => release(queue, claim, SignDeferral::Shutdown).await,
        Ok(None) => steps::fail(queue, claim, "build attempt no longer needs signing")
            .await
            .map(ClaimResult::Settled),
        Err(StepError::Permanent(diagnostic)) => {
            tracing::warn!(task = claim.id, %diagnostic, "permanent signing failure");
            steps::fail(queue, claim, &diagnostic)
                .await
                .map(ClaimResult::Settled)
        }
        Err(StepError::Unavailable { code, .. }) => {
            *observation = Observation::Unavailable(code);
            metrics::counter!("obsr_repostore_signer_unavailable_total", "code" => code)
                .increment(1);
            let diagnostic = format!("signer unavailable: {code}");
            release(
                queue,
                claim,
                SignDeferral::Unavailable {
                    diagnostic: &diagnostic,
                },
            )
            .await
        }
        Err(StepError::Retry(error)) => {
            tracing::warn!(?error, task = claim.id, "signing claim abandoned");
            // No completion is written. Reap owns retries and exhaustion.
            Ok(ClaimResult::Abandoned)
        }
    }
}

async fn release(
    queue: &PgSignTaskQueue,
    claim: &Claim<SignTask>,
    reason: SignDeferral<'_>,
) -> Result<ClaimResult, SignTaskError> {
    let result = steps::defer(queue, claim, reason).await?;
    tracing::debug!(task = claim.id, ?reason, ?result, "released signing claim");
    Ok(match result {
        SignDeferred::Pending { .. } if matches!(reason, SignDeferral::Shutdown) => {
            ClaimResult::Released
        }
        SignDeferred::Pending { .. } => ClaimResult::Deferred,
        SignDeferred::Cancelled => ClaimResult::Settled(SignCompletion::Cancelled),
        _ => ClaimResult::Abandoned,
    })
}

enum Completed {
    Embedded(String),
    Private(WrittenOutputs),
    Followup(PesignBinding, FollowupManifest),
}

// A batch is eligible for settlement only after every signature is durable.
async fn sign_files(
    store: &Repostore,
    client: &SignClient,
    claim: &Claim<SignTask>,
    attempt: &Arc<RwLock<i32>>,
    observation: &mut Observation,
    stopped: impl Fn() -> bool,
) -> Result<Option<Completed>, StepError> {
    if stopped() {
        return Ok(None);
    }
    let guard = attempt.read().await;
    if stopped() {
        return Ok(None);
    }
    let Some(inputs) = steps::sealed_inputs(store, claim).await? else {
        return Ok(None);
    };
    let phase = Phase::get(store, claim, &inputs.project, &inputs.package, inputs.batch).await?;
    let binding = match phase {
        Phase::Ordinary => None,
        Phase::Source(binding) => {
            let manifest = repackage::write_sidecars(
                store,
                claim,
                client,
                inputs,
                &binding,
                observation,
                stopped,
            )
            .await?;
            return Ok(manifest.map(|manifest| Completed::Followup(binding, manifest)));
        }
        Phase::Final(followup) => {
            if !repackage::validate_final(
                &store.state.volume,
                claim,
                &followup,
                &inputs.files,
                &stopped,
            )
            .await?
            {
                return Ok(None);
            }
            repackage::check_key(store, &followup.binding).await?;
            Some(followup.binding)
        }
    };
    if let Batch::Private { format, count } = inputs.batch {
        return write_loaded_outputs(
            &store.state.volume,
            claim,
            client,
            inputs,
            (format, count),
            observation,
            stopped,
        )
        .await
        .map(|written| written.map(Completed::Private));
    }
    // Embedded RPM signing takes the attempt lock exclusively for each inode swap.
    drop(guard);
    if stopped() {
        return Ok(None);
    }
    let task = steps::load_rpm(
        store,
        claim,
        client,
        inputs,
        Arc::clone(attempt),
        observation,
        binding.as_ref(),
    )
    .await?;
    for name in task.files() {
        // Finish an in-flight file, but release the claim if more
        // files remain. Shutdown must not interrupt an atomic replacement.
        if stopped() {
            return Ok(None);
        }
        let started = Instant::now();
        let result = sign_file(&task, name, client).await;
        if select::classify(name) == Artifact::Rpm {
            metrics::histogram!("obsr_repostore_sign_file_seconds")
                .record(started.elapsed().as_secs_f64());
        }
        result?;
    }
    if let Some(binding) = binding {
        if stopped() {
            return Ok(None);
        }
        repackage::check_key(store, &binding).await?;
    }
    Ok(Some(Completed::Embedded(task.fingerprint().to_owned())))
}

async fn sign_file(task: &Task, name: &str, client: &SignClient) -> Result<(), StepError> {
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
