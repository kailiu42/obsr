use std::future::{Future, pending, poll_fn};
use std::num::NonZeroU32;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use futures_util::FutureExt;
use futures_util::future::{Fuse, FusedFuture};
use tokio::sync::Semaphore;
use tokio::task::{JoinError, JoinSet};
use tokio::time::{self, Instant, MissedTickBehavior};
use tokio_util::sync::CancellationToken;

use crate::lease::Claim;
use crate::wakeup::{Subscription, Topic, Wakeup, WakeupBus};

use super::queue::{
    PgTaskQueue, Task, TaskError, TaskFailure, lease_micros, require_generic_queue,
};

const REAP_BATCH: u32 = 1_000;

/// Asynchronously processes one leased task attempt.
pub trait TaskHandler: Send + Sync {
    /// Processes the task, which may be delivered again after a crash or retry.
    ///
    /// The runner retries transient renewal failures while the lease is live. It
    /// drops this future if PostgreSQL reports lease loss or the local lease
    /// deadline passes without a confirmed renewal. Use cancellation-safe
    /// operations and fence or make externally visible side effects idempotent;
    /// dropping a future does not undo them.
    ///
    /// # Errors
    ///
    /// Return [`TaskFailure::Retry`] for retryable errors or
    /// [`TaskFailure::Permanent`] to stop retrying.
    fn handle(&self, claim: &Claim<Task>) -> impl Future<Output = Result<(), TaskFailure>> + Send;
}

/// Configuration for one worker consuming a named queue.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct TaskRunnerOptions {
    /// Queue to claim from.
    pub queue: String,
    /// Lease owner recorded for the worker.
    pub owner: String,
    /// Maximum number of leased attempts processed concurrently.
    pub concurrency: NonZeroU32,
    /// Lease lifetime, rounded down to whole microseconds.
    ///
    /// The runner attempts renewal every third of this duration, allowing one
    /// such period per renewal. The local deadline is measured from the start
    /// of the claim or last confirmed renewal, not from its response.
    pub lease: Duration,
    /// Fallback polling and recovery interval even when wakeups are available.
    pub poll_interval: Duration,
}

impl TaskRunnerOptions {
    /// Sets one concurrent handler, a one-minute lease, and a 30-second poll interval.
    #[must_use]
    pub fn new(queue: impl Into<String>, owner: impl Into<String>) -> Self {
        Self {
            queue: queue.into(),
            owner: owner.into(),
            concurrency: NonZeroU32::MIN,
            lease: Duration::from_secs(60),
            poll_interval: Duration::from_secs(30),
        }
    }
}

/// Runs bounded concurrent handlers using durable claims and best-effort wakeups.
#[derive(Debug)]
pub struct TaskRunner {
    queue: PgTaskQueue,
    options: TaskRunnerOptions,
}

impl TaskRunner {
    /// Configures a runner without claiming tasks or starting background work.
    ///
    /// # Errors
    ///
    /// Returns [`TaskError::ReservedQueue`] for the source service queue, or an
    /// error if the lease or polling interval is invalid or concurrency exceeds
    /// the runtime's semaphore capacity.
    pub fn new(queue: PgTaskQueue, mut options: TaskRunnerOptions) -> Result<Self, TaskError> {
        require_generic_queue(&options.queue)?;
        options.lease = Duration::from_micros(lease_micros(options.lease)?.cast_unsigned());
        if options.poll_interval.is_zero() {
            return Err(TaskError::InvalidPollInterval);
        }
        if options.concurrency.get() as usize > Semaphore::MAX_PERMITS {
            return Err(TaskError::InvalidConcurrency);
        }
        Ok(Self { queue, options })
    }

    /// Claims work until shutdown, then drains already claimed handlers.
    ///
    /// Handlers continue renewing during drain. Database errors and unavailable
    /// notifications do not stop polling. A panicking handler is retried subject
    /// to its attempt budget; panic isolation requires unwinding to be enabled.
    pub async fn run(
        &self,
        wakeups: &impl WakeupBus,
        handler: impl TaskHandler + 'static,
        shutdown: CancellationToken,
    ) {
        let mut subscription = tokio::select! {
            biased;
            () = shutdown.cancelled() => return,
            result = wakeups.subscribe(&[Topic::Tasks]) => match result {
                Ok(subscription) => Some(subscription),
                Err(error) => {
                    tracing::warn!(%error, "task notifications unavailable; polling");
                    None
                }
            },
        };
        let mut poll = time::interval(self.options.poll_interval);
        poll.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let permits = Arc::new(Semaphore::new(self.options.concurrency.get() as usize));
        let handler = Arc::new(handler);
        let mut jobs = JoinSet::new();
        let mut should_claim = false;

        while !shutdown.is_cancelled() {
            let available = permits.available_permits() as u32;
            if should_claim && available > 0 {
                // Do not cancel an in-flight claim on shutdown: it may have committed.
                let sent = Instant::now();
                let claims = self
                    .queue
                    .claim(
                        &self.options.queue,
                        available,
                        self.options.lease,
                        &self.options.owner,
                    )
                    .await;
                match claims {
                    Ok(claims) => {
                        should_claim = claims.len() == available as usize;
                        for claim in claims {
                            let permit = permits
                                .clone()
                                .try_acquire_owned()
                                .expect("only this runner consumes permits reserved for the batch");
                            let handler = handler.clone();
                            let queue = self.queue.clone();
                            let lease = self.options.lease;
                            jobs.spawn(async move {
                                let _permit = permit;
                                process(&queue, handler.as_ref(), claim, sent, lease).await;
                            });
                        }
                    }
                    Err(error) => {
                        tracing::warn!(%error, queue = %self.options.queue, "could not claim tasks");
                        should_claim = false;
                    }
                }
            }

            tokio::select! {
                biased;
                () = shutdown.cancelled() => break,
                _ = poll.tick() => {
                    if let Err(error) = self.queue.requeue_expired(REAP_BATCH).await {
                        tracing::warn!(%error, "could not recover expired tasks");
                    }
                    should_claim = true;
                }
                result = jobs.join_next(), if !jobs.is_empty() => {
                    report_worker_exit(result);
                    should_claim = true;
                }
                wakeup = next_wakeup(&mut subscription) => match wakeup {
                    Some(Wakeup::Hint { topic: Topic::Tasks, hint })
                        if hint == self.options.queue => should_claim = true,
                    Some(Wakeup::Resync) => should_claim = true,
                    Some(_) => {}
                    None => subscription = None,
                }
            }
        }

        while let Some(result) = jobs.join_next().await {
            report_worker_exit(Some(result));
        }
    }
}

async fn next_wakeup(subscription: &mut Option<impl Subscription>) -> Option<Wakeup> {
    match subscription {
        Some(subscription) => subscription.recv().await,
        None => pending().await,
    }
}

fn report_worker_exit(result: Option<Result<(), JoinError>>) {
    if let Some(Err(error)) = result {
        tracing::error!(%error, "task worker exited without settling its claim");
    }
}

async fn process(
    queue: &PgTaskQueue,
    handler: &impl TaskHandler,
    claim: Claim<Task>,
    claim_sent: Instant,
    lease: Duration,
) {
    // PostgreSQL starts the lease no earlier than when we send the operation.
    let Some(mut deadline) = claim_sent.checked_add(lease) else {
        tracing::warn!(task_id = claim.id, "task lease deadline is out of range");
        return;
    };
    let every = lease / 3;

    let outcome = {
        // Invoke the handler inside the unwind boundary, including synchronous panics
        // constructing the future. No queue transaction is held across handler code.
        let work = AssertUnwindSafe(async { handler.handle(&claim).await }).catch_unwind();
        let expires = time::sleep_until(deadline);
        let tick = time::sleep_until(claim_sent + every);
        let renewal = Fuse::terminated();
        let renew = |sent: Instant, until| {
            let claim = &claim;
            async move {
                let result = time::timeout_at(until, queue.renew(claim, lease)).await;
                (sent, result)
            }
        };
        tokio::pin!(work, expires, tick, renewal);
        loop {
            let idle = renewal.is_terminated();
            tokio::select! {
                biased;
                result = poll_fn(|cx| {
                    // Sleep rounds to the runtime's timer resolution, so check the
                    // exact deadline before each poll of the handler.
                    if expires.as_mut().poll(cx).is_ready() || Instant::now() >= deadline {
                        Poll::Ready(None)
                    } else {
                        work.as_mut().poll(cx).map(Some)
                    }
                }) => break result,
                response = &mut renewal, if !idle => {
                    let (sent, result): (Instant, _) = response;
                    // A handler poll can itself run past the deadline. Do not
                    // revive the attempt even if a renewal response is now ready.
                    if Instant::now() >= deadline {
                        break None;
                    }
                    match result {
                        Ok(Ok(_)) => {
                            let Some(extended) = sent.checked_add(lease) else {
                                tracing::warn!(task_id = claim.id, "task lease deadline is out of range");
                                return;
                            };
                            deadline = extended;
                            expires.as_mut().reset(deadline);
                        }
                        Ok(Err(TaskError::LeaseLost(error))) => {
                            tracing::warn!(%error, task_id = claim.id, "stopping handler after lease loss");
                            return;
                        }
                        Ok(Err(error)) => {
                            tracing::warn!(%error, task_id = claim.id, "task lease renewal failed");
                        }
                        Err(error) => {
                            tracing::warn!(%error, task_id = claim.id, "task lease renewal timed out");
                        }
                    }
                }
                () = &mut tick, if idle => {
                    let sent = Instant::now();
                    if sent >= deadline {
                        break None;
                    }
                    let next = sent.checked_add(every).unwrap_or(deadline);
                    tick.as_mut().reset(next);
                    renewal.as_mut().set(renew(sent, next).fuse());
                }
            }
        }
        // Drop any in-flight renewal before settlement needs a pool connection.
    };
    let Some(outcome) = outcome else {
        tracing::warn!(
            task_id = claim.id,
            "stopping handler at the local lease deadline"
        );
        return;
    };

    let result = match outcome {
        Ok(Ok(())) => queue.complete(&claim).await,
        Ok(Err(failure)) => queue.fail(&claim, &failure).await,
        Err(_) => {
            tracing::error!(task_id = claim.id, kind = %claim.item.kind, "task handler panicked");
            let failure = TaskFailure::Retry("task handler panicked".to_owned());
            queue.fail(&claim, &failure).await
        }
    };
    if let Err(error) = result {
        tracing::warn!(%error, task_id = claim.id, "could not settle task attempt");
    }
}
