use std::future::{Future, pending};
use std::num::NonZeroU32;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::time::Duration;

use futures_util::FutureExt;
use tokio::sync::Semaphore;
use tokio::task::{JoinError, JoinSet};
use tokio::time::{self, Instant, MissedTickBehavior};
use tokio_util::sync::CancellationToken;

use crate::lease::Claim;
use crate::wakeup::{Subscription, Topic, Wakeup, WakeupBus};

use super::queue::{PgTaskQueue, Task, TaskError, TaskFailure, lease_micros};

const REAP_BATCH: u32 = 1_000;

/// Asynchronously processes one leased task attempt.
pub trait TaskHandler: Send + Sync {
    /// Processes the task, which may be delivered again after a crash or retry.
    ///
    /// The runner drops this future if it cannot renew the lease. Use
    /// cancellation-safe operations and fence or make externally visible side
    /// effects idempotent; dropping a future does not undo them.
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
    /// Initial lease lifetime; the runner renews every third of this duration.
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
    /// Returns an error if the lease or polling interval is invalid or concurrency
    /// exceeds the runtime's semaphore capacity.
    pub fn new(queue: PgTaskQueue, options: TaskRunnerOptions) -> Result<Self, TaskError> {
        lease_micros(options.lease)?;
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
                                process(&queue, handler.as_ref(), claim, lease).await;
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
    lease: Duration,
) {
    let every = lease / 3;
    let mut renew = time::interval_at(Instant::now() + every, every);
    renew.set_missed_tick_behavior(MissedTickBehavior::Skip);

    let outcome = {
        // Invoke the handler inside the unwind boundary, including synchronous panics
        // constructing the future. No queue transaction is held across handler code.
        let work = AssertUnwindSafe(async { handler.handle(&claim).await }).catch_unwind();
        tokio::pin!(work);
        loop {
            tokio::select! {
                result = &mut work => break result,
                _ = renew.tick() => {
                    if let Err(error) = queue.renew(&claim, lease).await {
                        tracing::warn!(%error, task_id = claim.id, "stopping handler after lease renewal failed");
                        return;
                    }
                }
            }
        }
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
