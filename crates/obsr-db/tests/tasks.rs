#![cfg(feature = "testing")]

use std::collections::HashSet;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use obsr_db::dispatch::DispatchQueue;
use obsr_db::lease::Claim;
use obsr_db::tasks::{
    NewTask, PgTaskQueue, Task, TaskError, TaskFailure, TaskHandler, TaskRunner, TaskRunnerOptions,
    enqueue,
};
use obsr_db::testing::TestDb;
use obsr_db::wakeup::{PgWakeupBus, Subscription, Topic, Wakeup, WakeupBus};
use serde_json::{Value, json};
use sqlx::{Postgres, Transaction};
use tokio::sync::{Barrier, Notify};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{self, Instant, timeout, timeout_at};
use tokio_util::sync::CancellationToken;

const LEASE: Duration = Duration::from_secs(15);
const WAIT: Duration = Duration::from_secs(5);
const RUNNER_LEASE: Duration = Duration::from_secs(3);

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_claimers_complete_each_task_once() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let expected: HashSet<i64> = sqlx::query_scalar(
        "INSERT INTO tasks (queue, kind, payload, state)
         SELECT 'batch', 'item', to_jsonb(n), 'pending' FROM generate_series(1, 1000) AS n
         RETURNING id",
    )
    .fetch_all(pool)
    .await
    .expect("seed tasks")
    .into_iter()
    .collect();
    let queue = PgTaskQueue::new(test.db());
    let start = Arc::new(Barrier::new(8));
    let mut workers = JoinSet::new();

    for worker in 0..8 {
        let queue = queue.clone();
        let start = start.clone();
        workers.spawn(async move {
            let owner = format!("worker-{worker}");
            let mut completed = Vec::new();
            start.wait().await;
            loop {
                let claims = DispatchQueue::claim(&queue, "batch", 16, LEASE, &owner)
                    .await
                    .expect("claim a batch");
                if claims.is_empty() {
                    break;
                }
                for claim in claims {
                    assert_eq!(claim.attempt.number(), 1);
                    queue.complete(&claim).await.expect("complete claimed task");
                    completed.push(claim.id);
                }
            }
            completed
        });
    }

    let mut completed = HashSet::new();
    while let Some(worker) = workers.join_next().await {
        for id in worker.expect("claimer task") {
            assert!(completed.insert(id), "task {id} was claimed twice");
        }
    }
    assert_eq!(completed, expected);
    let succeeded: i64 = sqlx::query_scalar("SELECT count(*) FROM tasks WHERE state = 'succeeded'")
        .fetch_one(pool)
        .await
        .expect("count completed tasks");
    assert_eq!(succeeded, 1_000);
    assert!(
        queue
            .claim("batch", 1, LEASE, "probe")
            .await
            .expect("claim")
            .is_empty(),
        "completed tasks cannot be claimed again"
    );
    test.close().await;
}

#[tokio::test]
async fn expiry_fences_and_retries_only_until_the_attempt_limit() {
    let test = TestDb::start().await;
    let queue = PgTaskQueue::new(test.db());
    let mut task = NewTask::new("recovery", "job", &Value::Null);
    task.max_attempts = 2;
    let id = queue.enqueue(&task).await.expect("enqueue");
    let original = claim_one(&queue, "recovery").await;
    assert_eq!(original.id, id);

    let renewed = DispatchQueue::renew(&queue, &original, Duration::from_secs(60))
        .await
        .expect("extend the live lease");
    assert!(renewed > original.lease_expires_at);
    assert_eq!(queue.requeue_expired(1).await.expect("reap live task"), 0);

    expire(&test, id).await;
    assert!(matches!(
        queue.renew(&original, LEASE).await,
        Err(TaskError::LeaseLost(_))
    ));
    assert!(matches!(
        queue.complete(&original).await,
        Err(TaskError::LeaseLost(_))
    ));
    assert!(matches!(
        queue
            .fail(&original, &TaskFailure::Permanent("stale failure".into()))
            .await,
        Err(TaskError::LeaseLost(_))
    ));
    assert_eq!(
        DispatchQueue::requeue_expired(&queue, &(), 1)
            .await
            .expect("reap expired"),
        1
    );
    assert_first_backoff(&test, id).await;

    make_due(&test, id).await;
    let retried = claim_one(&queue, "recovery").await;
    assert_eq!(retried.id, id);
    assert_eq!(retried.attempt.number(), original.attempt.number() + 1);
    assert!(matches!(
        queue.complete(&original).await,
        Err(TaskError::LeaseLost(_))
    ));

    expire(&test, id).await;
    assert_eq!(
        queue
            .requeue_expired(1)
            .await
            .expect("reap exhausted attempts"),
        1
    );
    assert_eq!(
        state(&test, id).await,
        ("failed".into(), Some("lease expired".into()))
    );
    assert!(
        queue
            .claim("recovery", 1, LEASE, "probe")
            .await
            .expect("claim after exhaustion")
            .is_empty()
    );
    test.close().await;
}

#[tokio::test]
async fn source_service_leases_are_shared_but_only_dedicated_operations_settle_them() {
    const SERVICE_QUEUE: &str = "source.service.v1";
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let queue = PgTaskQueue::new(test.db());
    let payload = json!({"run_id": 1});
    let task = NewTask::new(SERVICE_QUEUE, SERVICE_QUEUE, &payload);
    assert!(matches!(
        TaskRunner::new(
            queue.clone(),
            TaskRunnerOptions::new(SERVICE_QUEUE, "worker")
        ),
        Err(TaskError::ReservedQueue)
    ));
    assert!(matches!(
        queue.enqueue(&task).await,
        Err(TaskError::ReservedQueue)
    ));
    let mut tx = pool.begin().await.expect("begin caller transaction");
    assert!(matches!(
        enqueue(&mut tx, &task).await,
        Err(TaskError::ReservedQueue)
    ));
    tx.commit().await.expect("commit caller transaction");

    // Seed the isolated task fixture; source service tests exercise domain enqueue and settlement.
    let service_id: i64 = sqlx::query_scalar(
        "INSERT INTO tasks (queue, kind, payload, state, max_attempts)
         VALUES ($1, $1, $2, 'pending', 3) RETURNING id",
    )
    .bind(SERVICE_QUEUE)
    .bind(&payload)
    .fetch_one(pool)
    .await
    .expect("seed service task");
    let mut service = claim_one(&queue, SERVICE_QUEUE).await;
    assert_eq!(service.id, service_id, "generic enqueue did not add a task");
    let renewed = queue
        .renew(&service, Duration::from_secs(60))
        .await
        .expect("renew source service lease");
    assert!(renewed > service.lease_expires_at);
    let retry = TaskFailure::Retry("transient".into());
    assert!(matches!(
        queue.complete(&service).await,
        Err(TaskError::ReservedQueue)
    ));
    assert!(matches!(
        queue.fail(&service, &retry).await,
        Err(TaskError::ReservedQueue)
    ));

    // A caller changing the in-memory queue must not bypass the database fence.
    service.item.queue = "generic".into();
    assert!(matches!(
        queue.complete(&service).await,
        Err(TaskError::LeaseLost(_))
    ));
    assert!(matches!(
        queue.fail(&service, &retry).await,
        Err(TaskError::LeaseLost(_))
    ));

    let generic_id = queue
        .enqueue(&NewTask::new("generic", "job", &Value::Null))
        .await
        .expect("enqueue generic task");
    assert_eq!(claim_one(&queue, "generic").await.id, generic_id);
    sqlx::query(
        "UPDATE tasks
         SET lease_expires_at = now() - CASE WHEN id = $1 THEN interval '2 seconds'
                                             ELSE interval '1 second' END
         WHERE id IN ($1, $2)",
    )
    .bind(service_id)
    .bind(generic_id)
    .execute(pool)
    .await
    .expect("expire service lease before generic lease");
    assert_eq!(
        queue.requeue_expired(1).await.expect("reap generic task"),
        1
    );
    assert_first_backoff(&test, generic_id).await;
    assert_eq!(state(&test, service_id).await, ("running".into(), None));
    assert_eq!(
        queue.requeue_expired(1).await.expect("skip service task"),
        0
    );

    sqlx::query(
        "UPDATE tasks SET state = 'succeeded', lease_owner = NULL, lease_expires_at = NULL,
                          finished_at = now() - interval '8 days' WHERE id = $1",
    )
    .bind(service_id)
    .execute(pool)
    .await
    .expect("simulate an old terminal service task");
    assert_eq!(queue.purge().await.expect("purge terminal service task"), 1);
    assert_eq!(state(&test, generic_id).await.0, "pending");
    test.close().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn unique_pending_work_survives_concurrent_enqueue_and_supersedes_expired_attempts() {
    let test = TestDb::start().await;
    let queue = PgTaskQueue::new(test.db());
    let start = Arc::new(Barrier::new(8));
    let mut producers = JoinSet::new();
    for _ in 0..8 {
        let queue = queue.clone();
        let start = start.clone();
        producers.spawn(async move {
            let payload = json!({"revision": 1});
            let mut task = NewTask::new("unique", "job", &payload);
            task.unique_key = Some("one");
            start.wait().await;
            queue.enqueue(&task).await.expect("concurrent enqueue")
        });
    }
    let id = producers
        .join_next()
        .await
        .expect("producer")
        .expect("joined");
    while let Some(producer) = producers.join_next().await {
        assert_eq!(
            producer.expect("joined"),
            id,
            "deduplication must return the existing ID"
        );
    }

    let original = claim_one(&queue, "unique").await;
    assert_eq!(original.id, id);
    assert_eq!(original.item.payload, json!({"revision": 1}));
    expire(&test, id).await;
    let next_payload = json!({"revision": 2});
    let mut task = NewTask::new("unique", "job", &next_payload);
    task.unique_key = Some("one");
    let mut producer = test.db().pool().begin().await.expect("begin producer");
    let next = enqueue(&mut producer, &task)
        .await
        .expect("enqueue replacement");
    assert_ne!(next, id);

    // While the enqueue transaction owns the pending key, the reaper must not
    // race the insertion or wait on the producer.
    let reaped = timeout(WAIT, queue.requeue_expired(1))
        .await
        .expect("reaper must not wait for the producer")
        .expect("reaper must not violate pending uniqueness");
    assert_eq!(reaped, 0);
    producer.commit().await.expect("commit replacement");
    assert_eq!(queue.requeue_expired(1).await.expect("reap superseded"), 1);
    assert_eq!(
        state(&test, id).await,
        ("cancelled".into(), Some("superseded".into()))
    );

    let replacement = claim_one(&queue, "unique").await;
    assert_eq!(replacement.id, next);
    assert_eq!(replacement.item.payload, next_payload);
    let later = queue
        .enqueue(&task)
        .await
        .expect("enqueue while replacement runs");
    assert_ne!(later, next);
    queue
        .fail(&replacement, &TaskFailure::Retry("transient".into()))
        .await
        .expect("settle superseded retry");
    assert_eq!(
        state(&test, next).await,
        ("cancelled".into(), Some("superseded".into()))
    );
    assert_eq!(claim_one(&queue, "unique").await.id, later);
    test.close().await;
}

#[tokio::test]
async fn respects_schedule_priority_retry_and_terminal_retention() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let queue = PgTaskQueue::new(test.db());
    let mut task = NewTask::new("schedule", "job", &Value::Null);
    let mut rolled_back = pool.begin().await.expect("begin transactional enqueue");
    enqueue(&mut rolled_back, &task)
        .await
        .expect("enqueue in caller transaction");
    rolled_back
        .rollback()
        .await
        .expect("roll back caller transaction");

    let low = queue.enqueue(&task).await.expect("enqueue lower priority");
    task.priority = 10;
    let high = queue.enqueue(&task).await.expect("enqueue higher priority");
    task.priority = 100;
    task.run_at = Some(
        sqlx::query_scalar("SELECT now() + interval '1 day'")
            .fetch_one(pool)
            .await
            .expect("read database clock"),
    );
    let delayed = queue.enqueue(&task).await.expect("enqueue delayed task");
    let claimed = queue
        .claim("schedule", 3, LEASE, "worker")
        .await
        .expect("claim due tasks");
    assert_eq!(
        claimed.iter().map(|claim| claim.id).collect::<Vec<_>>(),
        [high, low]
    );

    queue
        .complete(&claimed[0])
        .await
        .expect("complete high priority");
    queue
        .fail(&claimed[1], &TaskFailure::Retry("temporary".into()))
        .await
        .expect("retry low priority");
    assert_first_backoff(&test, low).await;
    make_due(&test, delayed).await;
    let delayed_claim = claim_one(&queue, "schedule").await;
    assert_eq!(delayed_claim.id, delayed);
    queue
        .fail(&delayed_claim, &TaskFailure::Permanent("invalid".into()))
        .await
        .expect("fail permanently");
    assert_eq!(
        state(&test, delayed).await,
        ("failed".into(), Some("invalid".into()))
    );

    sqlx::query("UPDATE tasks SET finished_at = now() - interval '8 days' WHERE id IN ($1, $2)")
        .bind(high)
        .bind(delayed)
        .execute(pool)
        .await
        .expect("age terminal tasks by eight days");
    assert_eq!(queue.purge().await.expect("purge succeeded"), 1);
    assert_eq!(state(&test, delayed).await.0, "failed");
    sqlx::query("UPDATE tasks SET finished_at = now() - interval '31 days' WHERE id = $1")
        .bind(delayed)
        .execute(pool)
        .await
        .expect("age failed task past retention");
    assert_eq!(queue.purge().await.expect("purge failed"), 1);
    assert_eq!(state(&test, low).await.0, "pending");
    test.close().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn runner_wakes_renews_recovers_from_panic_and_drains() {
    let test = TestDb::start().await;
    let queue = PgTaskQueue::new(test.db());
    let wakeups = PgWakeupBus::connect(test.db())
        .await
        .expect("listen for task wakeups");
    let slow = queue
        .enqueue(&NewTask::new("runner", "slow", &Value::Null))
        .await
        .expect("enqueue slow task");
    let mut options = TaskRunnerOptions::new("runner", "worker");
    options.concurrency = NonZeroU32::new(2).expect("two workers");
    options.lease = Duration::from_secs(2);
    // Keep the default 30-second poll so the second task must be picked up by its wakeup.
    let runner = TaskRunner::new(queue.clone(), options).expect("construct runner");
    let shutdown = CancellationToken::new();
    let handler = RunnerHandler::default();
    let run = tokio::spawn({
        let shutdown = shutdown.clone();
        let handler = handler.clone();
        async move { runner.run(&wakeups, handler, shutdown).await }
    });

    timeout(WAIT, handler.started.notified())
        .await
        .expect("runner started slow work");
    let original_expiry = lease_expiry(&test, slow).await;
    let crash = queue
        .enqueue(&NewTask::new("runner", "panic", &Value::Null))
        .await
        .expect("enqueue panic task");
    timeout(WAIT, async {
        loop {
            let (state, error) = state(&test, crash).await;
            if state == "pending" && error.as_deref() == Some("task handler panicked") {
                break;
            }
            time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("runner woke and scheduled a retry after the panic");
    timeout(WAIT, async {
        while lease_expiry(&test, slow).await <= original_expiry {
            time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("runner renewed the slow attempt without handler cooperation");

    shutdown.cancel();
    let unclaimed = queue
        .enqueue(&NewTask::new("runner", "unclaimed", &Value::Null))
        .await
        .expect("enqueue during drain");
    handler.release.notify_one();
    timeout(WAIT, run)
        .await
        .expect("runner drained")
        .expect("runner joined");
    assert_eq!(state(&test, slow).await.0, "succeeded");
    assert_eq!(state(&test, unclaimed).await.0, "pending");
    test.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runner_recovers_from_a_transient_renewal_error() {
    let test = TestDb::start().await;
    let attempt = RunningTask::start(&test, RUNNER_LEASE).await;
    let (lock, locker_pid, original_expiry) = lock_task(&test, attempt.id).await;
    let renewer_pid = blocked_renewal(&test, locker_pid).await;
    let terminated: bool = timeout(
        WAIT,
        sqlx::query_scalar("SELECT pg_terminate_backend($1, 2000)")
            .bind(renewer_pid)
            .fetch_one(test.db().pool()),
    )
    .await
    .expect("terminate the blocked backend in time")
    .expect("terminate the blocked renewal backend");
    assert!(
        terminated,
        "the blocked renewal backend should be terminated"
    );
    lock.rollback().await.expect("unlock the running task");

    timeout(WAIT, async {
        while lease_expiry(&test, attempt.id).await <= original_expiry {
            time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("runner retried renewal before the lease expired");

    let id = attempt.id;
    attempt.handler.release.notify_one();
    attempt.drain().await;
    let settled: (String, i32) = sqlx::query_as("SELECT state, attempt FROM tasks WHERE id = $1")
        .bind(id)
        .fetch_one(test.db().pool())
        .await
        .expect("read the settled attempt");
    assert_eq!(settled, ("succeeded".into(), 1));
    test.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runner_drops_the_handler_when_renewal_reports_lease_loss() {
    let test = TestDb::start().await;
    // Make the observation window shorter than the local lease so a runner that
    // retries LeaseLost instead of stopping cannot pass at its local deadline.
    let attempt = RunningTask::start(&test, Duration::from_secs(6)).await;
    attempt.shutdown.cancel();
    expire(&test, attempt.id).await;
    timeout_at(
        attempt.spawned_at + WAIT,
        attempt.handler.dropped.notified(),
    )
    .await
    .expect("runner dropped the handler on lease loss");
    let id = attempt.id;
    attempt.drain().await;
    let (status, error) = state(&test, id).await;
    // A recovery poll already in flight on shutdown may requeue the expired row.
    assert!(
        matches!(
            (status.as_str(), error.as_deref()),
            ("running", None) | ("pending", Some("lease expired"))
        ),
        "the lost handler must not settle the attempt: {status} {error:?}",
    );
    test.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runner_drops_the_handler_at_the_local_deadline_with_renewals_blocked() {
    let test = TestDb::start().await;
    let attempt = RunningTask::start(&test, RUNNER_LEASE).await;
    let (lock, locker_pid, _) = lock_task(&test, attempt.id).await;
    blocked_renewal(&test, locker_pid).await;

    timeout_at(
        attempt.spawned_at + WAIT,
        attempt.handler.dropped.notified(),
    )
    .await
    .expect("runner dropped the handler while the task row was still locked");
    assert!(
        attempt.spawned_at.elapsed() >= RUNNER_LEASE,
        "a renewal timeout must not stop the handler before its lease deadline",
    );
    let id = attempt.id;
    attempt.drain().await;
    lock.rollback().await.expect("unlock the expired task");
    let stored: (String, i32) = sqlx::query_as("SELECT state, attempt FROM tasks WHERE id = $1")
        .bind(id)
        .fetch_one(test.db().pool())
        .await
        .expect("read the expired attempt");
    assert_eq!(stored, ("running".into(), 1));
    test.close().await;
}

#[tokio::test]
async fn runner_polls_for_work_that_becomes_ready_without_a_hint() {
    let test = TestDb::start().await;
    let queue = PgTaskQueue::new(test.db());
    let mut task = NewTask::new("poll", "slow", &Value::Null);
    task.run_at = Some(
        sqlx::query_scalar("SELECT now() + interval '1 day'")
            .fetch_one(test.db().pool())
            .await
            .expect("read database clock"),
    );
    let id = queue.enqueue(&task).await.expect("enqueue delayed task");
    let idle = Arc::new(Notify::new());
    let wakeups = ObservedBus {
        inner: PgWakeupBus::connect(test.db())
            .await
            .expect("listen for task wakeups"),
        idle: idle.clone(),
    };
    let mut options = TaskRunnerOptions::new("poll", "worker");
    options.poll_interval = Duration::from_millis(40);
    let runner = TaskRunner::new(queue, options).expect("construct runner");
    let shutdown = CancellationToken::new();
    let handler = RunnerHandler::default();
    let run = tokio::spawn({
        let shutdown = shutdown.clone();
        let handler = handler.clone();
        async move { runner.run(&wakeups, handler, shutdown).await }
    });
    timeout(WAIT, idle.notified())
        .await
        .expect("runner began waiting for work");
    assert_eq!(state(&test, id).await.0, "pending");
    make_due(&test, id).await;
    timeout(WAIT, handler.started.notified())
        .await
        .expect("poll found due task");
    shutdown.cancel();
    handler.release.notify_one();
    timeout(WAIT, run)
        .await
        .expect("runner drained")
        .expect("runner joined");
    assert_eq!(state(&test, id).await.0, "succeeded");
    test.close().await;
}

struct ObservedBus {
    inner: PgWakeupBus,
    idle: Arc<Notify>,
}

struct ObservedSubscription<S> {
    inner: S,
    idle: Arc<Notify>,
}

impl WakeupBus for ObservedBus {
    type Subscription = ObservedSubscription<<PgWakeupBus as WakeupBus>::Subscription>;

    async fn notify(
        &self,
        connection: &mut sqlx::PgConnection,
        topic: Topic,
        hint: &str,
    ) -> Result<(), sqlx::Error> {
        self.inner.notify(connection, topic, hint).await
    }

    async fn subscribe(&self, topics: &[Topic]) -> Result<Self::Subscription, sqlx::Error> {
        Ok(ObservedSubscription {
            inner: self.inner.subscribe(topics).await?,
            idle: self.idle.clone(),
        })
    }
}

impl<S: Subscription> Subscription for ObservedSubscription<S> {
    async fn recv(&mut self) -> Option<Wakeup> {
        self.idle.notify_one();
        self.inner.recv().await
    }
}

#[derive(Default, Clone)]
struct RunnerHandler {
    started: Arc<Notify>,
    release: Arc<Notify>,
    dropped: Arc<Notify>,
}

impl TaskHandler for RunnerHandler {
    async fn handle(&self, claim: &Claim<Task>) -> Result<(), TaskFailure> {
        match claim.item.kind.as_str() {
            "slow" => {
                let _dropped = NotifyOnDrop(&self.dropped);
                self.started.notify_one();
                self.release.notified().await;
                Ok(())
            }
            "panic" => panic!("intentional task handler panic"),
            other => panic!("unexpected task {other}"),
        }
    }
}

struct NotifyOnDrop<'a>(&'a Notify);

impl Drop for NotifyOnDrop<'_> {
    fn drop(&mut self) {
        self.0.notify_one();
    }
}

struct RunningTask {
    id: i64,
    handler: RunnerHandler,
    shutdown: CancellationToken,
    run: JoinHandle<()>,
    spawned_at: Instant,
}

impl RunningTask {
    async fn start(test: &TestDb, lease: Duration) -> Self {
        let queue = PgTaskQueue::new(test.db());
        let wakeups = PgWakeupBus::connect(test.db())
            .await
            .expect("listen for task wakeups");
        let id = queue
            .enqueue(&NewTask::new("runner", "slow", &Value::Null))
            .await
            .expect("enqueue slow task");
        let mut options = TaskRunnerOptions::new("runner", "worker");
        options.lease = lease;
        let runner = TaskRunner::new(queue, options).expect("construct runner");
        let shutdown = CancellationToken::new();
        let handler = RunnerHandler::default();
        let spawned_at = Instant::now();
        let run = tokio::spawn({
            let shutdown = shutdown.clone();
            let handler = handler.clone();
            async move { runner.run(&wakeups, handler, shutdown).await }
        });
        timeout_at(spawned_at + WAIT, handler.started.notified())
            .await
            .expect("runner started slow work");
        Self {
            id,
            handler,
            shutdown,
            run,
            spawned_at,
        }
    }

    async fn drain(self) {
        self.shutdown.cancel();
        timeout(WAIT, self.run)
            .await
            .expect("runner drained")
            .expect("runner joined");
    }
}

async fn lock_task(
    test: &TestDb,
    id: i64,
) -> (Transaction<'static, Postgres>, i32, ::time::OffsetDateTime) {
    timeout(WAIT, async {
        let mut lock = test.db().pool().begin().await.expect("begin task row lock");
        let (pid, expiry) = sqlx::query_as(
            "SELECT pg_backend_pid(), lease_expires_at FROM tasks WHERE id = $1 FOR UPDATE",
        )
        .bind(id)
        .fetch_one(&mut *lock)
        .await
        .expect("lock task row and read its lease");
        (lock, pid, expiry)
    })
    .await
    .expect("acquire the task row lock in time")
}

async fn blocked_renewal(test: &TestDb, locker_pid: i32) -> i32 {
    timeout(WAIT, async {
        loop {
            let waiting = sqlx::query_scalar(
                "SELECT pid FROM pg_stat_activity
                 WHERE datname = current_database() AND wait_event_type = 'Lock'
                     AND $1 = ANY(pg_blocking_pids(pid))",
            )
            .bind(locker_pid)
            .fetch_optional(test.db().pool())
            .await
            .expect("inspect the waiting renewal");
            if let Some(pid) = waiting {
                return pid;
            }
            time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("renewal waited for the task row lock")
}

async fn claim_one(queue: &PgTaskQueue, name: &str) -> Claim<Task> {
    queue
        .claim(name, 1, LEASE, "worker")
        .await
        .expect("claim task")
        .pop()
        .expect("one task ready")
}

async fn state(test: &TestDb, id: i64) -> (String, Option<String>) {
    sqlx::query_as("SELECT state, last_error FROM tasks WHERE id = $1")
        .bind(id)
        .fetch_one(test.db().pool())
        .await
        .expect("read task state")
}

async fn lease_expiry(test: &TestDb, id: i64) -> ::time::OffsetDateTime {
    sqlx::query_scalar("SELECT lease_expires_at FROM tasks WHERE id = $1")
        .bind(id)
        .fetch_one(test.db().pool())
        .await
        .expect("read running task lease")
}

async fn expire(test: &TestDb, id: i64) {
    sqlx::query("UPDATE tasks SET lease_expires_at = now() - interval '1 second' WHERE id = $1")
        .bind(id)
        .execute(test.db().pool())
        .await
        .expect("simulate expired lease");
}

async fn make_due(test: &TestDb, id: i64) {
    sqlx::query("UPDATE tasks SET run_at = now() WHERE id = $1")
        .bind(id)
        .execute(test.db().pool())
        .await
        .expect("make delayed task ready without sleeping");
}

async fn assert_first_backoff(test: &TestDb, id: i64) {
    let backed_off: bool = sqlx::query_scalar(
        "SELECT state = 'pending'
         AND run_at - updated_at BETWEEN interval '2.5 seconds' AND interval '5 seconds'
         FROM tasks WHERE id = $1",
    )
    .bind(id)
    .fetch_one(test.db().pool())
    .await
    .expect("read backed-off task");
    assert!(backed_off, "task {id} must wait for jittered first backoff");
}
