use std::sync::Arc;

use obsr_db::build::BuildError;
use obsr_db::build::jobs::{
    BuildJobRepository, CancelMode, CommitStatus, FailureStage, JobLease, MatchCursor,
    PgBuildJobQueue, PgBuildJobs,
};
use obsr_db::build::workers::PgWorkers;
use obsr_db::dispatch::DispatchQueue;
use obsr_db::pool::{Db, DbOptions};
use obsr_db::testing::{expire_build_job_badhost, expire_build_job_lease};
use obsr_db::wakeup::{PgWakeupBus, Topic, WakeupBus};
use obsr_model::types::{BuildOutcome, JobId};
use tokio::sync::Barrier;
use tokio::task::JoinSet;

use super::{DEADLINE, Fixture, LEASE, expect_hint, selector};

#[tokio::test]
async fn clear_and_restart_do_not_fence_existing_leases_or_reapply_late_badhosts() {
    let fixture = Fixture::start().await;
    let pool = fixture.test.db().pool();
    let id = fixture.schedule("generation-fencing", false).await;
    let worker = "generation-worker";
    sqlx::query(
        "INSERT INTO workers (worker_id, auth_subject, pool, host_arch, build_arches, sandbox,
                              host_labels, worker_version, protocol_revision, slots, incarnation)
         VALUES ($1, $1, 'pool', 'x86_64', ARRAY['x86_64'], 'kvm', '{}', 'test', 2, 1, 'first')",
    )
    .bind(worker)
    .execute(pool)
    .await
    .expect("register a worker with an explicit incarnation");
    let mut first_process = selector("first-session");
    first_process.worker_incarnation = Some("first".into());
    let first = fixture
        .queue
        .claim(&first_process, 1, LEASE, worker)
        .await
        .expect("assign the registered worker")
        .pop()
        .expect("first attempt")
        .item
        .lease;

    let mut tx = fixture.begin().await;
    assert_eq!(
        PgWorkers
            .clear_badhost(&mut tx, worker)
            .await
            .expect("clear the registered worker"),
        Some(1),
    );
    tx.commit().await.expect("durably clear badhost");
    assert_eq!(
        fixture
            .commit(first, &BuildOutcome::BadHost, &[])
            .await
            .expect("settle the old lease"),
        CommitStatus::Accepted,
    );
    let second = fixture
        .queue
        .claim(&first_process, 1, LEASE, worker)
        .await
        .expect("claim after accepting the old generation's result")
        .pop()
        .expect("late result did not reapply the cleared penalty")
        .item
        .lease;
    assert_eq!(second.job.id, id);
    assert_eq!(
        fixture
            .commit(second, &BuildOutcome::BadHost, &[])
            .await
            .expect("settle the new lease"),
        CommitStatus::Accepted,
    );

    let mut tx = fixture.begin().await;
    PgWorkers
        .register_incarnation(&mut tx, worker, Some("first"))
        .await
        .expect("reconnect the same process");
    tx.commit().await.expect("commit same-process registration");
    assert!(
        fixture
            .queue
            .claim(&first_process, 1, LEASE, worker)
            .await
            .expect("same process retains the penalty")
            .is_empty()
    );
    let fresh = fixture.schedule("racing-registration", false).await;
    let mut tx = fixture.begin().await;
    sqlx::query("SELECT worker_id FROM workers WHERE worker_id = $1 FOR NO KEY UPDATE")
        .bind(worker)
        .fetch_one(&mut *tx)
        .await
        .expect("hold the registration lock");
    let (scanned, scanned_rx) = tokio::sync::oneshot::channel();
    let racing = tokio::spawn({
        let queue = fixture.queue.clone();
        let old_process = first_process.clone();
        async move {
            let mut scanned = Some(scanned);
            queue
                .claim_matching(
                    &old_process,
                    1,
                    LEASE,
                    worker,
                    &mut MatchCursor::default(),
                    |candidate| {
                        if candidate.id != fresh {
                            return false;
                        }
                        if let Some(scanned) = scanned.take() {
                            let _ = scanned.send(());
                        }
                        true
                    },
                )
                .await
        }
    });
    tokio::time::timeout(DEADLINE, scanned_rx)
        .await
        .expect("candidate scan does not wait on the registration lock")
        .expect("old process found a candidate");
    PgWorkers
        .register_incarnation(&mut tx, worker, Some("second"))
        .await
        .expect("register a replacement process");
    tx.commit().await.expect("commit replacement process");
    assert!(matches!(
        tokio::time::timeout(DEADLINE, racing)
            .await
            .expect("racing claim observes the committed registration")
            .expect("join the racing claim"),
        Err(BuildError::Fenced),
    ));
    assert!(matches!(
        fixture.queue.claim(&first_process, 1, LEASE, worker).await,
        Err(BuildError::Fenced),
    ));
    let mut second_process = selector("second-session");
    second_process.worker_incarnation = Some("second".into());
    let third = fixture
        .queue
        .claim_matching(
            &second_process,
            1,
            LEASE,
            worker,
            &mut MatchCursor::default(),
            |candidate| candidate.id == id,
        )
        .await
        .expect("claim as the replacement process")
        .pop()
        .expect("old penalty was cleared");
    assert_eq!(third.item.lease.job.id, id);
    assert_eq!(
        third.item.lease.job.attempt.get(),
        second.job.attempt.get() + 1
    );
    fixture.close().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn claimers_respect_the_attempt_cap_and_the_scheduler_can_fail_exhausted_jobs() {
    let fixture = Fixture::start().await;
    let id = fixture.schedule("one-attempt", false).await;
    set_single_attempt(&fixture, id).await;

    const CLAIMERS: usize = 8;
    let barrier = Arc::new(Barrier::new(CLAIMERS));
    let mut workers = JoinSet::new();
    for worker in 0..CLAIMERS {
        let queue = fixture.queue.clone();
        let barrier = Arc::clone(&barrier);
        workers.spawn(async move {
            let selector = selector(&format!("session-{worker}"));
            let owner = format!("worker-{worker}");
            barrier.wait().await;
            queue
                .claim(&selector, 1, LEASE, &owner)
                .await
                .expect("claim the only attempt")
                .pop()
                .map(|claim| claim.item.lease)
        });
    }
    let mut winner = None;
    while let Some(result) = workers.join_next().await {
        if let Some(lease) = result.expect("join claimer") {
            assert!(winner.replace(lease).is_none(), "more than one claim won");
        }
    }
    let lease = winner.expect("one worker wins the claim");
    assert_eq!(lease.job.id, id);
    assert_eq!(lease.job.attempt.get(), 1);

    let bus = PgWakeupBus::connect(fixture.test.db())
        .await
        .expect("start wakeup listener");
    let mut dispatch = bus
        .subscribe(&[Topic::Dispatch])
        .await
        .expect("subscribe to dispatch");
    release(&fixture, lease).await;
    expect_hint(&mut dispatch, "exhausted:x86_64").await;
    assert_skipped(&fixture.queue, "fresh-worker").await;

    let error = sqlx::query("UPDATE build_jobs SET attempt = attempt + 1 WHERE id = $1")
        .bind(id.get())
        .execute(fixture.test.db().pool())
        .await
        .expect_err("the attempt constraint must reject a raw write over the cap");
    assert_eq!(
        error
            .as_database_error()
            .and_then(|error| error.constraint()),
        Some("build_jobs_attempt_limit_check"),
    );

    fixture.schedule("still-eligible", false).await;
    let mut tx = fixture.begin().await;
    let exhausted = PgBuildJobs
        .exhausted(&mut tx, &fixture.target.arch, 10)
        .await
        .expect("find jobs with no attempts left");
    assert_eq!(exhausted, [lease.job], "eligible jobs must not be listed");
    PgBuildJobs
        .mark_failed(
            &mut tx,
            exhausted[0],
            FailureStage::Scheduling(&fixture.epoch),
            "attempt limit reached",
        )
        .await
        .expect("fail the exhausted job");
    tx.commit().await.expect("commit scheduling failure");
    assert_eq!(fixture.state(id).await, "failed");

    let mut conn = fixture.test.db().pool().acquire().await.expect("read jobs");
    assert!(
        PgBuildJobs
            .exhausted(&mut conn, &fixture.target.arch, 10)
            .await
            .expect("find remaining exhausted jobs")
            .is_empty(),
        "the scheduler must not see the failed job again"
    );
    drop(conn);
    drop(dispatch);
    drop(bus);
    fixture.close().await;
}

#[tokio::test]
async fn badhost_penalties_survive_a_new_dispatcher_and_expire_per_worker() {
    let fixture = Fixture::start().await;
    let id = fixture.schedule("retry-badhost", false).await;
    let first = claim_one_as(&fixture.queue, "worker-a").await;
    assert_eq!(first.job.id, id);
    assert_eq!(
        fixture
            .commit(first, &BuildOutcome::BadHost, &[])
            .await
            .expect("commit worker A's badhost result"),
        CommitStatus::Accepted,
    );
    assert_skipped(&fixture.queue, "worker-a").await;

    let new_db = Db::connect(&DbOptions::new(fixture.test.url()))
        .await
        .expect("connect replacement dispatcher");
    let new_queue = PgBuildJobQueue::new(&new_db);
    assert_skipped(&new_queue, "worker-a").await;
    let second = claim_one_as(&new_queue, "worker-b").await;
    assert_eq!(second.job.id, id);
    assert_eq!(second.job.attempt.get(), first.job.attempt.get() + 1);
    assert_eq!(
        fixture
            .commit(second, &BuildOutcome::BadHost, &[])
            .await
            .expect("commit worker B's badhost result"),
        CommitStatus::Accepted,
    );
    assert_skipped(&new_queue, "worker-a").await;
    assert_skipped(&new_queue, "worker-b").await;

    assert!(
        expire_build_job_badhost(fixture.test.db().pool(), id, "worker-a")
            .await
            .expect("expire worker A's penalty")
    );
    assert_skipped(&new_queue, "worker-b").await;
    let third = new_queue
        .claim_matching(
            &selector("session-a-after-penalty"),
            1,
            LEASE,
            "worker-a",
            &mut MatchCursor::default(),
            |candidate| candidate.id == id,
        )
        .await
        .expect("search for work after worker A's penalty expired")
        .pop()
        .expect("worker A can claim the job again")
        .item
        .lease;
    assert_eq!(third.job.id, id);
    assert_eq!(third.job.attempt.get(), second.job.attempt.get() + 1);
    new_db.pool().close().await;
    fixture.close().await;
}

#[tokio::test]
async fn completing_a_badhost_cancellation_excludes_the_cancelled_worker() {
    let fixture = Fixture::start().await;
    let id = fixture.schedule("cancel-badhost", false).await;
    let first = claim_one_as(&fixture.queue, "worker-a").await;

    let mut tx = fixture.begin().await;
    PgBuildJobs
        .cancel(&mut tx, &fixture.epoch, first.job, CancelMode::BadHost)
        .await
        .expect("request badhost cancellation");
    tx.commit().await.expect("commit cancellation");
    assert_eq!(
        fixture
            .commit(first, &BuildOutcome::BadHost, &[])
            .await
            .expect("complete badhost cancellation"),
        CommitStatus::Accepted,
    );
    assert_skipped(&fixture.queue, "worker-a").await;
    let second = claim_one_as(&fixture.queue, "worker-b").await;
    assert_eq!(second.job.id, id);
    assert_eq!(second.job.attempt.get(), first.job.attempt.get() + 1);
    fixture.close().await;
}

#[tokio::test]
async fn a_worker_cannot_reclaim_a_job_while_its_badhost_result_commits() {
    let fixture = Fixture::start().await;
    let id = fixture.schedule("racing-badhost", false).await;
    let first = claim_one_as(&fixture.queue, "worker-a").await;
    let mut tx = fixture.begin().await;
    assert_eq!(
        PgBuildJobs
            .commit_result(&mut tx, first, &BuildOutcome::BadHost, &[])
            .await
            .expect("stage badhost result"),
        CommitStatus::Accepted,
    );

    // Check both sides of the commit as well as racing it, without relying on a sleep.
    assert_skipped(&fixture.queue, "worker-a").await;
    let claim_during_commit = async {
        let selector = selector("racing-dispatcher");
        for _ in 0..8 {
            assert!(
                fixture
                    .queue
                    .claim(&selector, 1, LEASE, "worker-a")
                    .await
                    .expect("race the badhost commit")
                    .is_empty(),
                "worker A reclaimed a job it had just rejected"
            );
        }
    };
    let (committed, ()) = tokio::join!(tx.commit(), claim_during_commit);
    committed.expect("publish badhost result");
    assert_skipped(&fixture.queue, "worker-a").await;
    assert_eq!(claim_one_as(&fixture.queue, "worker-b").await.job.id, id);
    fixture.close().await;
}

#[tokio::test]
async fn badhost_results_and_expired_leases_on_the_last_attempt_wake_the_scheduler() {
    let fixture = Fixture::start().await;
    let badhost = fixture.schedule("exhausted-badhost", false).await;
    let expired = fixture.schedule("exhausted-reap", false).await;
    for id in [badhost, expired] {
        set_single_attempt(&fixture, id).await;
    }
    let badhost_lease = claim_one_as(&fixture.queue, "worker-a").await;
    let expiring_lease = claim_one_as(&fixture.queue, "worker-b").await;
    assert_eq!(
        (badhost_lease.job.id, expiring_lease.job.id),
        (badhost, expired)
    );
    let bus = PgWakeupBus::connect(fixture.test.db())
        .await
        .expect("start wakeup listener");
    let mut dispatch = bus
        .subscribe(&[Topic::Dispatch])
        .await
        .expect("subscribe to dispatch");
    assert_eq!(
        fixture
            .commit(badhost_lease, &BuildOutcome::BadHost, &[])
            .await
            .expect("commit badhost result on the final attempt"),
        CommitStatus::Accepted,
    );
    expect_hint(&mut dispatch, "exhausted:x86_64").await;
    assert!(
        expire_build_job_lease(fixture.test.db().pool(), expired)
            .await
            .expect("expire the second job's final lease")
    );
    assert_eq!(
        fixture
            .requeue_expired(1)
            .await
            .expect("recover the expired lease"),
        1,
    );
    expect_hint(&mut dispatch, "exhausted:x86_64").await;
    assert_skipped(&fixture.queue, "fresh-worker").await;
    drop(dispatch);
    drop(bus);
    fixture.close().await;
}

async fn set_single_attempt(fixture: &Fixture, id: JobId) {
    sqlx::query("UPDATE build_jobs SET max_attempts = 1 WHERE id = $1")
        .bind(id.get())
        .execute(fixture.test.db().pool())
        .await
        .expect("set the job's attempt cap to one");
}

async fn release(fixture: &Fixture, lease: JobLease) {
    let mut tx = fixture.begin().await;
    PgBuildJobs
        .release(&mut tx, lease)
        .await
        .expect("release final attempt");
    tx.commit().await.expect("commit release");
}

async fn claim_one_as(queue: &PgBuildJobQueue, worker: &str) -> JobLease {
    queue
        .claim(&selector(worker), 1, LEASE, worker)
        .await
        .expect("claim job")
        .pop()
        .expect("eligible worker can claim job")
        .item
        .lease
}

async fn assert_skipped(queue: &PgBuildJobQueue, worker: &str) {
    let selector = selector(worker);
    assert!(
        queue
            .claim(&selector, 1, LEASE, worker)
            .await
            .expect("try claiming an ineligible job")
            .is_empty(),
        "{worker} must not claim the ineligible job"
    );
    assert!(
        queue
            .claim_matching(
                &selector,
                1,
                LEASE,
                worker,
                &mut MatchCursor::default(),
                |candidate| panic!("matcher saw ineligible job {:?}", candidate.id),
            )
            .await
            .expect("scan for eligible jobs")
            .is_empty(),
        "{worker} must not match the ineligible job"
    );
}
