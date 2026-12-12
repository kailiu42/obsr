use std::sync::Arc;
use std::time::Duration;

use obsr_db::build::jobs::{
    BuildAssignment, BuildJobRepository, BuildJobState, CancelMode, CancelOutcome, JobAttempt,
    JobLease, PgBuildJobs,
};
use obsr_db::build::{BuildError, ReaperEpoch};
use obsr_db::dispatch::DispatchQueue;
use obsr_db::leader::{LeaderElector, Leadership};
use obsr_db::lease::Claim;
use obsr_db::testing::expire_build_job_lease;
use obsr_db::wakeup::{PgWakeupBus, Topic, WakeupBus};
use obsr_model::types::{BuildOutcome, JobId};
use tokio::sync::Barrier;
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};

use super::{DEADLINE, Fixture, LEASE, expect_hint};

#[tokio::test]
async fn cancellation_only_escalates_and_notifies_on_change() {
    let fixture = Fixture::start().await;
    let lease = schedule_claim(&fixture, "discard").await.item.lease;
    let id = lease.job.id;
    let bus = PgWakeupBus::connect(fixture.test.db())
        .await
        .expect("connect dispatch listener");
    let mut hints = bus
        .subscribe(&[Topic::Dispatch])
        .await
        .expect("subscribe to dispatch hints");
    let cancel_hint = format!("cancel:{}", id.get());

    for mode in [CancelMode::BadHost, CancelMode::Kill, CancelMode::Discard] {
        request_cancel(&fixture, lease.job, mode, mode).await;
        expect_hint(&mut hints, &cancel_hint).await;
    }

    let version = row_version(&fixture, id).await;
    let mut tx = fixture.begin().await;
    for mode in [CancelMode::Kill, CancelMode::BadHost, CancelMode::Discard] {
        let outcome = PgBuildJobs
            .cancel(&mut tx, &fixture.epoch, lease.job, mode)
            .await
            .expect("repeat or weaken the discard");
        assert!(
            matches!(
                outcome,
                CancelOutcome::Requested {
                    mode: CancelMode::Discard,
                    changed: false,
                    ..
                }
            ),
            "request {mode:?} changed a discard: {outcome:?}"
        );
    }
    // Arrives after any cancel hint sent in this transaction, with no timing assumption.
    bus.notify(&mut tx, Topic::Dispatch, "end-of-cancel-requests")
        .await
        .expect("queue notification sentinel");
    tx.commit().await.expect("commit repeated requests");
    expect_hint(&mut hints, "end-of-cancel-requests").await;
    assert_eq!(row_version(&fixture, id).await, version);
    drop(bus);

    let error = sqlx::query("UPDATE build_jobs SET cancel_mode = 'kill' WHERE id = $1")
        .bind(id.get())
        .execute(fixture.test.db().pool())
        .await
        .expect_err("the database must reject a raw cancellation downgrade");
    assert_eq!(
        error.as_database_error().and_then(|db| db.constraint()),
        Some("build_jobs_cancel_monotonic")
    );
    for outcome in [BuildOutcome::Failed, BuildOutcome::BadHost] {
        assert!(
            matches!(
                fixture.commit(lease, &outcome, &[]).await,
                Err(BuildError::Fenced)
            ),
            "discard must reject a {outcome:?} result"
        );
    }
    let mut tx = fixture.begin().await;
    PgBuildJobs
        .release(&mut tx, lease)
        .await
        .expect("release the discarded lease");
    tx.commit().await.expect("settle the discard");
    assert_eq!(fixture.state(id).await, "cancelled");
    fixture.close().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_cancellation_requests_keep_the_strongest_mode() {
    let fixture = Fixture::start().await;
    let job = schedule_claim(&fixture, "mixed-cancels")
        .await
        .item
        .lease
        .job;
    let modes = [
        CancelMode::BadHost,
        CancelMode::Discard,
        CancelMode::Kill,
        CancelMode::BadHost,
        CancelMode::Kill,
        CancelMode::Discard,
    ];
    let start = Arc::new(Barrier::new(modes.len()));
    let mut requests = JoinSet::new();
    for mode in modes {
        let start = Arc::clone(&start);
        let epoch = fixture.epoch.clone();
        let pool = fixture.test.db().pool().clone();
        requests.spawn(async move {
            start.wait().await;
            let mut tx = pool.begin().await.expect("begin concurrent cancellation");
            let outcome = PgBuildJobs
                .cancel(&mut tx, &epoch, job, mode)
                .await
                .expect("request concurrent cancellation");
            tx.commit().await.expect("commit concurrent cancellation");
            outcome
        });
    }
    let mut discard_changes = 0;
    while let Some(outcome) = requests.join_next().await {
        if matches!(
            outcome.expect("join cancellation request"),
            CancelOutcome::Requested {
                mode: CancelMode::Discard,
                changed: true,
                ..
            }
        ) {
            discard_changes += 1;
        }
    }
    assert_eq!(discard_changes, 1, "only one request can install discard");
    let mut conn = fixture
        .test
        .db()
        .pool()
        .acquire()
        .await
        .expect("connect to locate the cancelled attempt");
    let located = PgBuildJobs
        .locate(&mut conn, job.id)
        .await
        .expect("locate the cancelled attempt")
        .expect("the attempt still exists");
    assert_eq!(located.cancel_mode, Some(CancelMode::Discard));
    drop(conn);
    fixture.close().await;
}

#[tokio::test]
async fn rust_and_sql_agree_on_every_cancellation_pair() {
    let fixture = Fixture::start().await;
    let modes = [
        (CancelMode::BadHost, "badhost"),
        (CancelMode::Kill, "kill"),
        (CancelMode::Discard, "discard"),
    ];
    for (i, (left, left_sql)) in modes.into_iter().enumerate() {
        for (j, (right, right_sql)) in modes.into_iter().enumerate() {
            let (expected_mode, expected_sql) = modes[i.max(j)];
            let ranked = sqlx::query_scalar::<_, String>(
                "SELECT CASE WHEN build_cancel_rank($1::text) >= build_cancel_rank($2::text)
                             THEN $1::text ELSE $2::text END",
            )
            .bind(left_sql)
            .bind(right_sql)
            .fetch_one(fixture.test.db().pool())
            .await
            .expect("compare cancellation modes in SQL");
            assert_eq!(left.stronger(right), expected_mode, "{left:?}, {right:?}");
            assert_eq!(ranked, expected_sql, "{left_sql}, {right_sql}");
        }
    }
    fixture.close().await;
}

#[tokio::test]
async fn renewal_redelivers_pending_cancel_and_handover_cannot_delay_it() {
    let fixture = Fixture::start().await;
    let mut claim = schedule_claim(&fixture, "renew").await;
    let original = claim.item.lease;
    let renewed = fixture
        .queue
        .renew(&claim, LEASE * 2)
        .await
        .expect("renew the uncancelled lease");
    assert!(renewed.lease_expires_at > claim.lease_expires_at);
    assert_eq!(renewed.cancel, None);

    let mut tx = fixture.begin().await;
    PgBuildJobs
        .mark_started(&mut tx, original)
        .await
        .expect("start the uncancelled attempt");
    let transferred = PgBuildJobs
        .hand_over(&mut tx, original, "replacement-session", LEASE * 3)
        .await
        .expect("hand over the uncancelled lease");
    tx.commit().await.expect("commit handover");
    assert_eq!(transferred.lease.job, original.job);
    assert_ne!(transferred.lease.lease_id, original.lease_id);
    assert!(matches!(
        fixture.queue.renew(&claim, LEASE * 4).await,
        Err(BuildError::Fenced)
    ));
    claim.item.lease = transferred.lease;
    claim.lease_expires_at = transferred.lease_expires_at;

    request_cancel(
        &fixture,
        transferred.lease.job,
        CancelMode::Kill,
        CancelMode::Kill,
    )
    .await;
    let cancelled = fixture
        .queue
        .renew(&claim, LEASE * 4)
        .await
        .expect("renew a live lease with pending cancellation");
    assert_eq!(cancelled.cancel, Some(CancelMode::Kill));
    assert_eq!(cancelled.lease_expires_at, transferred.lease_expires_at);
    let mut tx = fixture.begin().await;
    assert!(matches!(
        PgBuildJobs
            .hand_over(&mut tx, transferred.lease, "later-session", LEASE * 4)
            .await,
        Err(BuildError::Fenced)
    ));
    tx.rollback().await.expect("end rejected handover");

    expire(&fixture, transferred.lease.job.id).await;
    assert!(matches!(
        fixture.queue.renew(&claim, LEASE * 4).await,
        Err(BuildError::Fenced)
    ));
    fixture.close().await;
}

#[tokio::test]
async fn stale_reaper_epoch_cannot_recover_any_expired_leases() {
    let fixture = Fixture::start().await;
    let targeted = schedule_claim(&fixture, "targeted").await.item.lease;
    let batched = schedule_claim(&fixture, "batched").await.item.lease;
    let (old, old_epoch) = elect_reaper(&fixture, "old-reaper").await;
    for id in [targeted.job.id, batched.job.id] {
        expire(&fixture, id).await;
    }
    let targeted_version = row_version(&fixture, targeted.job.id).await;
    let batched_version = row_version(&fixture, batched.job.id).await;

    drop(old);
    let (new, new_epoch) = elect_reaper(&fixture, "new-reaper").await;
    assert_eq!(new_epoch.epoch, old_epoch.epoch + 1);
    assert!(matches!(
        fixture.queue.requeue_expired(&old_epoch, 2).await,
        Err(BuildError::Fenced)
    ));
    assert!(matches!(
        fixture.queue.reap(&old_epoch, &[targeted]).await,
        Err(BuildError::Fenced)
    ));
    assert_eq!(
        row_version(&fixture, targeted.job.id).await,
        targeted_version
    );
    assert_eq!(row_version(&fixture, batched.job.id).await, batched_version);

    let recovered = fixture
        .queue
        .reap(&new_epoch, &[targeted])
        .await
        .expect("the current reaper can recover an explicit lease");
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0].job, targeted.job);
    assert_eq!(recovered[0].state, BuildJobState::Scheduled);
    assert_eq!(
        fixture
            .queue
            .requeue_expired(&new_epoch, 2)
            .await
            .expect("the current reaper can scan for other expired leases"),
        1
    );
    assert_eq!(fixture.state(targeted.job.id).await, "scheduled");
    assert_eq!(fixture.state(batched.job.id).await, "scheduled");
    drop(new);
    fixture.close().await;
}

#[tokio::test]
async fn targeted_reaping_requires_an_expired_exact_lease_token() {
    let fixture = Fixture::start().await;
    let (leader, epoch) = elect_reaper(&fixture, "targeted-reaper").await;
    let stale = schedule_claim(&fixture, "retried").await.item.lease;
    expire(&fixture, stale.job.id).await;
    assert_eq!(
        fixture
            .queue
            .requeue_expired(&epoch, 1)
            .await
            .expect("recover the original attempt"),
        1
    );
    let replacement = fixture.claim_one().await.item.lease;
    assert_eq!(replacement.job.id, stale.job.id);
    assert_ne!(replacement.job.attempt, stale.job.attempt);
    assert_ne!(replacement.lease_id, stale.lease_id);
    let unlisted = schedule_claim(&fixture, "unlisted").await.item.lease;
    let target = schedule_claim(&fixture, "target").await.item.lease;
    let live = schedule_claim(&fixture, "live").await.item.lease;

    request_cancel(
        &fixture,
        target.job,
        CancelMode::Discard,
        CancelMode::Discard,
    )
    .await;
    for id in [replacement.job.id, unlisted.job.id, target.job.id] {
        expire(&fixture, id).await;
    }
    // The replacement is expired too. Neither half of its token may match on its own.
    let wrong_attempt = JobLease {
        job: stale.job,
        lease_id: replacement.lease_id,
    };
    let wrong_lease = JobLease {
        job: replacement.job,
        lease_id: stale.lease_id,
    };
    let recovered = fixture
        .queue
        .reap(&epoch, &[stale, wrong_attempt, wrong_lease, live, target])
        .await
        .expect("recover only the exact listed expired lease");
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0].job, target.job);
    assert_eq!(recovered[0].state, BuildJobState::Cancelled);
    assert_eq!(fixture.state(target.job.id).await, "cancelled");
    for id in [replacement.job.id, unlisted.job.id, live.job.id] {
        assert_eq!(
            fixture.state(id).await,
            "dispatched",
            "untouched job {id:?}"
        );
    }
    let recovered = fixture
        .queue
        .reap(&epoch, &[replacement])
        .await
        .expect("recover the replacement with its current token");
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0].job, replacement.job);
    assert_eq!(recovered[0].state, BuildJobState::Scheduled);
    drop(leader);
    fixture.close().await;
}

async fn schedule_claim(fixture: &Fixture, package: &str) -> Claim<BuildAssignment> {
    let id = fixture.schedule(package, false).await;
    let claim = fixture.claim_one().await;
    assert_eq!(claim.item.lease.job.id, id);
    claim
}

async fn request_cancel(
    fixture: &Fixture,
    job: JobAttempt,
    requested: CancelMode,
    expected: CancelMode,
) {
    let mut tx = fixture.begin().await;
    let outcome = PgBuildJobs
        .cancel(&mut tx, &fixture.epoch, job, requested)
        .await
        .expect("request a stronger cancellation");
    assert!(
        matches!(
            outcome,
            CancelOutcome::Requested {
                mode,
                changed: true,
                ..
            } if mode == expected
        ),
        "request {requested:?} should install {expected:?}, got {outcome:?}"
    );
    tx.commit().await.expect("commit cancellation request");
}

async fn row_version(fixture: &Fixture, id: JobId) -> String {
    sqlx::query_scalar("SELECT xmin::text FROM build_jobs WHERE id = $1")
        .bind(id.get())
        .fetch_one(fixture.test.db().pool())
        .await
        .expect("read the job row version")
}

async fn expire(fixture: &Fixture, id: JobId) {
    assert!(
        expire_build_job_lease(fixture.test.db().pool(), id)
            .await
            .expect("backdate the lease"),
        "job {id:?} must have a live assignment to backdate"
    );
}

async fn elect_reaper(fixture: &Fixture, holder: &str) -> (Leadership, ReaperEpoch) {
    let elector = LeaderElector::new(fixture.test.db());
    timeout(DEADLINE, async {
        loop {
            if let Some(leader) = elector
                .acquire(ReaperEpoch::ELECTION_NAME, holder)
                .await
                .expect("elect the reaper")
            {
                let epoch = ReaperEpoch {
                    epoch: leader.epoch(),
                };
                return (leader, epoch);
            }
            // Dropping the old leader aborts its monitor asynchronously.
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the reaper lock must become available")
}
