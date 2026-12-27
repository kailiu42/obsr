use obsr_db::build::jobs::{
    BuildJobRepository, CancelMode, CancelOutcome, CommitStatus, JobAttempt, JobLease, PgBuildJobs,
    kill_building_job,
};
use obsr_db::build::{SchedulerEpoch, Target};
use obsr_db::leader::LeaderElector;
use obsr_db::wakeup::{PgWakeupBus, Topic, WakeupBus};
use obsr_model::types::{Attempt, BuildOutcome, JobId, MultibuildName};
use serde_json::Value;
use tokio::time::{sleep, timeout};

use super::{DEADLINE, Fixture, backend_pid, expect_hint, undispatched};

#[tokio::test]
async fn kill_building_job_notifies_only_for_a_committed_change() {
    let fixture = Fixture::start().await;
    let name = "kill:flavor";
    let package = name.parse().expect("valid package");
    let id = fixture.schedule(name, false).await;
    let lease = fixture.claim_one().await.item.lease;
    fixture.start_build(lease).await;
    let original = job_snapshot(&fixture, id).await;

    let bus = PgWakeupBus::connect(fixture.test.db())
        .await
        .expect("connect dispatch listener");
    let mut hints = bus
        .subscribe(&[Topic::Dispatch])
        .await
        .expect("subscribe to dispatch hints");
    let cancel_hint = format!("cancel:{}", id.get());
    let requested = Some(CancelOutcome::Requested {
        mode: CancelMode::Kill,
        changed: true,
    });

    let mut tx = fixture.begin().await;
    assert_eq!(
        kill_building_job(
            &mut tx,
            &fixture.epoch,
            &fixture.target,
            &package,
            lease.job
        )
        .await
        .expect("request kill in the transaction"),
        requested
    );
    // The listener must see this independent commit before any kill hint.
    let mut marker = fixture.begin().await;
    bus.notify(&mut marker, Topic::Dispatch, "kill-uncommitted")
        .await
        .expect("queue uncommitted marker");
    marker.commit().await.expect("commit uncommitted marker");
    expect_hint(&mut hints, "kill-uncommitted").await;
    assert_eq!(job_snapshot(&fixture, id).await, original);
    tx.rollback().await.expect("roll back the kill request");
    assert_eq!(job_snapshot(&fixture, id).await, original);

    let mut tx = fixture.begin().await;
    assert_eq!(
        kill_building_job(
            &mut tx,
            &fixture.epoch,
            &fixture.target,
            &package,
            lease.job
        )
        .await
        .expect("request kill again after rollback"),
        requested
    );
    bus.notify(&mut tx, Topic::Dispatch, "kill-committed")
        .await
        .expect("queue committed marker");
    tx.commit().await.expect("commit kill request");
    expect_hint(&mut hints, &cancel_hint).await;
    expect_hint(&mut hints, "kill-committed").await;
    let killed = job_snapshot(&fixture, id).await;
    assert_eq!(killed["cancel_mode"], "kill");
    assert!(killed["cancel_requested_at"].is_string());
    let mut expected = original;
    for field in ["cancel_mode", "cancel_requested_at", "updated_at"] {
        expected[field] = killed[field].clone();
    }
    assert_eq!(killed, expected, "kill must preserve the live assignment");

    for mode in [CancelMode::Kill, CancelMode::Discard] {
        if mode == CancelMode::Discard {
            let mut tx = fixture.begin().await;
            PgBuildJobs
                .cancel(&mut tx, &fixture.epoch, lease.job, CancelMode::Discard)
                .await
                .expect("request a stronger cancellation");
            tx.commit().await.expect("commit discard request");
            expect_hint(&mut hints, &cancel_hint).await;
        }
        let before = job_snapshot(&fixture, id).await;
        let mut tx = fixture.begin().await;
        assert_eq!(
            kill_building_job(
                &mut tx,
                &fixture.epoch,
                &fixture.target,
                &package,
                lease.job
            )
            .await
            .expect("evaluate a repeated or weaker kill"),
            Some(CancelOutcome::Requested {
                mode,
                changed: false,
            })
        );
        bus.notify(&mut tx, Topic::Dispatch, "kill-unchanged")
            .await
            .expect("queue unchanged marker");
        tx.commit().await.expect("commit the no-op");
        expect_hint(&mut hints, "kill-unchanged").await;
        assert_eq!(job_snapshot(&fixture, id).await, before);
    }
    assert!(fixture.cancellation_events(id).await.is_empty());
    drop(bus);
    fixture.close().await;
}

#[tokio::test]
async fn kill_building_job_requires_exact_target_package_and_attempt() {
    let fixture = Fixture::start().await;
    let name = "exact:flavor";
    let package = name.parse().expect("valid package");
    let id = fixture.schedule(name, false).await;
    let lease = fixture.claim_one().await.item.lease;
    fixture.start_build(lease).await;
    let other_id = fixture.schedule("another:flavor", false).await;
    let other = fixture.claim_one().await.item.lease;
    fixture.start_build(other).await;

    let repository_id = sqlx::query_scalar(
        "INSERT INTO repositories (project_id, name)
         SELECT project_id, 'another' FROM repositories WHERE id = $1 RETURNING id",
    )
    .bind(fixture.target.repository_id)
    .fetch_one(fixture.test.db().pool())
    .await
    .expect("create another repository");
    let wrong_repo = Target {
        repository_id,
        arch: fixture.target.arch.clone(),
    };
    let wrong_arch = Target {
        repository_id: fixture.target.repository_id,
        arch: "aarch64".parse().expect("valid architecture"),
    };
    let other_leader = LeaderElector::new(fixture.test.db())
        .acquire(
            &SchedulerEpoch::election_name(&wrong_arch.arch),
            "other-arch",
        )
        .await
        .expect("elect another scheduler")
        .expect("become scheduler for another architecture");
    let other_epoch = SchedulerEpoch {
        arch: wrong_arch.arch.clone(),
        epoch: other_leader.epoch(),
    };
    let wrong_package = "another:flavor".parse().expect("valid package");
    let wrong_flavor = "exact:other".parse().expect("valid package");
    let wrong_attempt = JobAttempt {
        id,
        attempt: Attempt::new(lease.job.attempt.get() + 1),
    };

    let before = job_snapshot(&fixture, id).await;
    let other_before = job_snapshot(&fixture, other_id).await;
    let mut tx = fixture.begin().await;
    for (epoch, target, package, attempt) in [
        (&fixture.epoch, &wrong_repo, &package, lease.job),
        (&other_epoch, &wrong_arch, &package, lease.job),
        (&fixture.epoch, &fixture.target, &wrong_package, lease.job),
        (&fixture.epoch, &fixture.target, &wrong_flavor, lease.job),
        (&fixture.epoch, &fixture.target, &package, other.job),
        (&fixture.epoch, &fixture.target, &package, wrong_attempt),
    ] {
        assert_eq!(
            kill_building_job(&mut tx, epoch, target, package, attempt)
                .await
                .expect("evaluate mismatched kill"),
            None,
            "{target:?}, {package}, {attempt:?}"
        );
    }
    tx.commit().await.expect("commit unmatched requests");
    assert_eq!(job_snapshot(&fixture, id).await, before);
    assert_eq!(job_snapshot(&fixture, other_id).await, other_before);
    drop(other_leader);
    fixture.close().await;
}

#[tokio::test]
async fn kill_building_job_ignores_nonbuilding_and_replaced_attempts() {
    let fixture = Fixture::start().await;
    let name = "retry:flavor";
    let package = name.parse().expect("valid package");
    let id = fixture.schedule(name, false).await;
    assert_ignored(&fixture, &package, undispatched(id), id).await;

    let first = fixture.claim_one().await.item.lease;
    assert_ignored(&fixture, &package, first.job, id).await;
    fixture.start_build(first).await;
    let mut tx = fixture.begin().await;
    PgBuildJobs
        .release(&mut tx, first)
        .await
        .expect("requeue the first attempt");
    tx.commit().await.expect("commit the requeue");
    assert_eq!(fixture.state(id).await, "scheduled");
    assert_ignored(&fixture, &package, first.job, id).await;

    let second = fixture.claim_one().await.item.lease;
    assert_eq!(second.job.id, id);
    assert!(second.job.attempt > first.job.attempt);
    fixture.start_build(second).await;
    assert_ignored(&fixture, &package, first.job, id).await;
    assert_eq!(
        fixture
            .commit(second, &BuildOutcome::GenBuildReqs, &[])
            .await
            .expect("finish the second attempt"),
        CommitStatus::Accepted
    );
    assert_eq!(fixture.state(id).await, "finished");
    assert_ignored(&fixture, &package, second.job, id).await;

    let replacement_id = fixture.schedule(name, false).await;
    let replacement = fixture.claim_one().await.item.lease;
    assert_eq!(replacement.job.id, replacement_id);
    assert_ne!(replacement_id, id);
    // Match the numeric attempt on the replacement, isolating the job ID check.
    assert_eq!(replacement.job.attempt, first.job.attempt);
    fixture.start_build(replacement).await;
    assert_ignored(&fixture, &package, first.job, replacement_id).await;
    assert!(fixture.cancellation_events(id).await.is_empty());
    assert!(fixture.cancellation_events(replacement_id).await.is_empty());
    fixture.close().await;
}

#[tokio::test]
async fn kill_building_job_rechecks_state_and_attempt_after_waiting_for_the_row_lock() {
    let fixture = Fixture::start().await;
    for (name, finish) in [("race:finish", true), ("race:retry", false)] {
        let package = name.parse().expect("valid package");
        let id = fixture.schedule(name, false).await;
        let lease = fixture.claim_one().await.item.lease;
        fixture.start_build(lease).await;

        let mut change = fixture.begin().await;
        let expected = if finish {
            assert_eq!(
                PgBuildJobs
                    .commit_result(&mut change, lease, &BuildOutcome::GenBuildReqs, &[])
                    .await
                    .expect("finish while holding the row lock"),
                CommitStatus::Accepted
            );
            ("finished", lease.job.attempt.get())
        } else {
            PgBuildJobs
                .release(&mut change, lease)
                .await
                .expect("release while holding the row lock");
            // Dispatch inside the same transaction so the waiter sees the new
            // attempt already Building, with no intervening Scheduled snapshot.
            let (attempt, lease_id): (i32, i64) = sqlx::query_as(
                "UPDATE build_jobs SET state = 'dispatched', attempt = attempt + 1,
                     lease_id = nextval('build_job_lease_seq'),
                     lease_expires_at = clock_timestamp() + interval '30 seconds',
                     worker_id = 'worker', session_id = 'retry', host_arch = arch,
                     dispatched_at = clock_timestamp(), started_at = NULL
                 WHERE id = $1 AND state = 'scheduled'
                 RETURNING attempt, lease_id",
            )
            .bind(id.get())
            .fetch_one(&mut *change)
            .await
            .expect("redispatch before releasing the row lock");
            let attempt = u32::try_from(attempt).expect("positive attempt");
            let retry = JobLease::from_wire(
                u64::try_from(id.get()).expect("positive job ID"),
                attempt,
                u64::try_from(lease_id).expect("positive lease ID"),
            )
            .expect("valid retry lease");
            PgBuildJobs
                .mark_started(&mut change, retry)
                .await
                .expect("start the newer attempt inside the transaction");
            ("building", attempt)
        };

        let mut cancel = fixture.begin().await;
        let change_pid = backend_pid(&mut change).await;
        let cancel_pid = backend_pid(&mut cancel).await;
        let pool = fixture.test.db().pool();
        let (result, ()) = timeout(DEADLINE, async {
            tokio::join!(
                kill_building_job(
                    &mut cancel,
                    &fixture.epoch,
                    &fixture.target,
                    &package,
                    lease.job
                ),
                async {
                    while !sqlx::query_scalar::<_, bool>("SELECT $1 = ANY(pg_blocking_pids($2))")
                        .bind(change_pid)
                        .bind(cancel_pid)
                        .fetch_one(pool)
                        .await
                        .expect("inspect kill lock wait")
                    {
                        sleep(std::time::Duration::from_millis(10)).await;
                    }
                    change.commit().await.expect("commit the concurrent change");
                }
            )
        })
        .await
        .expect("kill must wait for the row lock and then resume");
        assert_eq!(result.expect("recheck eligibility under the lock"), None);
        cancel.commit().await.expect("commit the no-op");
        let row = job_snapshot(&fixture, id).await;
        assert_eq!(row["state"], expected.0);
        assert_eq!(row["attempt"], expected.1);
        assert!(row["cancel_mode"].is_null());
        assert!(row["cancel_requested_at"].is_null());
        assert!(fixture.cancellation_events(id).await.is_empty());
    }
    fixture.close().await;
}

async fn assert_ignored(
    fixture: &Fixture,
    package: &MultibuildName,
    attempt: JobAttempt,
    unchanged: JobId,
) {
    let before = job_snapshot(fixture, unchanged).await;
    let mut tx = fixture.begin().await;
    assert_eq!(
        kill_building_job(&mut tx, &fixture.epoch, &fixture.target, package, attempt)
            .await
            .expect("check kill eligibility"),
        None
    );
    tx.commit().await.expect("commit the no-op");
    assert_eq!(job_snapshot(fixture, unchanged).await, before);
}

async fn job_snapshot(fixture: &Fixture, id: JobId) -> Value {
    sqlx::query_scalar("SELECT to_jsonb(j) FROM build_jobs j WHERE j.id = $1")
        .bind(id.get())
        .fetch_one(fixture.test.db().pool())
        .await
        .expect("read durable job fields")
}
