use std::time::Duration;

use obsr_db::build::jobs::{
    BuildJobRepository, BuildJobState, CancelMode, CommitStatus, FailureStage, JobAttempt,
    JobLease, MatchCursor, NewBuildJob, PgBuildJobs,
};
use obsr_db::build::{ReaperEpoch, Target};
use obsr_db::dispatch::DispatchQueue;
use obsr_db::leader::LeaderElector;
use obsr_model::types::{BuildOutcome, JobId, MultibuildName, Prpa};
use sqlx::PgConnection;
use sqlx::postgres::PgTransaction;
use time::OffsetDateTime;
use tokio::time::timeout;

use super::{DEADLINE, Fixture, SRCMD5, selector, undispatched};

const LIVE_LEASE: Duration = Duration::from_secs(300);
const BUILDINFO: &str = "<buildinfo>\r\n  <project>Test</project><!-- café -->\r\n</buildinfo>\n";

#[tokio::test]
async fn expired_leases_are_ordered_and_reap_rechecks_the_snapshot() {
    let fixture = Fixture::start().await;
    let building = fixture.schedule("expired-building", false).await;
    let renewed = fixture.schedule("renewed-after-read", false).await;
    let dispatched = fixture.schedule("expired-dispatched", false).await;
    let replaced = fixture.schedule("replaced-after-read", false).await;
    let live = fixture.schedule("live", false).await;
    let terminal = fixture.schedule("terminal", false).await;
    fixture.schedule("still-scheduled", false).await;

    let building = claim_job(&fixture, building, "worker-building").await;
    let renewed = claim_job(&fixture, renewed, "worker-renewed").await;
    let dispatched = claim_job(&fixture, dispatched, "worker-dispatched").await;
    let replaced = claim_job(&fixture, replaced, "worker-replaced").await;
    claim_job(&fixture, live, "worker-live").await;

    let mut tx = fixture.begin().await;
    PgBuildJobs
        .mark_started(&mut tx, building)
        .await
        .expect("start the building job");
    PgBuildJobs
        .cancel(
            &mut tx,
            &fixture.epoch,
            undispatched(terminal),
            CancelMode::Discard,
        )
        .await
        .expect("cancel the terminal job");
    // The oldest lease has a higher ID than the two leases with tied expiration times.
    sqlx::query(
        "UPDATE build_jobs SET lease_expires_at = statement_timestamp() +
             CASE id
                 WHEN $1 THEN interval '-3 minutes'
                 WHEN $4 THEN interval '-1 minute'
                 WHEN $5 THEN interval '1 hour'
                 ELSE interval '-2 minutes'
             END
         WHERE id IN ($1, $2, $3, $4, $5)",
    )
    .bind(replaced.job.id.get())
    .bind(building.job.id.get())
    .bind(renewed.job.id.get())
    .bind(dispatched.job.id.get())
    .bind(live.get())
    .execute(&mut *tx)
    .await
    .expect("set deterministic lease expiration times");
    tx.commit().await.expect("commit expiration fixture");

    assert!(
        fixture
            .queue
            .expired_leases(0)
            .await
            .expect("zero limit")
            .is_empty()
    );
    let expired = fixture
        .queue
        .expired_leases(10)
        .await
        .expect("read expired leases");
    let expected = [
        (replaced, "worker-replaced"),
        (building, "worker-building"),
        (renewed, "worker-renewed"),
        (dispatched, "worker-dispatched"),
    ];
    assert_eq!(expired.len(), expected.len(), "only expired active leases");
    for (entry, (lease, worker_id)) in expired.iter().zip(expected) {
        assert_eq!(entry.lease, lease, "expiry then ID order");
        assert_eq!(entry.worker_id, worker_id, "worker for {lease:?}");
        assert_eq!(
            entry.arch, fixture.target.arch,
            "target architecture for {lease:?}"
        );
    }
    assert_eq!(
        fixture
            .queue
            .expired_leases(2)
            .await
            .expect("limit the snapshot"),
        expired[..2]
    );

    let leader = LeaderElector::new(fixture.test.db())
        .acquire(ReaperEpoch::ELECTION_NAME, "reads-test")
        .await
        .expect("elect reaper")
        .expect("become reaper");
    let epoch = ReaperEpoch {
        epoch: leader.epoch(),
    };
    assert_eq!(
        fixture
            .queue
            .requeue_expired(&epoch, 1)
            .await
            .expect("requeue the oldest lease"),
        1
    );
    let replacement = claim_job(&fixture, replaced.job.id, "worker-replacement").await;
    assert_ne!(replacement.job.attempt, replaced.job.attempt);
    assert_ne!(replacement.lease_id, replaced.lease_id);
    // Even an expired replacement must survive the old token. Conversely, a current
    // token must survive if its lease has been extended since the snapshot.
    sqlx::query(
        "UPDATE build_jobs SET lease_expires_at = clock_timestamp() +
             CASE id WHEN $1 THEN interval '-1 minute' ELSE interval '1 hour' END
         WHERE id IN ($1, $2)",
    )
    .bind(replacement.job.id.get())
    .bind(renewed.job.id.get())
    .execute(fixture.test.db().pool())
    .await
    .expect("expire the replacement and extend the renewed lease");

    let snapshot: Vec<_> = expired.iter().map(|entry| entry.lease).collect();
    let mut reaped = fixture
        .queue
        .reap(&epoch, &snapshot)
        .await
        .expect("reap the snapshot");
    reaped.sort_unstable_by_key(|entry| entry.job.id.get());
    let actual: Vec<_> = reaped
        .iter()
        .map(|entry| (entry.job, entry.state))
        .collect();
    assert_eq!(
        actual,
        [
            (building.job, BuildJobState::Scheduled),
            (dispatched.job, BuildJobState::Scheduled)
        ]
    );
    for lease in [replacement, renewed] {
        assert_eq!(
            fixture.state(lease.job.id).await,
            "dispatched",
            "preserve {lease:?}"
        );
    }
    drop(leader);
    fixture.close().await;
}

#[tokio::test]
async fn dispatch_inputs_preserve_buildinfo_and_follow_the_current_lease() {
    let fixture = Fixture::start().await;
    let mut tx = fixture.begin().await;
    assert_eq!(
        PgBuildJobs
            .dispatch_inputs(&mut tx, JobId::new(1))
            .await
            .expect("look up missing job"),
        None
    );
    let package = "pkg:flavor";
    let id = create_job(&fixture, &mut tx, package).await;
    let expected_prpa: Prpa = "Test/standard/x86_64".parse().expect("valid target name");
    let scheduled = PgBuildJobs
        .dispatch_inputs(&mut tx, id)
        .await
        .expect("read scheduled inputs")
        .expect("scheduled job exists");
    assert_eq!(scheduled.job, undispatched(id));
    assert_eq!(scheduled.state, BuildJobState::Scheduled);
    assert_eq!(scheduled.lease_id, None);
    assert_eq!(scheduled.target, fixture.target);
    assert_eq!(scheduled.prpa, expected_prpa);
    assert_eq!(scheduled.package_name.as_str(), package);
    assert_eq!(scheduled.repo_shard_id, fixture.shard);
    assert_eq!(scheduled.buildinfo.as_bytes(), BUILDINFO.as_bytes());
    tx.commit().await.expect("schedule the job");

    let original = claim_job(&fixture, id, "worker").await;
    let mut tx = fixture.begin().await;
    let dispatched = PgBuildJobs
        .dispatch_inputs(&mut tx, id)
        .await
        .expect("read dispatched inputs")
        .expect("dispatched job exists");
    assert_eq!(dispatched.job, original.job);
    assert_eq!(dispatched.state, BuildJobState::Dispatched);
    assert_eq!(dispatched.lease_id, Some(original.lease_id));

    let replacement = PgBuildJobs
        .hand_over(&mut tx, original, "replacement-session", LIVE_LEASE)
        .await
        .expect("hand over to a replacement session")
        .lease;
    assert_ne!(replacement.lease_id, original.lease_id);
    soft_delete_project(&mut tx, &fixture.target).await;
    let handed_over = PgBuildJobs
        .dispatch_inputs(&mut tx, id)
        .await
        .expect("read inputs after handover")
        .expect("soft-deleted project must not hide the job");
    assert_eq!(handed_over.job, original.job);
    assert_eq!(handed_over.state, BuildJobState::Dispatched);
    assert_eq!(handed_over.lease_id, Some(replacement.lease_id));
    assert_eq!(handed_over.prpa, expected_prpa);
    assert_eq!(handed_over.buildinfo.as_bytes(), BUILDINFO.as_bytes());

    PgBuildJobs
        .commit_result(&mut tx, replacement, &BuildOutcome::Succeeded, &[])
        .await
        .expect("commit from the replacement session");
    PgBuildJobs
        .cancel(
            &mut tx,
            &fixture.epoch,
            replacement.job,
            CancelMode::Discard,
        )
        .await
        .expect("cancel the committed job");
    let terminal = PgBuildJobs
        .dispatch_inputs(&mut tx, id)
        .await
        .expect("read terminal inputs")
        .expect("terminal job still exists");
    assert_eq!(terminal.job, replacement.job);
    assert_eq!(terminal.state, BuildJobState::Cancelled);
    assert_eq!(
        terminal.lease_id, None,
        "the committed lease is not a live lease"
    );
    assert_eq!(terminal.buildinfo.as_bytes(), BUILDINFO.as_bytes());
    tx.commit().await.expect("commit job changes");
    fixture.close().await;
}

#[tokio::test]
async fn active_jobs_return_assignment_details_sorted_by_worker_and_id() {
    let fixture = Fixture::start().await;
    let mut tx = fixture.begin().await;
    let later_worker = create_job(&fixture, &mut tx, "last:flavor").await;
    let first = create_job(&fixture, &mut tx, "first:flavor").await;
    let second = create_job(&fixture, &mut tx, "second:flavor").await;
    tx.commit().await.expect("schedule active job fixtures");

    let later_worker = claim_job(&fixture, later_worker, "worker-z").await;
    let first = claim_job(&fixture, first, "worker-a").await;
    let second = claim_job(&fixture, second, "worker-a").await;
    let finished = fixture.schedule("finished", false).await;
    let finished = claim_job(&fixture, finished, "worker-a").await;
    fixture
        .commit(finished, &BuildOutcome::Succeeded, &[])
        .await
        .expect("finish non-active job");
    fixture.schedule("pending", false).await;

    let mut tx = fixture.begin().await;
    PgBuildJobs
        .mark_started(&mut tx, second)
        .await
        .expect("start second job");
    soft_delete_project(&mut tx, &fixture.target).await;
    let active = PgBuildJobs
        .active_jobs(&mut tx)
        .await
        .expect("list active jobs");
    let expected_prpa: Prpa = "Test/standard/x86_64".parse().expect("valid target name");
    let expected = [
        (
            first,
            "worker-a",
            "first:flavor",
            "first:flavor-job",
            BuildJobState::Dispatched,
        ),
        (
            second,
            "worker-a",
            "second:flavor",
            "second:flavor-job",
            BuildJobState::Building,
        ),
        (
            later_worker,
            "worker-z",
            "last:flavor",
            "last:flavor-job",
            BuildJobState::Dispatched,
        ),
    ];
    assert_eq!(
        active.len(),
        expected.len(),
        "exclude scheduled and finished jobs"
    );
    for (entry, (lease, worker, package, job_name, state)) in active.iter().zip(expected) {
        assert_eq!(entry.job, lease.job, "worker then ID order");
        assert_eq!(entry.worker_id, worker);
        assert_eq!(entry.host_arch.as_str(), "aarch64");
        assert_eq!(entry.prpa, expected_prpa);
        assert_eq!(entry.package_name.as_str(), package);
        assert_eq!(entry.job_name, job_name);
        assert_eq!(entry.state, state);
        let stored: (OffsetDateTime, Option<OffsetDateTime>) =
            sqlx::query_as("SELECT dispatched_at, started_at FROM build_jobs WHERE id = $1")
                .bind(lease.job.id.get())
                .fetch_one(&mut *tx)
                .await
                .expect("read the assignment timestamps");
        assert_eq!(
            (entry.dispatched_at, entry.started_at),
            stored,
            "timestamps for {lease:?}"
        );
        assert_eq!(entry.started_at.is_some(), state == BuildJobState::Building);
    }
    tx.commit().await.expect("commit job changes");
    fixture.close().await;
}

#[tokio::test]
async fn active_leases_for_worker_return_only_current_leases_in_job_id_order() {
    let fixture = Fixture::start().await;
    let a_dispatched = fixture.schedule("a-dispatched", false).await;
    let b_dispatched = fixture.schedule("b-dispatched", false).await;
    let a_handed_over = fixture.schedule("a-handed-over", false).await;
    let b_building = fixture.schedule("b-building", false).await;
    let a_building = fixture.schedule("a-building", false).await;

    // Claim in a different order so lease IDs cannot stand in for job IDs.
    let a_building = claim_job(&fixture, a_building, "worker-a").await;
    let b_building = claim_job(&fixture, b_building, "worker-b").await;
    let original = claim_job(&fixture, a_handed_over, "worker-a").await;
    let b_dispatched = claim_job(&fixture, b_dispatched, "worker-b").await;
    let a_dispatched = claim_job(&fixture, a_dispatched, "worker-a").await;

    let released = fixture.schedule("released", false).await;
    let released = claim_job(&fixture, released, "worker-a").await;
    let finished = fixture.schedule("finished", false).await;
    let finished = claim_job(&fixture, finished, "worker-a").await;
    let cancelled = fixture.schedule("cancelled", false).await;
    let cancelled = claim_job(&fixture, cancelled, "worker-a").await;
    fixture.schedule("fresh", false).await;

    let mut tx = fixture.begin().await;
    for lease in [a_building, b_building] {
        PgBuildJobs
            .mark_started(&mut tx, lease)
            .await
            .expect("start the claimed job");
    }
    let replacement = PgBuildJobs
        .hand_over(&mut tx, original, "replacement-session", LIVE_LEASE)
        .await
        .expect("hand over worker A's job")
        .lease;
    assert_ne!(replacement.lease_id, original.lease_id);
    PgBuildJobs
        .release(&mut tx, released)
        .await
        .expect("release the job back to the queue");
    assert_eq!(
        PgBuildJobs
            .commit_result(&mut tx, finished, &BuildOutcome::Succeeded, &[])
            .await
            .expect("finish the job"),
        CommitStatus::Accepted
    );
    PgBuildJobs
        .cancel(&mut tx, &fixture.epoch, cancelled.job, CancelMode::Discard)
        .await
        .expect("discard the live job");
    PgBuildJobs
        .release(&mut tx, cancelled)
        .await
        .expect("release the discarded job");
    tx.commit().await.expect("commit job changes");
    assert_eq!(fixture.state(released.job.id).await, "scheduled");
    assert_eq!(fixture.state(finished.job.id).await, "finished");
    assert_eq!(fixture.state(cancelled.job.id).await, "cancelled");

    let mut conn = fixture.test.db().pool().acquire().await.expect("read jobs");
    assert_eq!(
        PgBuildJobs
            .active_leases_for_worker(&mut conn, "worker-a")
            .await
            .expect("list worker A's active leases"),
        [a_dispatched, replacement, a_building]
    );
    assert_eq!(
        PgBuildJobs
            .active_leases_for_worker(&mut conn, "worker-b")
            .await
            .expect("list worker B's active leases"),
        [b_dispatched, b_building]
    );
    for worker in ["unknown-worker", ""] {
        assert!(
            PgBuildJobs
                .active_leases_for_worker(&mut conn, worker)
                .await
                .expect("look up leases for an unmatched worker")
                .is_empty(),
            "unexpected active leases for {worker:?}"
        );
    }
    drop(conn);
    fixture.close().await;
}

#[tokio::test]
async fn active_for_package_requires_the_exact_target_and_an_active_attempt() {
    let fixture = Fixture::start().await;
    let package: MultibuildName = "pkg:flavor".parse().expect("valid package");
    let target = &fixture.target;
    let id = fixture.schedule(package.as_str(), true).await;
    let mut conn = fixture.test.db().pool().acquire().await.expect("read jobs");
    assert_active(&mut conn, target, &package, None, BuildJobState::Scheduled).await;
    let lease = claim_job(&fixture, id, "worker").await;
    assert_active(
        &mut conn,
        target,
        &package,
        Some(lease.job),
        BuildJobState::Dispatched,
    )
    .await;

    let mut tx = fixture.begin().await;
    PgBuildJobs
        .release(&mut tx, lease)
        .await
        .expect("release the first attempt");
    tx.commit().await.expect("commit release");
    let current = claim_job(&fixture, id, "worker").await;
    assert_ne!(current.job.attempt, lease.job.attempt);

    let mut tx = fixture.begin().await;
    PgBuildJobs
        .mark_started(&mut tx, current)
        .await
        .expect("start the current attempt");
    assert_active(
        &mut tx,
        target,
        &package,
        Some(current.job),
        BuildJobState::Building,
    )
    .await;
    for other in [
        Target {
            repository_id: target.repository_id + 1,
            arch: target.arch.clone(),
        },
        Target {
            repository_id: target.repository_id,
            arch: "aarch64".parse().expect("valid arch"),
        },
    ] {
        assert_eq!(
            PgBuildJobs
                .active_for_package(&mut tx, &other, &package)
                .await
                .expect("look up other target"),
            None,
            "nonmatching target {other:?}"
        );
    }
    let unflavored = "pkg".parse().expect("valid unflavored package");
    assert_eq!(
        PgBuildJobs
            .active_for_package(&mut tx, target, &unflavored)
            .await
            .expect("look up another package"),
        None,
        "a flavored build must not match the base package"
    );
    tx.commit().await.expect("commit start");

    fixture
        .commit(current, &BuildOutcome::Succeeded, &[])
        .await
        .expect("commit for signing");
    let mut tx = fixture.begin().await;
    assert_active(&mut tx, target, &package, None, BuildJobState::Signing).await;
    PgBuildJobs
        .cancel(&mut tx, &fixture.epoch, current.job, CancelMode::Discard)
        .await
        .expect("cancel signing job");
    assert_active(&mut tx, target, &package, None, BuildJobState::Cancelled).await;
    tx.commit().await.expect("commit cancellation");

    let id = fixture.schedule(package.as_str(), false).await;
    let lease = claim_job(&fixture, id, "worker").await;
    fixture
        .commit(lease, &BuildOutcome::Succeeded, &[])
        .await
        .expect("commit for import");
    let mut tx = fixture.begin().await;
    assert_active(&mut tx, target, &package, None, BuildJobState::Finished).await;
    PgBuildJobs
        .mark_imported(&mut tx, lease.job)
        .await
        .expect("import job");
    assert_active(&mut tx, target, &package, None, BuildJobState::Done).await;
    tx.commit().await.expect("commit import");

    let id = fixture.schedule(package.as_str(), false).await;
    let mut tx = fixture.begin().await;
    PgBuildJobs
        .mark_failed(
            &mut tx,
            undispatched(id),
            FailureStage::Scheduling(&fixture.epoch),
            "cannot schedule",
        )
        .await
        .expect("fail scheduled job");
    assert_active(&mut tx, target, &package, None, BuildJobState::Failed).await;
    tx.commit().await.expect("commit failure");
    drop(conn);
    fixture.close().await;
}

#[tokio::test]
async fn scheduled_counts_include_only_eligible_jobs_per_architecture() {
    let fixture = Fixture::start().await;
    let active = fixture.schedule("active", false).await;
    claim_job(&fixture, active, "worker").await;
    let retry = fixture.schedule("retry", false).await;
    let retry = claim_job(&fixture, retry, "worker").await;
    let exhausted = fixture.schedule("exhausted", false).await;
    let other_arch = fixture.schedule("other-arch", false).await;
    fixture.schedule("fresh", false).await;

    let mut tx = fixture.begin().await;
    PgBuildJobs
        .release(&mut tx, retry)
        .await
        .expect("requeue a still-eligible attempt");
    sqlx::query("UPDATE build_jobs SET attempt = max_attempts WHERE id = $1")
        .bind(exhausted.get())
        .execute(&mut *tx)
        .await
        .expect("exhaust the scheduled job");
    sqlx::query("UPDATE build_jobs SET arch = 'aarch64' WHERE id = $1")
        .bind(other_arch.get())
        .execute(&mut *tx)
        .await
        .expect("schedule for a second architecture");
    let arm = "aarch64".parse().expect("valid second architecture");
    assert_eq!(
        PgBuildJobs
            .scheduled_counts(&mut tx)
            .await
            .expect("count eligible jobs"),
        [(arm, 1), (fixture.target.arch.clone(), 2)]
    );
    tx.commit().await.expect("commit scheduled job fixtures");
    fixture.close().await;
}

#[tokio::test]
async fn has_claimable_requires_a_scheduled_job_with_attempts_left_for_the_arch() {
    let fixture = Fixture::start().await;
    let queue = &fixture.queue;
    let arch = &fixture.target.arch;
    assert!(
        !queue.has_claimable(arch).await.expect("check empty queue"),
        "an empty queue has no claimable jobs"
    );

    let pool = fixture.test.db().pool();
    let other_arch = fixture.schedule("other-arch", false).await;
    sqlx::query("UPDATE build_jobs SET arch = 'aarch64' WHERE id = $1")
        .bind(other_arch.get())
        .execute(pool)
        .await
        .expect("schedule for a second architecture");
    let arm = "aarch64".parse().expect("valid second architecture");
    assert!(
        !queue.has_claimable(arch).await.expect("check target arch"),
        "a job on another architecture does not count"
    );
    assert!(
        queue.has_claimable(&arm).await.expect("check second arch"),
        "the job counts for its own architecture"
    );

    let exhausted = fixture.schedule("exhausted", false).await;
    sqlx::query("UPDATE build_jobs SET attempt = max_attempts WHERE id = $1")
        .bind(exhausted.get())
        .execute(pool)
        .await
        .expect("exhaust the scheduled job");
    assert!(
        !queue
            .has_claimable(arch)
            .await
            .expect("check exhausted job"),
        "a scheduled job at its attempt cap does not count"
    );

    let dispatched = fixture.schedule("dispatched", false).await;
    claim_job(&fixture, dispatched, "worker").await;
    assert!(
        !queue
            .has_claimable(arch)
            .await
            .expect("check dispatched job"),
        "a dispatched job does not count"
    );

    fixture.schedule("fresh", false).await;
    assert!(
        queue.has_claimable(arch).await.expect("check fresh job"),
        "a fresh scheduled job on the target architecture counts"
    );
    fixture.close().await;
}

#[tokio::test]
async fn has_claimable_ignores_worker_badhost_penalties() {
    let fixture = Fixture::start().await;
    let id = fixture.schedule("badhost", false).await;
    let lease = claim_job(&fixture, id, "worker-a").await;
    assert_eq!(
        fixture
            .commit(lease, &BuildOutcome::BadHost, &[])
            .await
            .expect("commit worker A's badhost result"),
        CommitStatus::Accepted
    );
    let claimed = fixture
        .queue
        .claim_matching(
            &selector("read-session"),
            1,
            LIVE_LEASE,
            "worker-a",
            &mut MatchCursor::default(),
            |_| true,
        )
        .await
        .expect("try to claim from the penalized worker");
    assert!(claimed.is_empty(), "the penalized worker cannot claim");
    assert!(
        fixture
            .queue
            .has_claimable(&fixture.target.arch)
            .await
            .expect("check claimability after badhost"),
        "the job can still be claimed by another worker"
    );
    fixture.close().await;
}

#[tokio::test]
async fn has_claimable_counts_a_locked_scheduled_job_without_waiting() {
    let fixture = Fixture::start().await;
    let id = fixture.schedule("locked", false).await;
    let mut lock = fixture.begin().await;
    sqlx::query("SELECT id FROM build_jobs WHERE id = $1 FOR UPDATE")
        .bind(id.get())
        .fetch_one(&mut *lock)
        .await
        .expect("lock the sole scheduled job");

    let arch = &fixture.target.arch;
    let queue = &fixture.queue;
    assert!(
        timeout(DEADLINE, queue.has_claimable(arch))
            .await
            .expect("claimability check must not wait for the row lock")
            .expect("check the locked scheduled job"),
        "a row lock does not hide the scheduled job from the probe"
    );
    let claimed = timeout(
        DEADLINE,
        queue.claim_matching(
            &selector("read-session"),
            1,
            LIVE_LEASE,
            "worker",
            &mut MatchCursor::default(),
            |_| true,
        ),
    )
    .await
    .expect("matching claim must not wait for the row lock")
    .expect("try to claim the locked job");
    assert!(claimed.is_empty(), "matching claims skip the locked job");
    lock.rollback().await.expect("release the row lock");
    fixture.close().await;
}

async fn claim_job(fixture: &Fixture, id: JobId, worker: &str) -> JobLease {
    let mut selector = selector("read-session");
    selector.host_arch = "aarch64".parse().expect("valid host architecture");
    fixture
        .queue
        .claim_matching(
            &selector,
            1,
            LIVE_LEASE,
            worker,
            &mut MatchCursor::default(),
            |job| job.id == id,
        )
        .await
        .expect("claim the requested job")
        .pop()
        .expect("job is ready to claim")
        .item
        .lease
}

async fn create_job(fixture: &Fixture, tx: &mut PgTransaction<'_>, package: &str) -> JobId {
    PgBuildJobs
        .create(
            tx,
            &fixture.epoch,
            NewBuildJob {
                recipe_type: None,
                recipe_max_jobs: None,
                target: &fixture.target,
                package_name: &package.parse().expect("valid package"),
                job_name: &format!("{package}-job"),
                srcmd5: &SRCMD5.parse().expect("valid source hash"),
                meta: "",
                meta_md5: &obsr_db::build::meta::meta_md5(""),
                verifymd5: None,
                rev: None,
                versrel: "1-1",
                bcnt: 1,
                reason: None,
                buildinfo: BUILDINFO,
                constraints: None,
                sign: false,
                dispatch_score: 0.0,
            },
        )
        .await
        .expect("create job with known dispatch inputs")
}

async fn soft_delete_project(conn: &mut PgConnection, target: &Target) {
    sqlx::query(
        "UPDATE projects SET deleted_at = clock_timestamp()
         WHERE id = (SELECT project_id FROM repositories WHERE id = $1)",
    )
    .bind(target.repository_id)
    .execute(conn)
    .await
    .expect("soft-delete the owning project");
}

async fn assert_active(
    conn: &mut PgConnection,
    target: &Target,
    package: &MultibuildName,
    expected: Option<JobAttempt>,
    state: BuildJobState,
) {
    assert_eq!(
        PgBuildJobs
            .active_for_package(conn, target, package)
            .await
            .expect("look up active job"),
        expected,
        "package {package} with job state {state:?}"
    );
}
