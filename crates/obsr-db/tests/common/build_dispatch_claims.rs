use std::sync::Arc;

use obsr_db::build::BuildError;
use obsr_db::build::jobs::{
    BuildJobRepository, CancelMode, CheckFormat, CommitStatus, FailureStage, FrozenCheck, JobLease,
    MatchCursor, PgBuildJobQueue, PgBuildJobs,
};
use obsr_db::build::workers::PgWorkers;
use obsr_db::dispatch::DispatchQueue;
use obsr_db::pool::{Db, DbOptions};
use obsr_db::testing::{expire_build_job_badhost, expire_build_job_lease};
use obsr_db::wakeup::{PgWakeupBus, Topic, WakeupBus};
use obsr_model::types::{
    BuildOutcome, ExecutionClass, GrantRecord, JobId, ResourceGrant, ResourceVector, SizingMode,
};
use tokio::sync::Barrier;
use tokio::task::JoinSet;

use super::{DEADLINE, Fixture, LEASE, expect_hint, selector};

pub(super) const RPM_DISABLED: &str = "<buildinfo>\r\n  <arch>x86_64</arch>\r\n\
    <file>recipe.spec</file><config>Type: spec</config><!-- café -->\r\n\
    <check>0</check>\r\n</buildinfo>\n";
const DEBIAN_DISABLED: &str =
    "<buildinfo><file>recipe.dsc</file><config>Type: dsc</config><check>0</check></buildinfo>";
const MALFORMED_XML: &str = "<buildinfo><file>recipe.spec</file><check>0</check></broken>";

#[tokio::test]
async fn priced_claims_project_frozen_check_policy_and_hide_invalid_payloads() {
    let fixture = Fixture::start().await;
    let cases = [
        (None, "<buildinfo/>", FrozenCheck::Enabled),
        (
            Some("spec"),
            "<buildinfo><file>recipe.spec</file><check>1</check></buildinfo>",
            FrozenCheck::Enabled,
        ),
        (
            Some("spec"),
            RPM_DISABLED,
            FrozenCheck::Disabled(CheckFormat::Rpm),
        ),
        (
            Some("dsc"),
            DEBIAN_DISABLED,
            FrozenCheck::Disabled(CheckFormat::Debian),
        ),
        (
            Some("arch"),
            "<buildinfo><file>PKGBUILD</file><config>Type: arch</config><check>0</check></buildinfo>",
            FrozenCheck::Disabled(CheckFormat::Arch),
        ),
        (
            Some("apk"),
            "<buildinfo><file>APKBUILD</file><config>Type: apk</config><check>0</check></buildinfo>",
            FrozenCheck::Disabled(CheckFormat::Alpine),
        ),
        (
            None,
            "<buildinfo><file/><specfile>legacy.spec</specfile><check>0</check></buildinfo>",
            FrozenCheck::Disabled(CheckFormat::Rpm),
        ),
        (
            Some("arch"),
            "<buildinfo><file>_service:obs_scm:PKGBUILD</file><specfile>legacy.spec</specfile><check>0</check></buildinfo>",
            FrozenCheck::Disabled(CheckFormat::Arch),
        ),
        (Some("dsc"), RPM_DISABLED, FrozenCheck::Invalid),
        (
            Some("unknown"),
            "<buildinfo><file>recipe.unknown</file><check>0</check></buildinfo>",
            FrozenCheck::Invalid,
        ),
        (Some("spec"), MALFORMED_XML, FrozenCheck::Invalid),
        (
            Some("spec"),
            "<buildinfo><file>recipe.spec</file><check>2</check></buildinfo>",
            FrozenCheck::Invalid,
        ),
    ];
    let ids = fixture.seed(i32::try_from(cases.len()).unwrap()).await;
    let mut eligible = Vec::new();
    for (&id, (recipe_type, buildinfo, check)) in ids.iter().zip(cases) {
        let id = JobId::new(id);
        set_frozen_payload(&fixture, id, recipe_type, buildinfo).await;
        if check != FrozenCheck::Invalid {
            eligible.push((id, check));
        }
    }

    let mut pages = 0;
    let claim = fixture
        .queue
        .claim_priced(
            &selector("frozen-check"),
            LEASE,
            "frozen-check-worker",
            &mut MatchCursor::default(),
            |page| {
                pages += 1;
                assert!(
                    page.iter()
                        .map(|candidate| (candidate.id, candidate.check))
                        .eq(eligible.iter().copied()),
                    "pricing saw the wrong jobs or check requirements: {page:?}",
                );
                None
            },
        )
        .await
        .expect("inspect scheduled check policies");
    assert!(claim.is_none());
    assert_eq!(pages, 1);
    assert_unassigned(&fixture, &ids).await;
    fixture.close().await;
}

#[tokio::test]
async fn priced_claim_skips_full_rejected_pages_and_keeps_retry_payload_frozen() {
    let fixture = Fixture::start().await;
    let ids = fixture.seed(129).await;
    let (&eligible, rejected) = ids.split_last().unwrap();
    let eligible = JobId::new(eligible);
    let (invalid, unsupported) = rejected.split_at(64);
    // The first page is wholly invalid. The next full page is valid but
    // requires Debian support. The RPM job ties both pages on score.
    sqlx::query(
        "UPDATE build_jobs
         SET dispatch_score = 100, buildinfo = $2, recipe_type = 'spec'
         WHERE id = ANY($1)",
    )
    .bind(&ids)
    .bind(MALFORMED_XML)
    .execute(fixture.test.db().pool())
    .await
    .expect("seed tied high-priority rows with invalid frozen XML");
    sqlx::query("UPDATE build_jobs SET buildinfo = $2, recipe_type = 'dsc' WHERE id = ANY($1)")
        .bind(unsupported)
        .bind(DEBIAN_DISABLED)
        .execute(fixture.test.db().pool())
        .await
        .expect("give the second page a check requirement the worker cannot meet");
    set_frozen_payload(&fixture, eligible, Some("spec"), RPM_DISABLED).await;

    let mut first = None;
    for (worker, attempt) in [("rpm-worker", 1), ("replacement-rpm-worker", 2)] {
        let mut rejected_pages = 0;
        let claim = tokio::time::timeout(
            DEADLINE,
            fixture.queue.claim_priced(
                &selector(worker),
                LEASE,
                worker,
                &mut MatchCursor::default(),
                |page| {
                    if let [job] = page
                        && job.check == FrozenCheck::Disabled(CheckFormat::Rpm)
                    {
                        assert_eq!(job.id, eligible);
                        return Some((job.id, rpm_grant()));
                    }
                    rejected_pages += 1;
                    assert!(
                        page.iter()
                            .map(|job| (job.id.get(), job.check))
                            .eq(unsupported
                                .iter()
                                .map(|&id| (id, FrozenCheck::Disabled(CheckFormat::Debian)))),
                        "pricing must skip the invalid page and expose only the Debian jobs: {page:?}",
                    );
                    None
                },
            ),
        )
        .await
        .expect("pricing advances past rejected pages")
        .expect("claim a compatible job")
        .expect("the tied RPM job must remain reachable");
        assert_eq!(rejected_pages, 1);
        assert_eq!(claim.item.lease.job.id, eligible);
        assert_eq!(claim.item.lease.job.attempt.get(), attempt);
        assert_eq!(claim.item.buildinfo, RPM_DISABLED);
        if let Some(first) = first {
            assert_ne!(claim.item.lease.lease_id, first);
        } else {
            first = Some(claim.item.lease.lease_id);
            assert_eq!(
                fixture
                    .commit(claim.item.lease, &BuildOutcome::BadHost, &[])
                    .await
                    .expect("requeue the assignment after a bad host"),
                CommitStatus::Accepted,
            );
        }
    }
    assert_unassigned(&fixture, invalid).await;
    assert_unassigned(&fixture, unsupported).await;
    fixture.close().await;
}

pub(super) async fn set_frozen_payload(
    fixture: &Fixture,
    id: JobId,
    recipe_type: Option<&str>,
    buildinfo: &str,
) {
    sqlx::query("UPDATE build_jobs SET buildinfo = $2, recipe_type = $3 WHERE id = $1")
        .bind(id.get())
        .bind(buildinfo)
        .bind(recipe_type)
        .execute(fixture.test.db().pool())
        .await
        .expect("set the scheduled job's frozen payload");
}

pub(super) async fn assert_unassigned(fixture: &Fixture, ids: &[i64]) {
    let unassigned: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM build_jobs
         WHERE id = ANY($1) AND state = 'scheduled' AND attempt = 0
           AND lease_id IS NULL AND lease_expires_at IS NULL AND resource_grant IS NULL",
    )
    .bind(ids)
    .fetch_one(fixture.test.db().pool())
    .await
    .expect("read scheduled jobs' attempt, lease, and grant");
    assert_eq!(
        usize::try_from(unassigned).expect("row count fits in usize"),
        ids.len(),
        "skipped jobs must stay scheduled without spending an attempt or publishing a lease or grant",
    );
}

fn rpm_grant() -> GrantRecord {
    GrantRecord {
        attempt: 0,
        pool: "pool".into(),
        mode: SizingMode::Enforce,
        actual: ResourceGrant {
            charged: ResourceVector {
                cpu_millis: 1_000,
                memory_bytes: 1 << 30,
                disk_bytes: 2 << 30,
            },
            jobs: 1,
            cpu_limit_millis: 1_000,
        },
        shadow: None,
        decision: None,
        recipe_type: "spec".into(),
        execution_class: ExecutionClass::Kvm,
    }
}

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
