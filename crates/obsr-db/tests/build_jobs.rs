#![cfg(feature = "testing")]

#[path = "common/build_dispatch_claims.rs"]
mod build_dispatch_claims;
#[path = "common/build_dispatch_fencing.rs"]
mod build_dispatch_fencing;
#[path = "common/build_dispatch_reads.rs"]
mod build_dispatch_reads;
#[path = "common/build_job_transitions.rs"]
mod build_job_transitions;
#[path = "common/transitions.rs"]
mod transitions;

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use obsr_db::build::jobs::{
    BuildAssignment, BuildJobRepository, BuildJobSelector, BuildJobState, CancelMode, CommitStatus,
    FailureStage, JobAttempt, JobLease, MatchCursor, NewBuildJob, PgBuildJobQueue, PgBuildJobs,
    ResultFile,
};
use obsr_db::build::{BuildError, ReaperEpoch, SchedulerEpoch, Target};
use obsr_db::dispatch::DispatchQueue;
use obsr_db::leader::{LeaderElector, Leadership};
use obsr_db::lease::Claim;
use obsr_db::sign::{PgSignTaskQueue, SignCompletion, SignOutcome};
use obsr_db::testing::{TestDb, expire_build_job_lease};
use obsr_db::wakeup::{PgWakeupBus, Subscription, Topic, Wakeup, WakeupBus};
use obsr_model::types::{Attempt, BuildOutcome, JobId, SrcMd5};
use sqlx::postgres::PgTransaction;
use tokio::sync::Barrier;
use tokio::task::JoinSet;
use tokio::time::timeout;

const LEASE: Duration = Duration::from_secs(30);
const DEADLINE: Duration = Duration::from_secs(5);
const SRCMD5: &str = "0123456789abcdef0123456789abcdef";

#[tokio::test]
async fn import_claims_return_the_scheduled_source_checksums() {
    let fixture = Fixture::start().await;
    let srcmd5 = SRCMD5.parse::<SrcMd5>().expect("valid source checksum");
    let other_srcmd5 = "fedcba9876543210fedcba9876543210"
        .parse::<SrcMd5>()
        .expect("valid second source checksum");
    let verifymd5 = "0123456789abcdef0123456789abcdef01234567"
        .parse::<SrcMd5>()
        .expect("valid Git object ID");
    let sources = [(&srcmd5, Some(&verifymd5)), (&other_srcmd5, None)];
    let mut attempts = Vec::new();
    for ((srcmd5, verifymd5), package) in sources.into_iter().zip(["verified", "unverified"]) {
        let mut tx = fixture.begin().await;
        let id = fixture
            .create_with_sources(&mut tx, package, 0.0, false, srcmd5, verifymd5)
            .await
            .expect("create job with source checksums");
        tx.commit().await.expect("schedule job");
        let lease = fixture.claim_one().await.item.lease;
        assert_eq!(lease.job.id, id);
        fixture
            .commit(lease, &BuildOutcome::Failed, &[])
            .await
            .expect("commit failed result without meta");
        attempts.push(lease.job);
    }

    let mut tx = fixture.begin().await;
    let imports = PgBuildJobs
        .claim_imports(&mut tx, fixture.shard, 10)
        .await
        .expect("claim failed results");
    assert_eq!(imports.len(), sources.len());
    for ((import, attempt), (srcmd5, verifymd5)) in imports.iter().zip(attempts).zip(sources) {
        assert_eq!(import.job, attempt);
        assert_eq!(&import.srcmd5, srcmd5);
        assert_eq!(import.verifymd5.as_ref(), verifymd5);

        let stored = sqlx::query_as::<_, (String, Option<String>)>(
            "SELECT srcmd5, verifymd5 FROM build_jobs WHERE id = $1",
        )
        .bind(attempt.id.get())
        .fetch_one(&mut *tx)
        .await
        .expect("read stored source checksums");
        assert_eq!(
            (
                import.srcmd5.as_str(),
                import.verifymd5.as_ref().map(SrcMd5::as_str)
            ),
            (stored.0.as_str(), stored.1.as_deref())
        );
    }
    tx.rollback().await.expect("release imports");
    fixture.close().await;
}

#[tokio::test]
async fn job_location_tracks_attempt_routing_and_purge() {
    let fixture = Fixture::start().await;
    let mut tx = fixture.begin().await;
    assert_eq!(
        PgBuildJobs
            .locate(&mut tx, JobId::new(1))
            .await
            .expect("look up missing job"),
        None
    );
    let id = fixture
        .create(&mut tx, "pkg:flavor", 0.0, false)
        .await
        .expect("create job");
    let scheduled = PgBuildJobs
        .locate(&mut tx, id)
        .await
        .expect("locate new job")
        .expect("scheduled job");
    assert_eq!(scheduled.job, undispatched(id));
    assert_eq!(scheduled.state, BuildJobState::Scheduled);
    assert_eq!(scheduled.target, fixture.target);
    assert_eq!(scheduled.package_name.as_str(), "pkg:flavor");
    assert_eq!(scheduled.repo_shard_id, fixture.shard);
    assert_eq!(scheduled.committed_lease_id, None);
    tx.commit().await.expect("schedule job");

    let lease = fixture.claim_one().await.item.lease;
    fixture
        .commit(lease, &BuildOutcome::Succeeded, &[])
        .await
        .expect("commit result");
    let mut tx = fixture.begin().await;
    let finished = PgBuildJobs
        .locate(&mut tx, id)
        .await
        .expect("locate result")
        .expect("finished job");
    assert_eq!(finished.job, lease.job);
    assert_eq!(finished.state, BuildJobState::Finished);
    assert_eq!(finished.committed_lease_id, Some(lease.lease_id));

    PgBuildJobs
        .mark_imported(&mut tx, lease.job)
        .await
        .expect("import result");
    let done = PgBuildJobs
        .locate(&mut tx, id)
        .await
        .expect("locate imported result")
        .expect("done job");
    assert_eq!(done.state, BuildJobState::Done);
    assert_eq!(done.committed_lease_id, Some(lease.lease_id));
    PgBuildJobs
        .purge_terminal(
            &mut tx,
            time::OffsetDateTime::now_utc() + Duration::from_secs(60),
        )
        .await
        .expect("purge imported job");
    assert_eq!(
        PgBuildJobs
            .locate(&mut tx, id)
            .await
            .expect("look up purged job"),
        None
    );
    tx.commit().await.expect("commit import and purge");
    fixture.close().await;
}

#[tokio::test]
async fn committed_lookup_picks_latest_unimported_attempt_for_exact_target_and_package() {
    let fixture = Fixture::start().await;
    let mut conn = fixture.test.db().pool().acquire().await.expect("read jobs");
    let package = "pkg:flavor".parse().expect("valid package");
    let target = &fixture.target;
    assert_eq!(
        PgBuildJobs
            .committed_for_package(&mut conn, target, &package)
            .await
            .expect("empty target"),
        None
    );

    let signed_id = fixture.schedule("pkg:flavor", true).await;
    let signing = fixture.claim_one().await.item.lease;
    let mut tx = fixture.begin().await;
    PgBuildJobs
        .mark_started(&mut tx, signing)
        .await
        .expect("start job");
    assert_eq!(
        PgBuildJobs
            .committed_for_package(&mut tx, target, &package)
            .await
            .expect("building is uncommitted"),
        None
    );
    tx.commit().await.expect("commit start");
    fixture
        .commit(signing, &BuildOutcome::Succeeded, &[])
        .await
        .expect("commit for signing");
    let location = PgBuildJobs
        .locate(&mut conn, signed_id)
        .await
        .expect("locate signing job")
        .expect("signing job exists");
    assert_eq!(location.state, BuildJobState::Signing);
    assert_eq!(location.committed_lease_id, Some(signing.lease_id));
    assert_eq!(
        PgBuildJobs
            .committed_for_package(&mut conn, target, &package)
            .await
            .expect("lookup signing"),
        Some(signing.job)
    );

    fixture.schedule("pkg:flavor", false).await;
    let finished = fixture.claim_one().await.item.lease;
    fixture
        .commit(finished, &BuildOutcome::Succeeded, &[])
        .await
        .expect("commit for import");
    assert_eq!(
        PgBuildJobs
            .committed_for_package(&mut conn, target, &package)
            .await
            .expect("prefer newest of two committed jobs"),
        Some(finished.job)
    );
    for other in [
        Target {
            repository_id: target.repository_id + 1,
            arch: target.arch.clone(),
        },
        Target {
            repository_id: target.repository_id,
            arch: "aarch64".parse().expect("other arch"),
        },
    ] {
        assert_eq!(
            PgBuildJobs
                .committed_for_package(&mut conn, &other, &package)
                .await
                .expect("other target"),
            None
        );
    }
    let other_package = "pkg".parse().expect("unflavored package");
    assert_eq!(
        PgBuildJobs
            .committed_for_package(&mut conn, target, &other_package)
            .await
            .expect("other package"),
        None
    );

    let mut tx = fixture.begin().await;
    PgBuildJobs
        .mark_imported(&mut tx, finished.job)
        .await
        .expect("import newer job");
    assert_eq!(
        PgBuildJobs
            .committed_for_package(&mut tx, target, &package)
            .await
            .expect("ignore done job"),
        Some(signing.job)
    );
    tx.commit().await.expect("commit import");

    fixture.schedule("pkg:flavor", false).await;
    let failed = fixture.claim_one().await.item.lease;
    fixture
        .commit(failed, &BuildOutcome::Succeeded, &[])
        .await
        .expect("commit unimportable result");
    let mut tx = fixture.begin().await;
    PgBuildJobs
        .mark_failed(&mut tx, failed.job, FailureStage::Import, "invalid header")
        .await
        .expect("fail import");
    assert_eq!(
        PgBuildJobs
            .committed_for_package(&mut tx, target, &package)
            .await
            .expect("ignore failed job"),
        Some(signing.job)
    );
    PgBuildJobs
        .cancel(&mut tx, &fixture.epoch, signing.job, CancelMode::Discard)
        .await
        .expect("cancel signing");
    assert_eq!(
        PgBuildJobs
            .committed_for_package(&mut tx, target, &package)
            .await
            .expect("ignore cancelled job"),
        None
    );
    tx.commit().await.expect("commit terminal transitions");
    drop(conn);
    fixture.close().await;
}

#[tokio::test]
async fn invalid_transitions_are_rejected_by_both_api_and_database() {
    let fixture = Fixture::start().await;
    let id = fixture.schedule("pkg", false).await;
    let mut tx = fixture.begin().await;
    assert!(matches!(
        PgBuildJobs.mark_imported(&mut tx, undispatched(id)).await,
        Err(BuildError::InvalidTransition)
    ));
    tx.rollback().await.expect("end rejected import");

    let error = sqlx::query("UPDATE build_jobs SET state = 'done' WHERE id = $1")
        .bind(id.get())
        .execute(fixture.test.db().pool())
        .await
        .expect_err("raw SQL must obey the state machine");
    assert_eq!(
        error
            .as_database_error()
            .and_then(|error| error.constraint()),
        Some("build_jobs_transition")
    );

    let lease = fixture.claim_one().await.item.lease;
    let mut tx = fixture.begin().await;
    PgBuildJobs
        .mark_started(&mut tx, lease)
        .await
        .expect("start dispatched job");
    assert!(matches!(
        PgBuildJobs.mark_started(&mut tx, lease).await,
        Err(BuildError::InvalidTransition)
    ));
    tx.commit().await.expect("commit start only once");
    assert_eq!(fixture.state(id).await, "building");
    for sql in [
        "UPDATE build_jobs SET attempt = attempt - 1 WHERE id = $1",
        "UPDATE build_jobs SET lease_id = lease_id - 1 WHERE id = $1",
    ] {
        let error = sqlx::query(sql)
            .bind(id.get())
            .execute(fixture.test.db().pool())
            .await
            .expect_err("raw SQL must not roll back a fencing token");
        assert_eq!(
            error
                .as_database_error()
                .and_then(|error| error.constraint()),
            Some("build_jobs_transition")
        );
    }
    fixture.close().await;
}

#[tokio::test]
async fn commit_fences_expiry_attempt_and_handover_and_deduplicates_the_result() {
    let fixture = Fixture::start().await;
    let id = fixture.schedule("pkg", false).await;
    let pool = fixture.test.db().pool();
    assert!(
        !expire_build_job_lease(pool, id)
            .await
            .expect("check undispatched lease expiry")
    );
    let first = fixture.claim_one().await.item.lease;
    assert!(
        expire_build_job_lease(pool, id)
            .await
            .expect("expire the dispatched lease")
    );
    let mut tx = fixture.begin().await;
    assert!(matches!(
        PgBuildJobs.mark_started(&mut tx, first).await,
        Err(BuildError::Fenced)
    ));
    assert!(matches!(
        PgBuildJobs.renew(&mut tx, first, LEASE).await,
        Err(BuildError::Fenced)
    ));
    assert!(matches!(
        PgBuildJobs.release(&mut tx, first).await,
        Err(BuildError::Fenced)
    ));
    assert!(matches!(
        PgBuildJobs
            .commit_result(&mut tx, first, &BuildOutcome::Succeeded, &[])
            .await,
        Err(BuildError::Fenced)
    ));
    assert!(matches!(
        PgBuildJobs
            .hand_over(&mut tx, first, "new-session", LEASE)
            .await,
        Err(BuildError::Fenced)
    ));
    tx.rollback().await.expect("end rejected expiry operations");
    assert_eq!(
        fixture
            .requeue_expired(1)
            .await
            .expect("recover expired attempt"),
        1
    );
    assert!(
        !expire_build_job_lease(pool, id)
            .await
            .expect("check reclaimed job has no lease")
    );

    let second = fixture.claim_one().await.item.lease;
    assert_eq!(second.job.attempt.get(), first.job.attempt.get() + 1);
    assert!(second.lease_id > first.lease_id);
    let mut tx = fixture.begin().await;
    assert!(matches!(
        PgBuildJobs
            .commit_result(
                &mut tx,
                JobLease {
                    job: first.job,
                    lease_id: second.lease_id
                },
                &BuildOutcome::Succeeded,
                &[],
            )
            .await,
        Err(BuildError::Fenced)
    ));
    let handed_over = PgBuildJobs
        .hand_over(&mut tx, second, "new-session", LEASE)
        .await
        .expect("transfer current attempt");
    let third = handed_over.lease;
    assert_eq!(third.job, second.job);
    assert!(third.lease_id > second.lease_id);
    let renewed = PgBuildJobs
        .renew(&mut tx, third, Duration::from_secs(60))
        .await
        .expect("renew new lease without replacing its generation");
    assert!(renewed.lease_expires_at > handed_over.lease_expires_at);
    assert!(matches!(
        PgBuildJobs
            .commit_result(&mut tx, second, &BuildOutcome::Succeeded, &[])
            .await,
        Err(BuildError::Fenced)
    ));
    tx.commit().await.expect("commit handover");

    let mut manifest = vec![file("logfile"), file("meta")];
    assert_eq!(
        fixture
            .commit(third, &BuildOutcome::Succeeded, &manifest)
            .await
            .expect("commit result"),
        CommitStatus::Accepted
    );
    manifest.reverse();
    assert_eq!(
        fixture
            .commit(third, &BuildOutcome::Succeeded, &manifest)
            .await
            .expect("retry result"),
        CommitStatus::AlreadyCommitted
    );
    assert!(matches!(
        fixture
            .commit(third, &BuildOutcome::Unchanged, &manifest)
            .await,
        Err(BuildError::Conflict)
    ));
    manifest[0].size += 1;
    assert!(matches!(
        fixture
            .commit(third, &BuildOutcome::Succeeded, &manifest)
            .await,
        Err(BuildError::Conflict)
    ));
    assert!(matches!(
        fixture.commit(second, &BuildOutcome::Succeeded, &[]).await,
        Err(BuildError::Fenced)
    ));
    fixture.close().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn eight_claimers_assign_each_of_a_thousand_jobs_once() {
    let fixture = Fixture::start().await;
    let expected: HashSet<_> = fixture.seed(1_000).await.into_iter().collect();
    let barrier = Arc::new(Barrier::new(8));
    let mut workers = JoinSet::new();
    for worker in 0..8 {
        let queue = fixture.queue.clone();
        let selector = selector(&format!("session-{worker}"));
        let barrier = Arc::clone(&barrier);
        workers.spawn(async move {
            let owner = format!("worker-{worker}");
            let mut leases = Vec::new();
            barrier.wait().await;
            loop {
                let batch = queue
                    .claim(&selector, 16, LEASE, &owner)
                    .await
                    .expect("claim work");
                if batch.is_empty() {
                    break;
                }
                leases.extend(batch.into_iter().map(|claim| claim.item.lease));
            }
            leases
        });
    }

    let mut jobs = HashSet::new();
    let mut generations = HashSet::new();
    while let Some(leases) = workers.join_next().await {
        for lease in leases.expect("claimer task") {
            assert!(
                jobs.insert(lease.job.id.get()),
                "duplicate claim for {:?}",
                lease.job
            );
            assert!(generations.insert(lease.lease_id), "reused lease ID");
            assert_eq!(lease.job.attempt.get(), 1);
        }
    }
    assert_eq!(jobs, expected);
    fixture.close().await;
}

#[tokio::test]
async fn matching_pages_past_an_incompatible_tied_score_prefix() {
    let fixture = Fixture::start().await;
    let ids = fixture.seed(135).await;
    let matches_at = [ids[128], ids[131]];
    let mut tx = fixture.begin().await;
    PgBuildJobs
        .update_dispatch_scores(
            &mut tx,
            &fixture.epoch,
            &[
                (JobId::new(ids[131]), -1.0),
                (JobId::new(ids[134]), -2.0),
                (JobId::new(ids[133]), -2.0),
            ],
        )
        .await
        .expect("reduce lower-priority scores");
    tx.commit().await.expect("commit reprioritization");
    sqlx::query("UPDATE build_jobs SET constraints = '<constraints/>' WHERE id = ANY($1)")
        .bind(&matches_at[..])
        .execute(fixture.test.db().pool())
        .await
        .expect("mark jobs compatible");
    let mut visited = Vec::new();
    let mut cursor = MatchCursor::default();
    let claimed = fixture
        .queue
        .claim_matching(
            &selector("session"),
            2,
            LEASE,
            "worker",
            &mut cursor,
            |candidate| {
                visited.push(candidate.id.get());
                candidate.constraints.as_deref() == Some("<constraints/>")
            },
        )
        .await
        .expect("find compatible work");
    assert_eq!(
        claimed.iter().map(|claim| claim.id).collect::<Vec<_>>(),
        matches_at
    );
    let expected = [&ids[..131], &ids[132..133], &ids[131..132]].concat();
    assert_eq!(
        visited, expected,
        "jobs must paginate by score then ID without gaps"
    );
    assert_eq!(
        fixture.state(JobId::new(ids[0])).await,
        "scheduled",
        "unmatched jobs must remain available to compatible workers"
    );
    fixture.close().await;
}

#[tokio::test]
async fn matching_resumes_past_the_scan_budget() {
    let fixture = Fixture::start().await;
    let ids = fixture.seed(4_097).await;
    let last = *ids.last().expect("seed compatible candidate");
    let selector = selector("session");
    let mut cursor = MatchCursor::default();
    let mut visited = 0;
    let missed = fixture
        .queue
        .claim_matching(&selector, 1, LEASE, "worker", &mut cursor, |candidate| {
            visited += 1;
            candidate.id.get() == last
        })
        .await
        .expect("bounded first scan");
    assert!(
        missed.is_empty(),
        "the compatible row lies beyond the first scan"
    );
    assert_eq!(
        visited,
        ids.len() - 1,
        "the first scan must stop at its budget"
    );

    let found = fixture
        .queue
        .claim_matching(&selector, 1, LEASE, "worker", &mut cursor, |candidate| {
            visited += 1;
            candidate.id.get() == last
        })
        .await
        .expect("resume past incompatible jobs");
    assert_eq!(found[0].id, last, "the last job must not starve");
    assert_eq!(
        visited,
        ids.len(),
        "resuming must not recheck the unchanged prefix"
    );
    fixture.close().await;
}

#[tokio::test]
async fn creation_notifies_on_commit_and_rejects_a_second_runnable_job() {
    let fixture = Fixture::start().await;
    let bus = PgWakeupBus::connect(fixture.test.db())
        .await
        .expect("start wakeup listener");
    let mut dispatch = bus
        .subscribe(&[Topic::Dispatch])
        .await
        .expect("subscribe to dispatch");
    let mut tx = fixture.begin().await;
    fixture
        .create(&mut tx, "abandoned", 0.0, false)
        .await
        .expect("insert rolled-back job");
    tx.rollback().await.expect("rollback job and hint");
    assert!(
        timeout(Duration::from_millis(100), dispatch.recv())
            .await
            .is_err()
    );
    let id = fixture.schedule("linked:flavor", false).await;
    expect_hint(&mut dispatch, "job:x86_64").await;

    let mut tx = fixture.begin().await;
    assert!(matches!(
        fixture.create(&mut tx, "linked:flavor", 0.0, false).await,
        Err(BuildError::Conflict)
    ));
    tx.rollback().await.expect("end duplicate insert");
    let lease = fixture.claim_one().await.item.lease;
    assert_eq!(lease.job.id, id);
    assert_eq!(
        fixture
            .commit(lease, &BuildOutcome::GenBuildReqs, &[])
            .await
            .expect("accept generated requirements"),
        CommitStatus::Accepted
    );
    expect_hint(&mut dispatch, &format!("import:{}", fixture.shard)).await;
    assert_ne!(fixture.schedule("linked:flavor", false).await, id);
    drop(bus);
    fixture.close().await;
}

#[tokio::test]
async fn expired_leases_requeue_unless_cancelled() {
    let fixture = Fixture::start().await;
    let retry = fixture.schedule("retry", false).await;
    let cancel = fixture.schedule("cancel", false).await;
    let bus = PgWakeupBus::connect(fixture.test.db())
        .await
        .expect("start wakeup listener");
    let mut dispatch = bus
        .subscribe(&[Topic::Dispatch])
        .await
        .expect("subscribe to cancellations");
    let retry_lease = fixture.claim_one().await.item.lease;
    let cancel_lease = fixture.claim_one().await.item.lease;
    assert_eq!((retry_lease.job.id, cancel_lease.job.id), (retry, cancel));
    let mut tx = fixture.begin().await;
    PgBuildJobs
        .cancel(
            &mut tx,
            &fixture.epoch,
            cancel_lease.job,
            CancelMode::Discard,
        )
        .await
        .expect("request worker cancellation");
    tx.commit().await.expect("commit cancellation request");
    expect_hint(&mut dispatch, &format!("cancel:{}", cancel.get())).await;
    assert_eq!(fixture.state(cancel).await, "dispatched");
    for id in [retry, cancel] {
        assert!(
            expire_build_job_lease(fixture.test.db().pool(), id)
                .await
                .expect("expire the claimed lease")
        );
    }
    assert_eq!(
        fixture
            .requeue_expired(2)
            .await
            .expect("recover expired leases"),
        2
    );
    assert_eq!(fixture.state(cancel).await, "cancelled");
    let recovered = fixture.claim_one().await.item.lease;
    assert_eq!(recovered.job.id, retry);
    assert!(recovered.lease_id > cancel_lease.lease_id);
    assert_eq!(
        recovered.job.attempt.get(),
        retry_lease.job.attempt.get() + 1
    );
    assert!(
        fixture
            .queue
            .claim(&selector("other"), 1, LEASE, "worker")
            .await
            .expect("check queue")
            .is_empty()
    );
    drop(bus);
    fixture.close().await;
}

#[tokio::test]
async fn releasing_cancelled_work_does_not_requeue_it() {
    let fixture = Fixture::start().await;
    let id = fixture.schedule("release", false).await;
    let lease = fixture.claim_one().await.item.lease;
    let mut tx = fixture.begin().await;
    PgBuildJobs
        .release(&mut tx, lease)
        .await
        .expect("release without a result");
    tx.commit().await.expect("requeue job");
    let lease = fixture.claim_one().await.item.lease;
    assert_eq!(lease.job.id, id);
    let mut tx = fixture.begin().await;
    PgBuildJobs
        .cancel(&mut tx, &fixture.epoch, lease.job, CancelMode::Discard)
        .await
        .expect("request discard");
    assert!(matches!(
        PgBuildJobs
            .commit_result(&mut tx, lease, &BuildOutcome::Succeeded, &[])
            .await,
        Err(BuildError::Fenced)
    ));
    PgBuildJobs
        .release(&mut tx, lease)
        .await
        .expect("release after discard");
    tx.commit().await.expect("settle cancellation");
    assert_eq!(fixture.state(id).await, "cancelled");
    fixture.close().await;
}

#[tokio::test]
async fn signed_results_are_atomically_queued_and_retries_survive_a_signing_failure() {
    let fixture = Fixture::start().await;
    let id = fixture.schedule("signed", true).await;
    let lease = fixture.claim_one().await.item.lease;
    let manifest = [file("out.rpm")];
    let mut tx = fixture.begin().await;
    PgBuildJobs
        .commit_result(&mut tx, lease, &BuildOutcome::Succeeded, &manifest)
        .await
        .expect("queue signature in the result transaction");
    tx.rollback().await.expect("rollback submission");
    assert_eq!(fixture.state(id).await, "dispatched");
    assert_eq!(
        fixture
            .commit(lease, &BuildOutcome::Succeeded, &manifest)
            .await
            .expect("accept resubmission"),
        CommitStatus::Accepted
    );
    assert_eq!(fixture.state(id).await, "signing");
    let shard: i64 = sqlx::query_scalar("SELECT repo_shard_id FROM sign_tasks WHERE job_id = $1")
        .bind(id.get())
        .fetch_one(fixture.test.db().pool())
        .await
        .expect("fetch queued signature");
    assert_eq!(shard, fixture.shard);

    let signer = PgSignTaskQueue::new(fixture.test.db());
    let task = signer
        .claim(&shard, 1, LEASE, "signer")
        .await
        .expect("claim job's signature")
        .pop()
        .expect("one pending signature");
    assert_eq!(task.item.job_id, id);
    assert_eq!(
        signer
            .complete(
                &task,
                SignOutcome::Failed {
                    error: "signer failed"
                }
            )
            .await
            .expect("record signing failure"),
        SignCompletion::Failed
    );
    assert_eq!(
        fixture
            .commit(lease, &BuildOutcome::Succeeded, &manifest)
            .await
            .expect("retry original result"),
        CommitStatus::AlreadyCommitted
    );
    let mut tx = fixture.begin().await;
    assert!(
        PgBuildJobs
            .claim_imports(&mut tx, shard + 1, 1)
            .await
            .expect("wrong shard")
            .is_empty()
    );
    let mut deleting = fixture.begin().await;
    sqlx::query("SELECT id FROM repositories WHERE id = $1 FOR UPDATE")
        .bind(fixture.target.repository_id)
        .execute(&mut *deleting)
        .await
        .expect("lock repository like a concurrent delete");
    let imports = timeout(DEADLINE, PgBuildJobs.claim_imports(&mut tx, shard, 1))
        .await
        .expect("do not wait on the locked repository")
        .expect("skip import in a locked repository");
    assert!(imports.is_empty());
    deleting.rollback().await.expect("release repository");
    let imports = PgBuildJobs
        .claim_imports(&mut tx, shard, 1)
        .await
        .expect("claim failed result");
    assert_eq!(imports[0].job, lease.job);
    assert_eq!(imports[0].outcome, BuildOutcome::Failed);
    assert_eq!(imports[0].manifest, manifest);
    let mut other = fixture.begin().await;
    assert!(
        PgBuildJobs
            .claim_imports(&mut other, shard, 1)
            .await
            .expect("skip locked import")
            .is_empty()
    );
    other.rollback().await.expect("end skipped import");
    tx.rollback().await.expect("release import");

    let cancelled = fixture.schedule("cancelled-sign", true).await;
    let lease = fixture.claim_one().await.item.lease;
    fixture
        .commit(lease, &BuildOutcome::Succeeded, &[])
        .await
        .expect("queue another signature");
    let mut tx = fixture.begin().await;
    PgBuildJobs
        .cancel(&mut tx, &fixture.epoch, lease.job, CancelMode::Discard)
        .await
        .expect("cancel job awaiting signature");
    tx.commit().await.expect("commit signing cancellation");
    let task_state: String = sqlx::query_scalar("SELECT state FROM sign_tasks WHERE job_id = $1")
        .bind(cancelled.get())
        .fetch_one(fixture.test.db().pool())
        .await
        .expect("fetch cancelled signature task");
    assert_eq!(
        task_state, "cancelled",
        "a pending signature must not outlive cancellation"
    );
    fixture.close().await;
}

#[tokio::test]
async fn a_bad_host_result_can_retry_without_losing_idempotency_or_the_fence() {
    let fixture = Fixture::start().await;
    let id = fixture.schedule("badhost", true).await;
    let lease = fixture.claim_one().await.item.lease;
    let manifest = [file("logfile")];
    assert_eq!(
        fixture
            .commit(lease, &BuildOutcome::BadHost, &manifest)
            .await
            .expect("accept badhost logs"),
        CommitStatus::Accepted
    );
    assert_eq!(fixture.state(id).await, "scheduled");
    assert_eq!(
        fixture
            .commit(lease, &BuildOutcome::BadHost, &manifest)
            .await
            .expect("retry badhost logs"),
        CommitStatus::AlreadyCommitted
    );
    let replacement = fixture
        .queue
        .claim(&selector("replacement"), 1, LEASE, "another-worker")
        .await
        .expect("retry on a different host")
        .pop()
        .expect("retry available")
        .item
        .lease;
    assert_eq!(replacement.job.id, id);
    assert_ne!(replacement.job.attempt, lease.job.attempt);
    assert!(matches!(
        fixture
            .commit(lease, &BuildOutcome::BadHost, &manifest)
            .await,
        Err(BuildError::Fenced)
    ));
    fixture.close().await;
}

struct Fixture {
    test: TestDb,
    target: Target,
    shard: i64,
    epoch: SchedulerEpoch,
    leader: Leadership,
    queue: PgBuildJobQueue,
}

impl Fixture {
    async fn start() -> Self {
        let test = TestDb::start().await;
        let (repository_id, shard) = sqlx::query_as::<_, (i64, i64)>(
            "WITH shards AS (
                 INSERT INTO storage_shards (kind, name, internal_url, external_url)
                 VALUES ('src', 'test', 'http://src.test', 'https://src.test'),
                        ('repo', 'test', 'http://repo.test', 'https://repo.test')
                 RETURNING id, kind
             ), project AS (
                 INSERT INTO projects (name, src_shard_id, repo_shard_id)
                 SELECT 'Test', src.id, repo.id FROM shards src, shards repo
                 WHERE src.kind = 'src' AND repo.kind = 'repo' RETURNING id, repo_shard_id
             ), repo AS (
                 INSERT INTO repositories (project_id, name)
                 SELECT id, 'standard' FROM project RETURNING id
             )
             SELECT repo.id, project.repo_shard_id FROM repo, project",
        )
        .fetch_one(test.db().pool())
        .await
        .expect("seed project and repository");
        let leader = LeaderElector::new(test.db())
            .acquire("scheduler:x86_64", "jobs-test")
            .await
            .expect("elect scheduler")
            .expect("become scheduler");
        let arch = selector("fixture").arch;
        let epoch = SchedulerEpoch {
            arch: arch.clone(),
            epoch: leader.epoch(),
        };
        let queue = PgBuildJobQueue::new(test.db());
        Self {
            test,
            target: Target {
                repository_id,
                arch,
            },
            shard,
            epoch,
            leader,
            queue,
        }
    }

    async fn requeue_expired(&self, limit: u32) -> Result<u64, BuildError> {
        let leader = LeaderElector::new(self.test.db())
            .acquire(ReaperEpoch::ELECTION_NAME, "jobs-test")
            .await
            .expect("elect reaper")
            .expect("become reaper");
        self.queue
            .requeue_expired(
                &ReaperEpoch {
                    epoch: leader.epoch(),
                },
                limit,
            )
            .await
    }

    async fn begin(&self) -> PgTransaction<'_> {
        self.test
            .db()
            .pool()
            .begin()
            .await
            .expect("begin test transaction")
    }

    async fn create(
        &self,
        tx: &mut PgTransaction<'_>,
        package: &str,
        score: f64,
        sign: bool,
    ) -> Result<JobId, BuildError> {
        self.create_with_sources(
            tx,
            package,
            score,
            sign,
            &SRCMD5.parse().expect("valid source hash"),
            None,
        )
        .await
    }

    async fn create_with_sources(
        &self,
        tx: &mut PgTransaction<'_>,
        package: &str,
        score: f64,
        sign: bool,
        srcmd5: &SrcMd5,
        verifymd5: Option<&SrcMd5>,
    ) -> Result<JobId, BuildError> {
        PgBuildJobs
            .create(
                tx,
                &self.epoch,
                NewBuildJob {
                    target: &self.target,
                    package_name: &package.parse().expect("valid package"),
                    job_name: package,
                    srcmd5,
                    verifymd5,
                    rev: None,
                    versrel: "1-1",
                    bcnt: 1,
                    reason: None,
                    buildinfo: "<buildinfo/>",
                    constraints: None,
                    sign,
                    dispatch_score: score,
                },
            )
            .await
    }

    async fn schedule(&self, package: &str, sign: bool) -> JobId {
        let mut tx = self.begin().await;
        let id = self
            .create(&mut tx, package, 0.0, sign)
            .await
            .expect("create job");
        tx.commit().await.expect("commit job");
        id
    }

    async fn seed(&self, count: i32) -> Vec<i64> {
        sqlx::query_scalar(
            "WITH jobs AS (
                 INSERT INTO build_jobs (repository_id, arch, package_name, repo_shard_id,
                     job_name, srcmd5, versrel, bcnt, buildinfo, epoch)
                 SELECT $1, $2, 'pkg-' || n, $3, 'job-' || n, $4, '1-1', 1, '<buildinfo/>', $5
                 FROM generate_series(1, $6) AS n
                 RETURNING id
             ) SELECT id FROM jobs ORDER BY id",
        )
        .bind(self.target.repository_id)
        .bind(self.target.arch.as_str())
        .bind(self.shard)
        .bind(SRCMD5)
        .bind(self.epoch.epoch)
        .bind(count)
        .fetch_all(self.test.db().pool())
        .await
        .expect("seed scheduled jobs")
    }

    async fn commit(
        &self,
        lease: JobLease,
        outcome: &BuildOutcome,
        manifest: &[ResultFile],
    ) -> Result<CommitStatus, BuildError> {
        let mut tx = self.begin().await;
        match PgBuildJobs
            .commit_result(&mut tx, lease, outcome, manifest)
            .await
        {
            Ok(status) => {
                tx.commit().await.expect("commit result transaction");
                Ok(status)
            }
            Err(error) => {
                tx.rollback().await.expect("rollback rejected result");
                Err(error)
            }
        }
    }

    async fn claim_one(&self) -> Claim<BuildAssignment> {
        self.queue
            .claim(&selector("session"), 1, LEASE, "worker")
            .await
            .expect("claim work")
            .pop()
            .expect("one ready job")
    }

    async fn state(&self, id: JobId) -> String {
        sqlx::query_scalar("SELECT state FROM build_jobs WHERE id = $1")
            .bind(id.get())
            .fetch_one(self.test.db().pool())
            .await
            .expect("fetch job state")
    }

    async fn close(self) {
        drop(self.leader);
        self.test.close().await;
    }
}

fn selector(session: &str) -> BuildJobSelector {
    let arch: obsr_model::types::Arch = "x86_64".parse().expect("valid architecture");
    BuildJobSelector {
        host_arch: arch.clone(),
        arch,
        session_id: session.into(),
    }
}

fn file(name: &str) -> ResultFile {
    ResultFile {
        name: name.into(),
        size: 7,
        md5: SRCMD5.parse().expect("valid file MD5"),
        sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
            .parse()
            .expect("valid file SHA-256"),
    }
}

fn undispatched(id: JobId) -> JobAttempt {
    JobAttempt {
        id,
        attempt: Attempt::new(0),
    }
}

async fn expect_hint(subscription: &mut impl Subscription, hint: &str) {
    assert_eq!(
        timeout(DEADLINE, subscription.recv())
            .await
            .expect("dispatch hint before deadline"),
        Some(Wakeup::Hint {
            topic: Topic::Dispatch,
            hint: hint.into()
        })
    );
}
