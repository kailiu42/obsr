#![cfg(feature = "testing")]

#[path = "common/active_grants.rs"]
mod active_grants;
#[path = "common/build_dispatch_claims.rs"]
mod build_dispatch_claims;
#[path = "common/build_dispatch_fencing.rs"]
mod build_dispatch_fencing;
#[path = "common/build_dispatch_reads.rs"]
mod build_dispatch_reads;
#[path = "common/build_job_transitions.rs"]
mod build_job_transitions;
#[path = "common/build_score_refresh.rs"]
mod build_score_refresh;
#[path = "common/failure_retry.rs"]
mod failure_retry;
#[path = "common/kill_building_job.rs"]
mod kill_building_job;
#[path = "common/paused_runtime.rs"]
mod paused_runtime;
#[path = "common/pricing_inputs.rs"]
mod pricing_inputs;
#[path = "common/reserved_claims.rs"]
mod reserved_claims;
#[path = "common/resource_telemetry.rs"]
mod resource_telemetry;
#[path = "common/transitions.rs"]
mod transitions;
#[path = "common/wait_reasons.rs"]
mod wait_reasons;

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use obsr_db::build::jobs::{
    BuildAssignment, BuildJobRepository, BuildJobSelector, BuildJobState, CancelMode,
    CancelOutcome, CancelScope, CommitStatus, FailureStage, ImportOwnership, JobAttempt, JobLease,
    MatchCursor, NewBuildJob, NewYoctoBuildJob, PgBuildJobQueue, PgBuildJobs, ResultFile,
    cancel_package_job, control_jobs, kill_building_job, lock_control_job, notify_sysrq,
};
use obsr_db::build::scheduling::{list_scheduled_for_scoring, list_target_jobs};
use obsr_db::build::{BuildError, ReaperEpoch, SchedulerEpoch, Target};
use obsr_db::dispatch::DispatchQueue;
use obsr_db::leader::{LeaderElector, Leadership};
use obsr_db::lease::Claim;
use obsr_db::sign::{
    PgSignTaskQueue, SignCompletion, SignDeferral, SignOutcome, SignTask, SignedFile, SignedFormat,
    SignedOutputs,
};
use obsr_db::testing::{TestDb, expire_build_job_lease};
use obsr_db::wakeup::{PgWakeupBus, Subscription, Topic, Wakeup, WakeupBus};
use obsr_model::types::{Attempt, BuildOutcome, JobId, Md5, MultibuildName, SrcMd5};
use obsr_model::yocto::{YoctoJobMode, YoctoJobSpec, YoctoSchemaVersion};
use serde_json::{Value, json};
use sqlx::postgres::PgTransaction;
use tokio::sync::Barrier;
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};

use paused_runtime::run_with_paused_queue_cleanup;

const LEASE: Duration = Duration::from_secs(30);
const DEADLINE: Duration = Duration::from_secs(5);
const SRCMD5: &str = "0123456789abcdef0123456789abcdef";
const JOB_META: &str = "abc\n";
const JOB_META_MD5: &str = "900150983cd24fb0d6963f7d28e17f72";
const SIGNING_FINGERPRINT: &str = "0123456789abcdef0123456789abcdef01234567";

#[tokio::test]
async fn yocto_jobs_are_typed_and_isolated_from_package_dispatch_and_import() {
    let fixture = Fixture::start().await;
    let pool = fixture.test.db().pool();
    let spec = YoctoJobSpec {
        version: YoctoSchemaVersion::V1,
        plan_id: 1,
        mode: YoctoJobMode::Batch,
        mode_reason: None,
        execution: Some(obsr_db::testing::yocto_execution()),
        inputs: Vec::new(),
        ignore_sstate: Vec::new(),
        check_disabled_units: vec!["recipe:variant".parse().expect("valid unit")],
    };
    let plan_digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        .parse()
        .expect("valid plan digest");
    let mut tx = fixture.begin().await;
    sqlx::query(
        "INSERT INTO repository_architectures (repository_id, arch, position) VALUES ($1, $2, 0)",
    )
    .bind(fixture.target.repository_id)
    .bind(fixture.target.arch.as_str())
    .execute(&mut *tx)
    .await
    .expect("configure Yocto target architecture");
    let new_job = NewYoctoBuildJob {
        target: &fixture.target,
        slot: 0,
        job_name: "batch",
        plan_digest: &plan_digest,
        task_spec: &spec,
        dispatch_score: 100.0,
    };
    let legacy = serde_json::from_str(r#"{"version":1,"plan_id":1,"mode":"batch"}"#)
        .expect("decode legacy Yocto spec");
    assert!(matches!(
        PgBuildJobs
            .create_yocto(
                &mut tx,
                &fixture.epoch,
                NewYoctoBuildJob {
                    task_spec: &legacy,
                    ..new_job
                }
            )
            .await,
        Err(BuildError::InvalidInput)
    ));
    let yocto = PgBuildJobs
        .create_yocto(&mut tx, &fixture.epoch, new_job)
        .await
        .expect("insert Yocto job");
    tx.commit().await.expect("publish Yocto job");
    assert!(
        !fixture
            .queue
            .has_claimable(&fixture.target.arch)
            .await
            .expect("check package queue")
    );

    let package = fixture.schedule("rpm", false).await;
    let mut tx = fixture.begin().await;
    let [job]: [_; 1] = list_target_jobs(&mut tx, &fixture.target)
        .await
        .expect("read mixed target through package scheduler")
        .try_into()
        .expect("exactly one package job");
    assert_eq!(job.job.id, package);
    let [scoring]: [_; 1] = list_scheduled_for_scoring(&mut tx, &fixture.target.arch)
        .await
        .expect("read package scoring candidates")
        .try_into()
        .expect("exactly one package scoring candidate");
    assert_eq!(scoring.id, package);
    let stored = PgBuildJobs
        .yocto_job(&mut tx, yocto)
        .await
        .expect("read typed Yocto job")
        .expect("Yocto job exists");
    assert_eq!(stored.task_spec, spec);
    assert_eq!(stored.target, fixture.target);
    assert_eq!(stored.repo_shard_id, fixture.shard);
    assert_eq!(stored.package_name, "_yocto_build:0");
    assert!(
        PgBuildJobs
            .yocto_job(&mut tx, package)
            .await
            .expect("read package job through Yocto API")
            .is_none()
    );
    assert!(
        PgBuildJobs
            .dispatch_inputs(&mut tx, yocto)
            .await
            .expect("read package authorization inputs for Yocto job")
            .is_none()
    );
    tx.commit().await.expect("end read transaction");

    let lease = fixture.claim_one().await.item.lease;
    assert_eq!(lease.job.id, package);
    assert!(
        fixture
            .queue
            .claim_matching(
                &selector("session"),
                1,
                LEASE,
                "worker",
                &mut MatchCursor::default(),
                |_| panic!("Yocto job reached the package matcher"),
            )
            .await
            .expect("scan package candidates")
            .is_empty()
    );

    // Assign through the shared row lifecycle, independently of the package dispatcher.
    sqlx::query(
        "UPDATE build_jobs SET state = 'dispatched', attempt = 1,
             lease_id = nextval('build_job_lease_seq'),
             lease_expires_at = clock_timestamp() + interval '30 seconds',
             worker_id = 'yocto', session_id = 'yocto-session', host_arch = arch,
             dispatched_at = clock_timestamp()
         WHERE id = $1",
    )
    .bind(yocto.get())
    .execute(pool)
    .await
    .expect("assign Yocto job");
    let mut tx = fixture.begin().await;
    let assigned = PgBuildJobs
        .yocto_job(&mut tx, yocto)
        .await
        .expect("read assigned Yocto job")
        .expect("Yocto job exists");
    tx.commit().await.expect("end read transaction");
    // Seed a finished Yocto row for the package import and purge assertions.
    // The Yocto commit tests exercise the real submission path with pinned units.
    sqlx::query(
        "UPDATE build_jobs SET state = 'finished', result = 'failed',
             manifest = '[]', manifest_digest = sha256('[]'::bytea),
             committed_lease_id = lease_id, committed_at = clock_timestamp(),
             finished_at = clock_timestamp(), lease_id = NULL, session_id = NULL,
             lease_expires_at = NULL WHERE id = $1",
    )
    .bind(assigned.job.id.get())
    .execute(pool)
    .await
    .expect("seed a finished Yocto job outside the package pipeline");
    fixture
        .commit(lease, &BuildOutcome::Failed, &[])
        .await
        .expect("commit package result");
    let mut tx = fixture.begin().await;
    let [import]: [_; 1] = PgBuildJobs
        .claim_imports(&mut tx, fixture.shard, 10)
        .await
        .expect("claim package results")
        .try_into()
        .expect("exactly one package result");
    assert_eq!(import.job, lease.job);
    assert!(matches!(
        PgBuildJobs.mark_imported(&mut tx, assigned.job).await,
        Err(BuildError::InvalidTransition)
    ));
    PgBuildJobs
        .mark_imported(&mut tx, lease.job)
        .await
        .expect("settle the package result");
    tx.commit().await.expect("commit package import");

    let mut tx = fixture.begin().await;
    assert_eq!(
        PgBuildJobs
            .yocto_job(&mut tx, yocto)
            .await
            .expect("read Yocto import state")
            .expect("Yocto job exists")
            .state,
        BuildJobState::Finished,
    );
    sqlx::query("UPDATE build_jobs SET state = 'failed', result = NULL WHERE id = $1")
        .bind(yocto.get())
        .execute(&mut *tx)
        .await
        .expect("simulate terminal Yocto failure awaiting settlement");
    let cutoff = sqlx::query_scalar("SELECT clock_timestamp() + interval '1 day'")
        .fetch_one(&mut *tx)
        .await
        .expect("read terminal cutoff");
    assert_eq!(
        PgBuildJobs
            .purge_terminal(&mut tx, cutoff)
            .await
            .expect("purge old terminal jobs"),
        1,
        "only the imported package job is safe to purge",
    );
    sqlx::query("INSERT INTO yocto_job_settlements (job_id, attempt) VALUES ($1, 1)")
        .bind(yocto.get())
        .execute(&mut *tx)
        .await
        .expect("settle lost Yocto job");
    assert_eq!(
        PgBuildJobs
            .purge_terminal(&mut tx, cutoff)
            .await
            .expect("purge settled Yocto job"),
        1,
    );
    tx.commit().await.expect("commit terminal cleanup");
    fixture.close().await;
}

#[tokio::test]
async fn import_claims_return_scheduled_source_checksums_and_meta() {
    let fixture = Fixture::start().await;
    let srcmd5 = SRCMD5.parse::<SrcMd5>().expect("valid source checksum");
    let other_srcmd5 = "fedcba9876543210fedcba9876543210"
        .parse::<SrcMd5>()
        .expect("valid second source checksum");
    let verifymd5 = "0123456789abcdef0123456789abcdef01234567"
        .parse::<SrcMd5>()
        .expect("valid Git object ID");
    let meta_md5 = JOB_META_MD5.parse().expect("valid meta checksum");
    let sources = [(&srcmd5, Some(&verifymd5)), (&other_srcmd5, None)];
    let mut attempts = Vec::new();
    for ((srcmd5, verifymd5), package) in sources.into_iter().zip(["verified", "unverified"]) {
        let package = package.parse().expect("valid package");
        let mut tx = fixture.begin().await;
        let id = PgBuildJobs
            .create(
                &mut tx,
                &fixture.epoch,
                NewBuildJob {
                    verifymd5,
                    ..fixture.new_job(&package, srcmd5, &meta_md5)
                },
            )
            .await
            .expect("create job with source checksums and meta");
        tx.commit().await.expect("schedule job");
        let lease = fixture.claim_one().await.item.lease;
        assert_eq!(lease.job.id, id);
        fixture
            .commit(lease, &BuildOutcome::Failed, &[])
            .await
            .expect("commit failed result");
        attempts.push(lease.job);
    }

    // Simulate a pre-migration job by inserting without either nullable column.
    let legacy_id = fixture.seed(1).await[0];
    let lease = fixture.claim_one().await.item.lease;
    assert_eq!(lease.job.id, JobId::new(legacy_id));
    fixture
        .commit(lease, &BuildOutcome::Failed, &[])
        .await
        .expect("commit a legacy job's result");

    let mut tx = fixture.begin().await;
    let imports = PgBuildJobs
        .claim_imports(&mut tx, fixture.shard, 10)
        .await
        .expect("claim failed results");
    let (legacy, current) = imports.split_last().expect("claim imports");
    assert_eq!(current.len(), sources.len());
    for ((import, attempt), (srcmd5, verifymd5)) in current.iter().zip(attempts).zip(sources) {
        assert_eq!(import.job, attempt);
        assert_eq!(&import.srcmd5, srcmd5);
        assert_eq!(import.verifymd5.as_ref(), verifymd5);
        assert_eq!(import.meta.as_deref(), Some(JOB_META));
        assert_eq!(import.meta_md5.as_ref(), Some(&meta_md5));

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
    assert_eq!(legacy.job, lease.job);
    assert_eq!(legacy.meta, None);
    assert_eq!(legacy.meta_md5, None);
    tx.rollback().await.expect("release imports");
    fixture.close().await;
}

#[tokio::test]
async fn create_rejects_a_checksum_of_different_meta() {
    let fixture = Fixture::start().await;
    let package = "wrong-meta".parse().expect("valid package");
    let srcmd5 = SRCMD5.parse().expect("valid source checksum");
    let wrong_md5 = SRCMD5.parse().expect("valid but mismatched MD5");
    let mut tx = fixture.begin().await;
    assert!(matches!(
        PgBuildJobs
            .create(
                &mut tx,
                &fixture.epoch,
                fixture.new_job(&package, &srcmd5, &wrong_md5),
            )
            .await,
        Err(BuildError::InvalidInput)
    ));
    tx.rollback().await.expect("end rejected insert");
    fixture.close().await;
}

#[tokio::test]
async fn database_requires_paired_job_meta_and_lowercase_checksum() {
    let fixture = Fixture::start().await;
    let id = fixture.schedule("meta-constraint", false).await;
    let uppercase = JOB_META_MD5.to_ascii_uppercase();
    for (meta, md5) in [
        (Some(JOB_META), None),
        (None, Some(JOB_META_MD5)),
        (Some(JOB_META), Some(uppercase.as_str())),
    ] {
        let error = sqlx::query("UPDATE build_jobs SET meta = $2, meta_md5 = $3 WHERE id = $1")
            .bind(id.get())
            .bind(meta)
            .bind(md5)
            .execute(fixture.test.db().pool())
            .await
            .expect_err("invalid job meta must not bypass the database constraint");
        assert_eq!(
            error.as_database_error().and_then(|db| db.constraint()),
            Some("build_jobs_meta_check"),
            "meta {meta:?}, checksum {md5:?}"
        );
    }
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
async fn building_jobs_are_sorted_and_scoped_to_the_exact_target() {
    let fixture = Fixture::start().await;
    fixture.schedule("zeta", false).await;
    let zeta = fixture.claim_one().await.item.lease;
    fixture.start_build(zeta).await;

    fixture.schedule("alpha:flavor", false).await;
    let first_alpha = fixture.claim_one().await.item.lease;
    let mut tx = fixture.begin().await;
    PgBuildJobs
        .release(&mut tx, first_alpha)
        .await
        .expect("release the first alpha attempt");
    tx.commit().await.expect("requeue alpha");
    let alpha = fixture.claim_one().await.item.lease;
    fixture.start_build(alpha).await;

    let other_repository = sqlx::query_scalar(
        "INSERT INTO repositories (project_id, name)
         SELECT project_id, 'other' FROM repositories WHERE id = $1 RETURNING id",
    )
    .bind(fixture.target.repository_id)
    .fetch_one(fixture.test.db().pool())
    .await
    .expect("create another repository");
    let arch = "aarch64".parse().expect("valid architecture");
    let other_leader = LeaderElector::new(fixture.test.db())
        .acquire(&SchedulerEpoch::election_name(&arch), "other-arch")
        .await
        .expect("elect scheduler for the other architecture")
        .expect("become scheduler for the other architecture");
    let other_epoch = SchedulerEpoch {
        arch,
        epoch: other_leader.epoch(),
    };
    let package = "alpha:flavor".parse().expect("valid package");
    let srcmd5 = SRCMD5.parse().expect("valid source hash");
    let meta_md5 = JOB_META_MD5.parse().expect("valid meta checksum");
    for (repository_id, epoch) in [
        (other_repository, &fixture.epoch),
        (fixture.target.repository_id, &other_epoch),
    ] {
        let target = Target {
            repository_id,
            arch: epoch.arch.clone(),
        };
        let mut tx = fixture.begin().await;
        let id = PgBuildJobs
            .create(
                &mut tx,
                epoch,
                NewBuildJob {
                    target: &target,
                    ..fixture.new_job(&package, &srcmd5, &meta_md5)
                },
            )
            .await
            .expect("create a job on the other target");
        tx.commit().await.expect("schedule the other target's job");
        let lease = fixture
            .queue
            .claim(
                &BuildJobSelector {
                    worker_incarnation: None,
                    arch: epoch.arch.clone(),
                    host_arch: epoch.arch.clone(),
                    ..selector("session")
                },
                1,
                LEASE,
                "worker",
            )
            .await
            .expect("claim work on the other target")
            .pop()
            .expect("the other target has a scheduled job")
            .item
            .lease;
        assert_eq!(lease.job.id, id);
        fixture.start_build(lease).await;
    }

    fixture.schedule("finished", false).await;
    let finished = fixture.claim_one().await.item.lease;
    fixture
        .commit(finished, &BuildOutcome::Succeeded, &[])
        .await
        .expect("finish a job without keeping it building");
    let dispatched = fixture.schedule("dispatched", false).await;
    assert_eq!(fixture.claim_one().await.item.lease.job.id, dispatched);
    fixture.schedule("scheduled", false).await;

    let mut conn = fixture.test.db().pool().acquire().await.expect("read jobs");
    let actual = PgBuildJobs
        .building_jobs(&mut conn, &fixture.target)
        .await
        .expect("list building jobs for the target");
    assert!(
        actual
            .iter()
            .map(|row| (row.package_name.as_str(), row.job))
            .eq([("alpha:flavor", alpha.job), ("zeta", zeta.job)]),
        "expected only this target's building attempts in package order, got {actual:?}"
    );
    drop(conn);
    drop(other_leader);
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
                matches_at.contains(&candidate.id.get())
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
async fn notify_sysrq_validates_the_attempt_and_preserves_a_space_key_on_commit() {
    let fixture = Fixture::start().await;
    fixture.schedule("sysrq", false).await;
    let lease = fixture.claim_one().await.item.lease;
    fixture.start_build(lease).await;

    let bus = PgWakeupBus::connect(fixture.test.db())
        .await
        .expect("start wakeup listener");
    let mut dispatch = bus
        .subscribe(&[Topic::Dispatch])
        .await
        .expect("subscribe to dispatch");
    let mut tx = fixture.begin().await;
    for invalid in [
        JobAttempt {
            id: JobId::new(0),
            ..lease.job
        },
        JobAttempt {
            id: JobId::new(-1),
            ..lease.job
        },
        undispatched(lease.job.id),
    ] {
        let result = notify_sysrq(&mut tx, invalid, "t".parse().expect("valid SysRq key")).await;
        assert!(
            matches!(result, Err(BuildError::InvalidInput)),
            "invalid SysRq attempt {invalid:?}: {result:?}"
        );
    }
    notify_sysrq(&mut tx, lease.job, " ".parse().expect("valid space key"))
        .await
        .expect("queue a SysRq hint");
    assert!(
        timeout(Duration::from_millis(100), dispatch.recv())
            .await
            .is_err(),
        "dispatch must not see the hint before commit"
    );
    tx.commit().await.expect("commit the SysRq hint");
    // Keep the wire expectation independent of the production codec.
    let expected = format!("sysrq:{}:{}: ", lease.job.id.get(), lease.job.attempt.get());
    expect_hint(&mut dispatch, &expected).await;
    drop(bus);
    fixture.close().await;
}

#[tokio::test]
async fn rejected_expired_renewal_releases_row_before_requeue() {
    let fixture = Fixture::start().await;
    let id = fixture.schedule("expired-renewal", false).await;
    let claim = fixture.claim_one().await;
    assert!(
        expire_build_job_lease(fixture.test.db().pool(), id)
            .await
            .expect("expire the claimed lease before renewal"),
        "the renewal test must expire the dispatched job {id:?}"
    );
    let (reaper, fence) = fixture.elect_reaper().await;

    let (paused_runtime, renewal) =
        run_with_paused_queue_cleanup(&fixture.test, move |db| async move {
            PgBuildJobQueue::new(&db).renew(&claim, LEASE).await
        })
        .await;
    assert!(
        matches!(renewal, Err(BuildError::Fenced)),
        "renewing the expired lease must return Fenced, got {renewal:?}"
    );
    assert_eq!(
        fixture
            .queue
            .requeue_expired(&fence, 1)
            .await
            .expect("requeue with the current reaper fence"),
        1,
        "the reaper must not skip the job after its renewal was rejected"
    );

    drop(paused_runtime);
    drop(reaper);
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
    assert!(fixture.cancellation_events(cancel).await.is_empty());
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
    fixture
        .assert_cancelled_event(cancel_lease.job, "cancel")
        .await;
    assert!(fixture.cancellation_events(retry).await.is_empty());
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
    tx.commit().await.expect("commit discard request");
    assert!(fixture.cancellation_events(id).await.is_empty());

    let mut tx = fixture.begin().await;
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
    fixture.assert_cancelled_event(lease.job, "release").await;
    fixture.close().await;
}

#[tokio::test]
async fn targeted_reap_emits_one_event_for_the_cancelled_attempt() {
    let fixture = Fixture::start().await;
    let id = fixture.schedule("targeted-reap", false).await;
    let lease = fixture.claim_one().await.item.lease;
    assert_eq!(lease.job.id, id);
    let mut tx = fixture.begin().await;
    assert_eq!(
        PgBuildJobs
            .cancel(&mut tx, &fixture.epoch, lease.job, CancelMode::Kill)
            .await
            .expect("request worker cancellation"),
        CancelOutcome::Requested {
            mode: CancelMode::Kill,
            changed: true,
        }
    );
    tx.commit().await.expect("commit cancellation request");
    assert!(fixture.cancellation_events(id).await.is_empty());
    assert!(
        expire_build_job_lease(fixture.test.db().pool(), id)
            .await
            .expect("expire the cancelled lease")
    );

    let (leader, epoch) = fixture.elect_reaper().await;
    let recovered = fixture
        .queue
        .reap(&epoch, &[lease])
        .await
        .expect("reap the cancelled lease");
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0].job, lease.job);
    assert_eq!(recovered[0].state, BuildJobState::Cancelled);
    assert_eq!(fixture.state(id).await, "cancelled");
    fixture
        .assert_cancelled_event(lease.job, "targeted-reap")
        .await;
    drop(leader);
    fixture.close().await;
}

#[tokio::test]
async fn cancel_package_waits_for_dispatch_and_requests_the_new_attempt() {
    let fixture = Fixture::start().await;
    let name = "concurrent:dispatch";
    let package = name.parse().expect("valid package");
    let id = fixture.schedule(name, false).await;
    let mut assign = fixture.begin().await;
    let assigned = sqlx::query(
        "UPDATE build_jobs SET state = 'dispatched', attempt = attempt + 1,
             lease_id = nextval('build_job_lease_seq'),
             lease_expires_at = clock_timestamp() + interval '30 seconds',
             worker_id = 'worker', session_id = 'session', host_arch = arch,
             dispatched_at = clock_timestamp()
         WHERE id = $1 AND state = 'scheduled'",
    )
    .bind(id.get())
    .execute(&mut *assign)
    .await
    .expect("leave a dispatch uncommitted");
    assert_eq!(assigned.rows_affected(), 1);

    let mut cancel = fixture.begin().await;
    let assign_pid = backend_pid(&mut assign).await;
    let cancel_pid = backend_pid(&mut cancel).await;
    let pool = fixture.test.db().pool();
    let (result, ()) = timeout(DEADLINE, async {
        tokio::join!(
            PgBuildJobs.cancel_package(
                &mut cancel,
                &fixture.epoch,
                &fixture.target,
                &package,
                CancelMode::Kill,
            ),
            async {
                // Observe the lock dependency before committing the bumped attempt.
                while !sqlx::query_scalar::<_, bool>("SELECT $1 = ANY(pg_blocking_pids($2))")
                    .bind(assign_pid)
                    .bind(cancel_pid)
                    .fetch_one(pool)
                    .await
                    .expect("inspect cancellation lock wait")
                {
                    sleep(Duration::from_millis(10)).await;
                }
                assign
                    .commit()
                    .await
                    .expect("commit the concurrent dispatch");
            }
        )
    })
    .await
    .expect("cancellation must wait for the dispatcher and then resume");
    let cancelled = result
        .expect("cancel the current attempt")
        .expect("the dispatched job remains runnable");
    assert_eq!(
        cancelled.job,
        JobAttempt {
            id,
            attempt: Attempt::new(1),
        }
    );
    assert_eq!(
        cancelled.outcome,
        CancelOutcome::Requested {
            mode: CancelMode::Kill,
            changed: true,
        }
    );
    cancel.commit().await.expect("commit cancellation request");
    let mut tx = fixture.begin().await;
    let job = PgBuildJobs
        .locate(&mut tx, id)
        .await
        .expect("read the dispatched job")
        .expect("the dispatched job still exists");
    assert_eq!(job.job, cancelled.job);
    assert_eq!(job.state, BuildJobState::Dispatched);
    assert_eq!(job.cancel_mode, Some(CancelMode::Kill));
    tx.commit().await.expect("finish reading the job");
    assert!(fixture.cancellation_events(id).await.is_empty());
    fixture.close().await;
}

#[tokio::test]
async fn dispatch_skips_a_job_while_cancel_package_holds_its_lock() {
    let fixture = Fixture::start().await;
    let name = "concurrent:cancel";
    let package = name.parse().expect("valid package");
    let id = fixture.schedule(name, false).await;
    for commit in [false, true] {
        let mut tx = fixture.begin().await;
        let cancelled = PgBuildJobs
            .cancel_package(
                &mut tx,
                &fixture.epoch,
                &fixture.target,
                &package,
                CancelMode::Kill,
            )
            .await
            .expect("cancel the scheduled job")
            .expect("the scheduled job is runnable");
        assert_eq!(cancelled.job, undispatched(id));
        assert_eq!(cancelled.outcome, CancelOutcome::Cancelled);
        if !commit {
            tx.rollback().await.expect("roll back package cancellation");
            assert_eq!(fixture.state(id).await, "scheduled");
            assert!(fixture.cancellation_events(id).await.is_empty());
            continue;
        }
        let claimed = timeout(
            DEADLINE,
            fixture
                .queue
                .claim(&selector("session"), 1, LEASE, "worker"),
        )
        .await
        .expect("dispatch must not wait on cancellation")
        .expect("claim available jobs");
        assert!(claimed.is_empty(), "dispatch must skip the locked job");
        tx.commit().await.expect("commit package cancellation");
    }
    assert_eq!(fixture.state(id).await, "cancelled");
    fixture.assert_cancelled_event(undispatched(id), name).await;

    let mut tx = fixture.begin().await;
    assert_eq!(
        PgBuildJobs
            .cancel_package(
                &mut tx,
                &fixture.epoch,
                &fixture.target,
                &package,
                CancelMode::Kill,
            )
            .await
            .expect("look for more runnable jobs"),
        None
    );
    tx.commit().await.expect("commit the no-op");
    fixture.assert_cancelled_event(undispatched(id), name).await;
    fixture.close().await;
}

#[tokio::test]
async fn cancel_live_package_skips_scheduled_and_requests_discard_for_live_attempts() {
    let fixture = Fixture::start().await;
    fixture.schedule("dispatched", false).await;
    let dispatched = fixture.claim_one().await.item.lease;
    fixture.schedule("building", false).await;
    let building = fixture.claim_one().await.item.lease;
    fixture.start_build(building).await;
    let mut tx = fixture.begin().await;
    assert_eq!(
        PgBuildJobs
            .cancel(&mut tx, &fixture.epoch, building.job, CancelMode::Kill)
            .await
            .expect("request kill before discard"),
        CancelOutcome::Requested {
            mode: CancelMode::Kill,
            changed: true,
        }
    );
    tx.commit().await.expect("commit the initial kill request");

    let scheduled = fixture.schedule("scheduled", false).await;
    let package = "scheduled".parse().expect("valid package");
    let bus = PgWakeupBus::connect(fixture.test.db())
        .await
        .expect("start wakeup listener");
    let mut dispatch = bus
        .subscribe(&[Topic::Dispatch])
        .await
        .expect("subscribe to cancellations");
    let mut tx = fixture.begin().await;
    let original = PgBuildJobs
        .locate(&mut tx, scheduled)
        .await
        .expect("read the scheduled job before cancellation");
    assert_eq!(
        PgBuildJobs
            .cancel_live_package(
                &mut tx,
                &fixture.epoch,
                &fixture.target,
                &package,
                CancelMode::Discard,
            )
            .await
            .expect("skip an undispatched job"),
        None
    );
    assert_eq!(
        PgBuildJobs
            .locate(&mut tx, scheduled)
            .await
            .expect("read the scheduled job after cancellation"),
        original,
        "a live-only request must leave scheduled work untouched"
    );
    tx.commit().await.expect("commit the skipped cancellation");

    for (package, lease, state) in [
        ("dispatched", dispatched, BuildJobState::Dispatched),
        ("building", building, BuildJobState::Building),
    ] {
        let package = package.parse().expect("valid package");
        for changed in [true, false] {
            let mut tx = fixture.begin().await;
            let cancelled = PgBuildJobs
                .cancel_live_package(
                    &mut tx,
                    &fixture.epoch,
                    &fixture.target,
                    &package,
                    CancelMode::Discard,
                )
                .await
                .expect("request discard of a live job")
                .expect("the live attempt is eligible");
            assert_eq!(cancelled.job, lease.job);
            assert_eq!(
                cancelled.outcome,
                CancelOutcome::Requested {
                    mode: CancelMode::Discard,
                    changed,
                },
                "discard {state:?} attempt {cancelled:?}"
            );
            tx.commit().await.expect("commit discard request");
            if changed {
                expect_hint(&mut dispatch, &format!("cancel:{}", lease.job.id.get())).await;
            }
        }

        let mut tx = fixture.begin().await;
        let job = PgBuildJobs
            .locate(&mut tx, lease.job.id)
            .await
            .expect("read the committed discard request")
            .expect("the live job still exists");
        assert_eq!(job.state, state);
        assert_eq!(job.cancel_mode, Some(CancelMode::Discard));
        tx.commit().await.expect("finish reading the job");
    }
    assert!(
        timeout(Duration::from_millis(100), dispatch.recv())
            .await
            .is_err(),
        "repeating a discard request must not emit another hint"
    );
    drop(bus);
    fixture.close().await;
}

#[tokio::test]
async fn control_jobs_filters_before_limiting_and_locks_only_the_selected_job() {
    let fixture = Fixture::start().await;
    let building = fixture.schedule("z-live", false).await;
    let lease = fixture.claim_one().await.item.lease;
    assert_eq!(lease.job.id, building);
    fixture.start_build(lease).await;
    let scheduled = fixture.schedule("a-scheduled", false).await;
    let queued_package = "a-scheduled".parse().expect("valid package");
    let live_package: MultibuildName = "z-live".parse().expect("valid package");
    let mut tx = fixture.begin().await;
    let preview = control_jobs(&mut tx, &fixture.target, None, &["building"], 1)
        .await
        .expect("query building jobs only");
    let [job] = preview.as_slice() else {
        panic!("expected one building job")
    };
    assert_eq!(job.package_name, live_package);
    assert_eq!(job.job, lease.job);
    assert_eq!(job.state, BuildJobState::Building);
    let packages = [live_package.clone()];
    let preview = control_jobs(
        &mut tx,
        &fixture.target,
        Some(&packages),
        &["scheduled", "building"],
        1,
    )
    .await
    .expect("query selected packages only");
    assert_eq!(preview.first().map(|job| job.job), Some(lease.job));
    assert_eq!(
        lock_control_job(&mut tx, &fixture.target, &live_package, scheduled)
            .await
            .expect("reject an ID belonging to a different package"),
        None
    );
    assert_eq!(
        lock_control_job(&mut tx, &fixture.target, &live_package, building)
            .await
            .expect("lock the selected job"),
        preview.into_iter().next()
    );
    let restarted = cancel_package_job(
        &mut tx,
        &fixture.epoch,
        &fixture.target,
        &live_package,
        building,
        CancelScope::Live,
        CancelMode::Discard,
    )
    .await
    .expect("request a restart for the exact building job")
    .expect("building job is eligible");
    assert_eq!(restarted.job, lease.job);
    assert_eq!(
        restarted.outcome,
        CancelOutcome::Requested {
            mode: CancelMode::Discard,
            changed: true,
        }
    );
    for (job, scope) in [
        (building, CancelScope::Runnable),
        (scheduled, CancelScope::Live),
    ] {
        assert_eq!(
            cancel_package_job(
                &mut tx,
                &fixture.epoch,
                &fixture.target,
                &queued_package,
                job,
                scope,
                CancelMode::Discard,
            )
            .await
            .expect("reject mismatched ID or state"),
            None
        );
    }
    let cancelled = cancel_package_job(
        &mut tx,
        &fixture.epoch,
        &fixture.target,
        &queued_package,
        scheduled,
        CancelScope::Runnable,
        CancelMode::Kill,
    )
    .await
    .expect("cancel the exact queued job")
    .expect("queued job is eligible");
    assert_eq!(cancelled.job.id, scheduled);
    assert_eq!(cancelled.outcome, CancelOutcome::Cancelled);
    assert_eq!(
        lock_control_job(&mut tx, &fixture.target, &queued_package, scheduled)
            .await
            .expect("exclude terminal jobs from acceptance"),
        None
    );
    tx.commit().await.expect("commit cancellation");
    fixture.close().await;
}

#[tokio::test]
async fn package_cancellation_fences_a_former_leader_and_a_leader_on_another_arch() {
    let mut fixture = Fixture::start().await;
    let live_id = fixture.schedule("fenced:live", false).await;
    let live = fixture.claim_one().await.item.lease;
    assert_eq!(live.job.id, live_id);
    fixture.start_build(live).await;
    let live_package = "fenced:live".parse().expect("valid package");
    let name = "fenced:cancel";
    let package = name.parse().expect("valid package");
    let id = fixture.schedule(name, false).await;
    let stale = fixture.epoch.clone();
    drop(fixture.leader);
    let elector = LeaderElector::new(fixture.test.db());
    fixture.leader = timeout(DEADLINE, async {
        loop {
            if let Some(leader) = elector
                .acquire(&SchedulerEpoch::election_name(&stale.arch), "successor")
                .await
                .expect("elect successor")
            {
                break leader;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("old leader relinquishes the election");
    fixture.epoch.epoch = fixture.leader.epoch();
    assert!(fixture.epoch.epoch > stale.epoch);

    let arch = "aarch64".parse().expect("valid architecture");
    let other_leader = elector
        .acquire(&SchedulerEpoch::election_name(&arch), "other-arch")
        .await
        .expect("elect scheduler for the other architecture")
        .expect("become scheduler for the other architecture");
    let wrong_arch = SchedulerEpoch {
        arch,
        epoch: other_leader.epoch(),
    };
    let read_job_versions = || {
        sqlx::query_scalar::<_, String>(
            "SELECT xmin::text FROM build_jobs WHERE id IN ($1, $2) ORDER BY id",
        )
        .bind(id.get())
        .bind(live_id.get())
        .fetch_all(fixture.test.db().pool())
    };
    let original = read_job_versions()
        .await
        .expect("read original tuple versions");
    for epoch in [&stale, &wrong_arch] {
        let mut tx = fixture.begin().await;
        let result = PgBuildJobs
            .cancel_package(&mut tx, epoch, &fixture.target, &package, CancelMode::Kill)
            .await;
        assert!(matches!(result, Err(BuildError::Fenced)), "{result:?}");
        let result = PgBuildJobs
            .cancel_live_package(
                &mut tx,
                epoch,
                &fixture.target,
                &live_package,
                CancelMode::Discard,
            )
            .await;
        assert!(matches!(result, Err(BuildError::Fenced)), "{result:?}");
        let result = cancel_package_job(
            &mut tx,
            epoch,
            &fixture.target,
            &live_package,
            live_id,
            CancelScope::Live,
            CancelMode::Discard,
        )
        .await;
        assert!(matches!(result, Err(BuildError::Fenced)), "{result:?}");
        let result =
            kill_building_job(&mut tx, epoch, &fixture.target, &live_package, live.job).await;
        assert!(matches!(result, Err(BuildError::Fenced)), "{result:?}");
        tx.commit().await.expect("commit the rejected cancellation");
    }
    assert_eq!(
        read_job_versions()
            .await
            .expect("read final tuple versions"),
        original,
        "fenced requests must not write to the job"
    );
    assert!(fixture.cancellation_events(id).await.is_empty());
    drop(other_leader);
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
    assert_eq!(imports[0].key_fingerprint, None);
    assert_eq!(imports[0].sign_attempt, None);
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
async fn import_reads_arch_and_apk_outputs_without_rewriting_the_worker_commit() {
    let fixture = Fixture::start().await;
    let pool = fixture.test.db().pool();
    let signer = PgSignTaskQueue::new(fixture.test.db());
    for (format, wrong_format, source_name, final_name) in [
        (
            SignedFormat::Arch,
            SignedFormat::Apk,
            "out-1-1-x86_64.pkg.tar.zst",
            "out-1-1-x86_64.pkg.tar.zst.sig",
        ),
        (
            SignedFormat::Apk,
            SignedFormat::Arch,
            "out-1-r0.apk",
            "out-1-r0.apk",
        ),
    ] {
        let manifest = [file("logfile"), file(source_name)];
        let (lease, first_task) = fixture.queue_signing("signed", &manifest).await;
        signer
            .defer(&first_task, SignDeferral::Shutdown)
            .await
            .expect("release the first signing attempt");
        let [task]: [_; 1] = signer
            .claim(&fixture.shard, 1, LEASE, "replacement-signer")
            .await
            .expect("reclaim signing")
            .try_into()
            .expect("one signing task");
        assert_eq!(task.id, first_task.id);
        assert_eq!(task.attempt.number(), first_task.attempt.number() + 1);
        let outputs = signed_outputs(&task, format, &manifest[1], final_name);
        assert!(
            signer
                .complete(
                    &task,
                    SignOutcome::Succeeded {
                        key_fingerprint: SIGNING_FINGERPRINT,
                    },
                )
                .await
                .is_err(),
            "legacy success must not bypass required {format:?} outputs",
        );
        let original: Vec<u8> =
            sqlx::query_scalar("SELECT manifest_digest FROM build_jobs WHERE id = $1")
                .bind(lease.job.id.get())
                .fetch_one(pool)
                .await
                .expect("read the committed manifest digest before signing");

        assert_eq!(
            signer
                .complete(
                    &task,
                    SignOutcome::SucceededWithOutputs {
                        key_fingerprint: SIGNING_FINGERPRINT,
                        outputs: &outputs,
                    },
                )
                .await
                .expect("complete signing"),
            SignCompletion::Succeeded,
        );
        assert_eq!(
            fixture
                .commit(lease, &BuildOutcome::Succeeded, &manifest)
                .await
                .expect("replay the original Worker commit"),
            CommitStatus::AlreadyCommitted,
        );
        let mut changed = manifest.clone();
        changed[1].size += 1;
        assert!(matches!(
            fixture
                .commit(lease, &BuildOutcome::Succeeded, &changed)
                .await,
            Err(BuildError::Conflict)
        ));

        let mut signing_lock = fixture.begin().await;
        sqlx::query("SELECT id FROM sign_tasks WHERE id = $1 FOR UPDATE")
            .bind(task.id)
            .execute(&mut *signing_lock)
            .await
            .expect("lock the successful signing task");
        let mut tx = fixture.begin().await;
        let [key]: [_; 1] = PgBuildJobs
            .discover_imports(&mut tx, fixture.shard, None, 2)
            .await
            .expect("discover the signed result")
            .try_into()
            .expect("exactly one finished build");
        let claimed = timeout(DEADLINE, PgBuildJobs.claim_import(&mut tx, &key))
            .await
            .expect("import must not wait for a signing task row lock")
            .expect("claim the signed result")
            .expect("the discovered result is still pending");
        assert_eq!(claimed.lease, lease);
        assert!(matches!(claimed.ownership, ImportOwnership::Ordinary));
        let import = claimed.import;
        signing_lock
            .rollback()
            .await
            .expect("release the signing task");
        assert_eq!(import.job, lease.job);
        assert_eq!(import.outcome, BuildOutcome::Succeeded);
        assert_eq!(import.manifest, manifest);
        assert_eq!(import.key_fingerprint.as_deref(), Some(SIGNING_FINGERPRINT));
        assert_eq!(import.sign_attempt, Some(task.attempt.number()));
        assert_eq!(
            import
                .signed_outputs(format)
                .expect("read matching signed outputs"),
            &outputs,
        );
        assert!(
            import.signed_outputs(wrong_format).is_err(),
            "reject signed outputs for the wrong repository format",
        );
        let after: Vec<u8> =
            sqlx::query_scalar("SELECT manifest_digest FROM build_jobs WHERE id = $1")
                .bind(lease.job.id.get())
                .fetch_one(&mut *tx)
                .await
                .expect("read the manifest digest after signing and replay");
        assert_eq!(after, original);
        PgBuildJobs
            .mark_imported(&mut tx, import.job)
            .await
            .expect("record a successful import");
        tx.commit().await.expect("commit the import");
    }
    fixture.close().await;
}

#[tokio::test]
async fn missing_corrupt_and_old_signing_outputs_are_rejected_per_import() {
    let fixture = Fixture::start().await;
    let pool = fixture.test.db().pool();
    let manifest = [file("out-1-r0.apk")];
    let signer = PgSignTaskQueue::new(fixture.test.db());
    let mut attempts = Vec::new();
    for package in [
        "deeply-nested",
        "missing",
        "malformed",
        "wrong-source",
        "wrong-sign-attempt",
        "old-build-attempt",
        "valid",
    ] {
        let (lease, task) = fixture.queue_signing(package, &manifest).await;
        let outputs = signed_outputs(&task, SignedFormat::Apk, &manifest[0], &manifest[0].name);
        assert_eq!(
            signer
                .complete(
                    &task,
                    SignOutcome::SucceededWithOutputs {
                        key_fingerprint: SIGNING_FINGERPRINT,
                        outputs: &outputs,
                    },
                )
                .await
                .expect("store valid signed outputs before simulating damaged history"),
            SignCompletion::Succeeded,
        );
        attempts.push(lease.job);
    }
    let [
        nested_job,
        missing_job,
        malformed_job,
        wrong_source_job,
        wrong_sign_job,
        old_job,
        valid_job,
    ]: [_; 7] = attempts.try_into().expect("seven import candidates");
    sqlx::query(
        "UPDATE sign_tasks SET signed_outputs = CASE job_id
             WHEN $1 THEN NULL
             WHEN $2 THEN '{\"files\": false}'::jsonb
             WHEN $3 THEN jsonb_set(signed_outputs, '{files,0,source_name}', '\"other.apk\"')
             WHEN $4 THEN jsonb_set(signed_outputs, '{sign_attempt}', to_jsonb(attempt + 1))
             WHEN $5 THEN jsonb_set(signed_outputs, '{files}',
                 (repeat('[', 130) || 'null' || repeat(']', 130))::jsonb)
             ELSE signed_outputs
         END WHERE job_id IN ($1, $2, $3, $4, $5)",
    )
    .bind(missing_job.id.get())
    .bind(malformed_job.id.get())
    .bind(wrong_source_job.id.get())
    .bind(wrong_sign_job.id.get())
    .bind(nested_job.id.get())
    .execute(pool)
    .await
    .expect("simulate missing, undecodable, and mismatched manifests");
    sqlx::query("UPDATE build_jobs SET attempt = attempt + 1 WHERE id = $1")
        .bind(old_job.id.get())
        .execute(pool)
        .await
        .expect("expose a successful task from an older build attempt");
    let current = JobAttempt {
        id: old_job.id,
        attempt: Attempt::new(old_job.attempt.get() + 1),
    };

    let rpm_manifest = [file("out.rpm")];
    let (rpm, task) = fixture.queue_signing("legacy-rpm", &rpm_manifest).await;
    assert_eq!(
        signer
            .complete(
                &task,
                SignOutcome::Succeeded {
                    key_fingerprint: SIGNING_FINGERPRINT,
                },
            )
            .await
            .expect("legacy RPM can still finish with only a fingerprint"),
        SignCompletion::Succeeded,
    );
    let mut tx = fixture.begin().await;
    let [
        nested,
        missing,
        malformed,
        wrong_source,
        wrong_sign,
        old,
        ready,
        legacy,
    ]: [_; 8] = PgBuildJobs
        .claim_imports(&mut tx, fixture.shard, 10)
        .await
        .expect("corrupt signing rows must not abort the batch")
        .try_into()
        .expect("no job silently disappears");
    assert_eq!(
        [
            nested.job,
            missing.job,
            malformed.job,
            wrong_source.job,
            wrong_sign.job,
            old.job,
            ready.job,
            legacy.job,
        ],
        [
            nested_job,
            missing_job,
            malformed_job,
            wrong_source_job,
            wrong_sign_job,
            current,
            valid_job,
            rpm.job,
        ],
    );
    assert_eq!(legacy.outcome, BuildOutcome::Succeeded);
    assert_eq!(legacy.manifest, rpm_manifest);
    assert_eq!(legacy.key_fingerprint.as_deref(), Some(SIGNING_FINGERPRINT));
    assert_eq!(legacy.sign_attempt, Some(task.attempt.number()));
    assert_eq!(
        missing.key_fingerprint.as_deref(),
        Some(SIGNING_FINGERPRINT)
    );
    assert_eq!(old.key_fingerprint, None);
    assert_eq!(old.sign_attempt, None);
    for import in [nested, missing, malformed, wrong_source, wrong_sign, old] {
        assert_eq!(import.manifest, manifest);
        assert!(
            matches!(
                import.signed_outputs(SignedFormat::Apk),
                Err(BuildError::InvalidSignedOutputs(_))
            ),
            "must not fall back to the unsigned manifest for {:?}",
            import.job,
        );
    }
    let outputs = ready
        .signed_outputs(SignedFormat::Apk)
        .expect("unrelated valid signed outputs remain available");
    assert_eq!(outputs.files[0].source_sha256, manifest[0].sha256);
    assert_ne!(outputs.files[0].sha256, manifest[0].sha256);
    PgBuildJobs
        .mark_imported(&mut tx, ready.job)
        .await
        .expect("import the valid job despite neighboring errors");
    tx.commit().await.expect("commit the valid import");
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
        let (_leader, epoch) = self.elect_reaper().await;
        self.queue.requeue_expired(&epoch, limit).await
    }

    async fn elect_reaper(&self) -> (Leadership, ReaperEpoch) {
        let leader = LeaderElector::new(self.test.db())
            .acquire(ReaperEpoch::ELECTION_NAME, "jobs-test")
            .await
            .expect("elect reaper")
            .expect("become reaper");
        let epoch = ReaperEpoch {
            epoch: leader.epoch(),
        };
        (leader, epoch)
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
        let package = package.parse().expect("valid package");
        let srcmd5 = SRCMD5.parse().expect("valid source hash");
        let meta_md5 = JOB_META_MD5.parse().expect("valid meta checksum");
        PgBuildJobs
            .create(
                tx,
                &self.epoch,
                NewBuildJob {
                    sign,
                    dispatch_score: score,
                    ..self.new_job(&package, &srcmd5, &meta_md5)
                },
            )
            .await
    }

    fn new_job<'data>(
        &'data self,
        package: &'data MultibuildName,
        srcmd5: &'data SrcMd5,
        meta_md5: &'data Md5,
    ) -> NewBuildJob<'data> {
        NewBuildJob {
            recipe_type: None,
            recipe_max_jobs: None,
            target: &self.target,
            package_name: package,
            job_name: package.as_str(),
            srcmd5,
            verifymd5: None,
            meta: JOB_META,
            meta_md5,
            rev: None,
            versrel: "1-1",
            bcnt: 1,
            reason: None,
            buildinfo: "<buildinfo/>",
            sign: false,
            dispatch_score: 0.0,
        }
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

    async fn queue_signing(
        &self,
        package: &str,
        manifest: &[ResultFile],
    ) -> (JobLease, Claim<SignTask>) {
        let id = self.schedule(package, true).await;
        let lease = self.claim_one().await.item.lease;
        assert_eq!(lease.job.id, id);
        assert_eq!(
            self.commit(lease, &BuildOutcome::Succeeded, manifest)
                .await
                .expect("commit and enqueue a result for signing"),
            CommitStatus::Accepted,
        );
        let [task]: [_; 1] = PgSignTaskQueue::new(self.test.db())
            .claim(&self.shard, 1, LEASE, "signer")
            .await
            .expect("claim signature")
            .try_into()
            .expect("one signature");
        assert_eq!(task.item.job_id, lease.job.id);
        (lease, task)
    }

    async fn start_build(&self, lease: JobLease) {
        let mut tx = self.begin().await;
        PgBuildJobs
            .mark_started(&mut tx, lease)
            .await
            .expect("start the claimed job");
        tx.commit().await.expect("commit the building state");
    }

    async fn state(&self, id: JobId) -> String {
        sqlx::query_scalar("SELECT state FROM build_jobs WHERE id = $1")
            .bind(id.get())
            .fetch_one(self.test.db().pool())
            .await
            .expect("fetch job state")
    }

    async fn cancellation_events(&self, id: JobId) -> Vec<(i16, Value)> {
        sqlx::query_as(
            "SELECT version, payload FROM events
             WHERE kind = 'build.cancelled' AND payload->>'job_id' = $1::bigint::text",
        )
        .bind(id.get())
        .fetch_all(self.test.db().pool())
        .await
        .expect("read job cancellation events")
    }

    async fn assert_cancelled_event(&self, job: JobAttempt, package: &str) {
        assert_eq!(
            self.cancellation_events(job.id).await,
            [(
                1,
                json!({
                    "project": "Test",
                    "repository": "standard",
                    "arch": self.target.arch.as_str(),
                    "package": package,
                    "job_id": job.id.get(),
                    "attempt": job.attempt.get(),
                }),
            )],
            "exactly one v1 cancellation event for {package}, {job:?}"
        );
    }

    async fn close(self) {
        drop(self.leader);
        self.test.close().await;
    }
}

async fn backend_pid(tx: &mut PgTransaction<'_>) -> i32 {
    sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut **tx)
        .await
        .expect("read transaction backend ID")
}

fn selector(session: &str) -> BuildJobSelector {
    let arch: obsr_model::types::Arch = "x86_64".parse().expect("valid architecture");
    BuildJobSelector {
        worker_incarnation: None,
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

fn signed_outputs(
    task: &Claim<SignTask>,
    format: SignedFormat,
    source: &ResultFile,
    final_name: &str,
) -> SignedOutputs {
    SignedOutputs {
        version: 1,
        format,
        sign_attempt: task.attempt.number(),
        files: vec![SignedFile {
            source_name: source.name.clone(),
            source_sha256: source.sha256.clone(),
            name: final_name.into(),
            size: 42,
            sha256: "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
                .parse()
                .expect("valid signed SHA-256"),
        }],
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
