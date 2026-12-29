#![cfg(feature = "testing")]

use std::time::Duration;

use obsr_db::build::jobs::{
    BuildJobRepository, FinishedYoctoImport, JobAttempt, JobLease, PgBuildJobs,
};
use obsr_db::build::{BuildError, SchedulerEpoch, Target};
use obsr_db::testing::TestDb;
use obsr_db::yocto::plans;
use obsr_db::yocto::results::{
    YoctoAppliedUnit, YoctoImportStart, YoctoResultState, YoctoWaveJob, begin_import,
    enqueue_precise_wave, enqueue_wave, import_committed, unit_artifacts,
};
use obsr_db::yocto::views::{
    HistorySource, HistorySources, UnitAttemptHistory, UnitAttemptStatus, ViewError,
    unit_attempt_history, unit_history,
};
use obsr_model::types::{Attempt, JobId, LeaseId, MultibuildName, Sha256};
use obsr_model::yocto::{
    YoctoBuildArtifact, YoctoBuildOutput, YoctoJobMode, YoctoJobSpec, YoctoSchemaVersion,
    YoctoUnitResult, YoctoUnitStatus,
};
use serde_json::{Value, json};
use sqlx::{PgPool, PgTransaction};
use time::OffsetDateTime;

const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const C: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const LEASE: LeaseId = LeaseId::new(71);

#[tokio::test]
async fn unit_artifacts_reads_only_the_requested_job_attempt_and_unit_in_path_order() {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let composition = Composition::seed(pool, "ArtifactReads").await;
    let plan = composition.plan(pool, &[("core", A), ("other", A)]).await;
    let mut conn = pool.acquire().await.expect("acquire the artifact reader");
    sqlx::query(
        "INSERT INTO yocto_unit_history (repository_id, arch, job_id, attempt, unit,
                                         plan_id, expected_signature, status)
         SELECT $1, $2, job_id, attempt, unit, $3, $4, 'succeeded'
         FROM (VALUES (71, 1, 'core'), (71, 1, 'other'), (71, 2, 'core'), (72, 1, 'core'))
              AS history(job_id, attempt, unit)",
    )
    .bind(composition.target.repository_id)
    .bind(composition.target.arch.as_str())
    .bind(plan)
    .bind(A)
    .execute(&mut *conn)
    .await
    .expect("seed history for the artifact owners");
    sqlx::query(
        "INSERT INTO yocto_import_artifacts (job_id, attempt, unit, path, sha256, size)
         VALUES (71, 1, 'core', 'deploy/z.bin', $1, 42),
                (71, 1, 'other', 'deploy/other.bin', $2, 12),
                (71, 2, 'core', 'deploy/a.bin', $2, 50),
                (72, 1, 'core', 'deploy/a.bin', $2, 60),
                (71, 1, 'core', 'deploy/a.bin', $1, 0),
                (71, 1, 'core', 'deploy/m.bin', $2, 5000000001)",
    )
    .bind(A)
    .bind(B)
    .execute(&mut *conn)
    .await
    .expect("seed shuffled artifact metadata");
    let job = JobAttempt {
        id: JobId::new(71),
        attempt: Attempt::new(1),
    };
    let core = unit("core");
    let artifacts = unit_artifacts(&mut conn, job, &core)
        .await
        .expect("read committed artifact metadata");
    assert_eq!(
        artifacts
            .iter()
            .map(|artifact| (
                artifact.path.as_str(),
                artifact.sha256.as_str(),
                artifact.size
            ))
            .collect::<Vec<_>>(),
        [
            ("deploy/a.bin", A, 0),
            ("deploy/m.bin", B, 5_000_000_001),
            ("deploy/z.bin", A, 42),
        ]
    );
    assert!(
        unit_artifacts(&mut conn, job, &unit("missing"))
            .await
            .expect("read artifacts for a missing unit")
            .is_empty()
    );
    for (id, attempt) in [(0, 1), (-1, 1), (71, u32::MAX)] {
        assert!(matches!(
            unit_artifacts(
                &mut conn,
                JobAttempt {
                    id: JobId::new(id),
                    attempt: Attempt::new(attempt),
                },
                &core,
            )
            .await,
            Err(BuildError::Fenced)
        ));
    }
}

#[tokio::test]
async fn discovery_is_shard_local_unlocked_and_rescans_late_smaller_jobs() {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let local = Composition::seed(pool, "Local").await;
    let other = Composition::seed(pool, "Other").await;
    let plan = local
        .plan(pool, &[("late", A), ("second", A), ("third", A)])
        .await;
    let jobs = local
        .enqueue(pool, plan, &[&["late"], &["second"], &["third"]])
        .await;
    let late = finish(pool, jobs[0], true).await;
    let second = finish(pool, jobs[1], false).await;
    let third = finish(pool, jobs[2], false).await;
    let other_plan = other.plan(pool, &[("remote", A)]).await;
    let remote = finish(
        pool,
        other.enqueue(pool, other_plan, &[&["remote"]]).await[0],
        false,
    )
    .await;
    let ordinary = ordinary_job(pool, &local, second).await;

    let mut blocker = pool.begin().await.expect("begin row locker");
    plans::request(&mut blocker, &local.target)
        .await
        .expect("lock the local target");
    sqlx::query("SELECT 1 FROM build_jobs WHERE id = $1 FOR UPDATE")
        .bind(second.id.get())
        .execute(&mut *blocker)
        .await
        .expect("lock the first discoverable job");
    let mut scan = pool.begin().await.expect("begin discovery");
    sqlx::query("SET LOCAL lock_timeout = '200ms'")
        .execute(&mut *scan)
        .await
        .expect("bound a discovery lock regression");
    let page = PgBuildJobs
        .finished_yocto_imports(&mut scan, local.shard, None, 1)
        .await
        .expect("discover the first job without waiting for the locked rows");
    assert_eq!(page.len(), 1);
    assert_candidate(&page[0], &local, second, "second");
    blocker.rollback().await.expect("unlock discovered job");

    sqlx::query("UPDATE build_jobs SET state = 'finished' WHERE id = $1")
        .bind(late.id.get())
        .execute(pool)
        .await
        .expect("finish signing after the first cursor passed this job");
    let page = PgBuildJobs
        .finished_yocto_imports(&mut scan, local.shard, Some(second.id), 1)
        .await
        .expect("discover the second page");
    assert_eq!(page.len(), 1);
    assert_candidate(&page[0], &local, third, "third");
    assert!(
        PgBuildJobs
            .finished_yocto_imports(&mut scan, local.shard, Some(third.id), 1)
            .await
            .expect("read the end of the local sweep")
            .is_empty()
    );
    let page = PgBuildJobs
        .finished_yocto_imports(&mut scan, local.shard, None, 3)
        .await
        .expect("restart the local sweep");
    assert_eq!(
        page.iter().map(|entry| entry.job).collect::<Vec<_>>(),
        [late, second, third]
    );
    let page = PgBuildJobs
        .finished_yocto_imports(&mut scan, other.shard, None, 3)
        .await
        .expect("discover only the other shard's work");
    assert_eq!(page.len(), 1);
    assert_candidate(&page[0], &other, remote, "remote");
    for limit in [0, 257] {
        assert!(matches!(
            PgBuildJobs
                .finished_yocto_imports(&mut scan, local.shard, None, limit)
                .await,
            Err(BuildError::InvalidInput)
        ));
    }
    scan.rollback().await.expect("close discovery transaction");

    let report = output(vec![succeeded("remote", A)], vec![]);
    let mut tx = pool.begin().await.expect("begin misrouted imports");
    for (shard, target, job) in [
        (local.shard, &other.target, remote),
        (other.shard, &local.target, second),
        (other.shard, &local.target, remote),
        (local.shard, &local.target, ordinary),
    ] {
        assert!(matches!(
            begin_import(&mut tx, shard, target, job, LEASE, &report).await,
            Err(BuildError::Fenced)
        ));
        assert!(matches!(
            import_committed(&mut tx, shard, target, job, LEASE).await,
            Err(BuildError::Fenced)
        ));
    }
    tx.rollback().await.expect("close misrouted imports");
    db.close().await;
}

#[tokio::test]
async fn racing_imports_and_receipt_checks_observe_only_committed_settlement() {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let composition = Composition::seed(pool, "Racing").await;
    let plan = composition.plan(pool, &[("core", A)]).await;
    let job = finish(
        pool,
        composition.enqueue(pool, plan, &[&["core"]]).await[0],
        false,
    )
    .await;
    let ordinary = ordinary_job(pool, &composition, job).await;
    let baseline = ordinary_state(pool, ordinary).await;
    let artifact = artifact("core", "deploy/core.bin");
    let report = output(vec![succeeded("core", A)], vec![artifact.clone()]);
    let changed = output(vec![succeeded("core", B)], vec![artifact.clone()]);
    let applied = [decision("core", YoctoResultState::Succeeded, Some(A), None)];

    let mut planner = pool.begin().await.expect("begin target locker");
    plans::request(&mut planner, &composition.target)
        .await
        .expect("lock the target before a concurrent importer");
    let mut importer = pool.begin().await.expect("begin blocked importer");
    let pid = backend_pid(&mut importer).await;
    let start_import = async {
        let start = composition.begin(&mut importer, job, &report).await;
        assert!(matches!(start, YoctoImportStart::Pending(_)));
        drop(start);
        importer.rollback().await.expect("close unapplied import");
    };
    let check_lock_order = async {
        wait_for_lock(&mut planner, pid).await;
        sqlx::query("SELECT 1 FROM build_jobs WHERE id = $1 FOR UPDATE NOWAIT")
            .bind(job.id.get())
            .execute(&mut *planner)
            .await
            .expect("an importer waiting on the target must not hold the job lock yet");
        planner
            .rollback()
            .await
            .expect("release target and job locks");
    };
    tokio::join!(start_import, check_lock_order);

    let mut first = pool.begin().await.expect("begin import to roll back");
    let mut recovery = pool.begin().await.expect("begin rollback recovery");
    let recovery_pid = backend_pid(&mut recovery).await;
    let YoctoImportStart::Pending(handle) = composition.begin(&mut first, job, &report).await
    else {
        panic!("unsettled import must be pending");
    };
    handle
        .apply(&applied, std::slice::from_ref(&artifact))
        .await
        .expect("apply before rollback");
    let check_rolled_back = async {
        let committed = import_committed(
            &mut recovery,
            composition.shard,
            &composition.target,
            job,
            LEASE,
        )
        .await
        .expect("check receipt after rollback");
        recovery
            .rollback()
            .await
            .expect("close recovery transaction");
        committed
    };
    let rollback = async {
        wait_for_lock(&mut first, recovery_pid).await;
        first.rollback().await.expect("roll back applied import");
    };
    let (committed, ()) = tokio::join!(check_rolled_back, rollback);
    assert!(
        !committed,
        "recovery must not observe a rolled-back receipt"
    );
    assert_eq!(
        settlement_state(pool, job).await,
        (0, 0, 0, 0, 0, "finished".into(), 1, 0)
    );
    assert_eq!(ordinary_state(pool, ordinary).await, baseline);

    let mut first = pool.begin().await.expect("begin winning import");
    let mut recovery = pool.begin().await.expect("begin receipt recovery");
    let mut replay = pool.begin().await.expect("begin replay race");
    let mut conflict = pool.begin().await.expect("begin conflict race");
    let pids = [
        backend_pid(&mut recovery).await,
        backend_pid(&mut replay).await,
        backend_pid(&mut conflict).await,
    ];
    let YoctoImportStart::Pending(handle) = composition.begin(&mut first, job, &report).await
    else {
        panic!("rolled-back import must still be pending");
    };
    assert!(handle.view().unit_results.is_empty());
    handle
        .apply(&applied, &[artifact])
        .await
        .expect("apply the winning import");
    let recover = async {
        assert!(
            import_committed(
                &mut recovery,
                composition.shard,
                &composition.target,
                job,
                LEASE
            )
            .await
            .expect("observe the winning receipt")
        );
        recovery.commit().await.expect("close recovery transaction");
    };
    let replay_same = async {
        assert!(matches!(
            composition.begin(&mut replay, job, &report).await,
            YoctoImportStart::Replay
        ));
        replay.commit().await.expect("close replay transaction");
    };
    let reject_conflict = async {
        assert!(matches!(
            begin_import(
                &mut conflict,
                composition.shard,
                &composition.target,
                job,
                LEASE,
                &changed
            )
            .await,
            Err(BuildError::Conflict)
        ));
        conflict
            .rollback()
            .await
            .expect("close conflict transaction");
    };
    let commit = async {
        for pid in pids {
            wait_for_lock(&mut first, pid).await;
        }
        first.commit().await.expect("commit the winning import");
    };
    tokio::join!(recover, replay_same, reject_conflict, commit);
    assert_eq!(
        settlement_state(pool, job).await,
        (1, 1, 1, 1, 1, "done".into(), 2, 1)
    );
    let history: (i64, i32, String, i64, String, Option<String>, String, Option<String>) =
        sqlx::query_as(
            "SELECT job_id, attempt, unit, plan_id, expected_signature, actual_signature, status, details
             FROM yocto_unit_history WHERE repository_id = $1 AND arch = $2",
        )
        .bind(composition.target.repository_id)
        .bind(composition.target.arch.as_str())
        .fetch_one(pool)
        .await
        .expect("read immutable Yocto unit history");
    assert_eq!(
        history,
        (
            job.id.get(),
            1,
            "core".into(),
            plan,
            A.into(),
            Some(A.into()),
            "succeeded".into(),
            None
        )
    );
    let stored_artifact: (i64, i32, String, String, String, i64) = sqlx::query_as(
        "SELECT job_id, attempt, unit, path, sha256, size FROM yocto_import_artifacts",
    )
    .fetch_one(pool)
    .await
    .expect("read committed output metadata");
    assert_eq!(
        stored_artifact,
        (
            job.id.get(),
            1,
            "core".into(),
            "deploy/core.bin".into(),
            B.into(),
            42
        )
    );
    let (version, payload): (i16, Value) =
        sqlx::query_as("SELECT version, payload FROM events WHERE kind = 'yocto.unit_settled'")
            .fetch_one(pool)
            .await
            .expect("read committed settlement event");
    assert_eq!(version, 1);
    assert_eq!(
        payload,
        json!({
            "repository_id": composition.target.repository_id,
            "arch": "x86_64",
            "job_id": job.id.get(),
            "attempt": 1,
            "unit": "core",
            "status": "succeeded"
        })
    );
    assert_eq!(ordinary_state(pool, ordinary).await, baseline);
    let mut conn = pool
        .acquire()
        .await
        .expect("acquire final discovery reader");
    assert!(
        PgBuildJobs
            .finished_yocto_imports(&mut conn, composition.shard, None, 1)
            .await
            .expect("scan after settlement")
            .is_empty()
    );
    drop(conn);
    db.close().await;
}

#[tokio::test]
async fn zero_adoption_can_replay_after_plan_pruning_and_recover_after_job_purge() {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let composition = Composition::seed(pool, "Pruned").await;
    let old = composition.plan(pool, &[("old", A)]).await;
    let job = finish(
        pool,
        composition.enqueue(pool, old, &[&["old"]]).await[0],
        false,
    )
    .await;
    let current = composition.plan(pool, &[("different", B)]).await;
    let failure = json!({"reason": "metadata unavailable"});
    sqlx::query("UPDATE yocto_plans SET blob_sha256 = NULL, failure = $2 WHERE id = $1")
        .bind(current)
        .bind(&failure)
        .execute(pool)
        .await
        .expect("record a failed current plan");
    let report = output(
        vec![succeeded("old", A)],
        vec![artifact("old", "deploy/old.bin")],
    );
    let mut tx = pool.begin().await.expect("begin zero-adoption settlement");
    let YoctoImportStart::Pending(handle) = composition.begin(&mut tx, job, &report).await else {
        panic!("the superseded job still needs settling");
    };
    assert_eq!(handle.view().pinned_plan.id, old);
    let current_plan = handle.view().current_plan.as_ref().expect("current plan");
    assert_eq!(current_plan.id, current);
    assert_eq!(current_plan.blob_sha256, None);
    assert_eq!(current_plan.failure.as_ref(), Some(&failure));
    handle
        .apply(&[], &[])
        .await
        .expect("settle without adopting results or outputs");
    tx.commit().await.expect("commit zero-adoption settlement");
    assert_eq!(
        settlement_state(pool, job).await,
        (0, 0, 0, 0, 1, "done".into(), 3, 1)
    );

    let mut tx = pool.begin().await.expect("begin plan pruning");
    assert_eq!(
        plans::prune(&mut tx, composition.target.repository_id, Some(1))
            .await
            .expect("prune the unreferenced plan"),
        1
    );
    tx.commit().await.expect("commit pruning");
    let mut tx = pool.begin().await.expect("begin post-prune replay");
    assert!(matches!(
        composition.begin(&mut tx, job, &report).await,
        YoctoImportStart::Replay
    ));
    assert!(
        import_committed(&mut tx, composition.shard, &composition.target, job, LEASE)
            .await
            .expect("find receipt without plan membership")
    );
    tx.commit().await.expect("close post-prune replay");
    assert_eq!(
        settlement_state(pool, job).await,
        (0, 0, 0, 0, 1, "done".into(), 3, 1)
    );

    let other = Composition::seed(pool, "WrongRoute").await;
    let mut tx = pool.begin().await.expect("begin terminal job purge");
    let cutoff = sqlx::query_scalar("SELECT clock_timestamp() + interval '1 day'")
        .fetch_one(&mut *tx)
        .await
        .expect("read terminal cutoff");
    assert_eq!(
        PgBuildJobs
            .purge_terminal(&mut tx, cutoff)
            .await
            .expect("purge the settled job"),
        1
    );
    tx.commit().await.expect("commit terminal job purge");

    let mut tx = pool.begin().await.expect("begin post-purge recovery");
    assert!(
        import_committed(&mut tx, composition.shard, &composition.target, job, LEASE)
            .await
            .expect("recover the committed zero-adoption import without a job")
    );
    assert!(matches!(
        begin_import(
            &mut tx,
            composition.shard,
            &composition.target,
            job,
            LEASE,
            &report
        )
        .await,
        Err(BuildError::Fenced)
    ));
    let stale = JobAttempt {
        attempt: Attempt::new(0),
        ..job
    };
    for (shard, target, attempt, lease) in [
        (composition.shard, &composition.target, stale, LEASE),
        (
            composition.shard,
            &composition.target,
            job,
            LeaseId::new(70),
        ),
        (other.shard, &composition.target, job, LEASE),
        (composition.shard, &other.target, job, LEASE),
    ] {
        assert!(matches!(
            import_committed(&mut tx, shard, target, attempt, lease).await,
            Err(BuildError::Fenced)
        ));
    }
    tx.commit().await.expect("close post-purge recovery");

    let state: (bool, bool, i64, i64) = sqlx::query_as(
        "SELECT EXISTS (SELECT FROM build_jobs WHERE id = $1),
                EXISTS (SELECT FROM yocto_job_settlements WHERE job_id = $1),
                requested_generation, settle_seq
         FROM yocto_targets WHERE repository_id = $2 AND arch = $3",
    )
    .bind(job.id.get())
    .bind(composition.target.repository_id)
    .bind(composition.target.arch.as_str())
    .fetch_one(pool)
    .await
    .expect("read job and replay receipt existence and target watermarks");
    assert_eq!(state, (false, false, 3, 1));
    db.close().await;
}

#[tokio::test]
async fn import_exposes_unreported_dependency_failure_and_records_batch_recovery() {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let composition = Composition::seed(pool, "Dependencies").await;
    // The caller's graph has two direct edges, consumer -> dep and consumer -> other.
    // The fixture plan only indexes unit identities and signatures; graph policy is outside DB.
    let units = &[("consumer", A), ("dep", B), ("other", A)];
    let plan = composition.plan(pool, units).await;
    let dependencies = finish(
        pool,
        composition.enqueue(pool, plan, &[&["dep", "other"]]).await[0],
        false,
    )
    .await;
    let report = output(
        vec![
            YoctoUnitResult {
                unit: unit("dep"),
                status: YoctoUnitStatus::Failed {
                    actual_signature: Some(signature(B)),
                    details: Some("compile failed".into()),
                },
            },
            succeeded("other", A),
        ],
        vec![],
    );
    let mut tx = pool.begin().await.expect("begin dependency import");
    let YoctoImportStart::Pending(handle) = composition.begin(&mut tx, dependencies, &report).await
    else {
        panic!("dependency batch must be pending");
    };
    let failure = decision(
        "dep",
        YoctoResultState::Failed,
        Some(B),
        Some("compile failed"),
    );
    let success = decision("other", YoctoResultState::Succeeded, Some(A), None);
    handle
        .apply(&[failure.clone(), success.clone()], &[])
        .await
        .expect("settle the dependency batch");
    tx.commit().await.expect("commit dependency results");

    let plan = composition.plan(pool, units).await;
    let consumer = finish(
        pool,
        composition.enqueue(pool, plan, &[&["consumer"]]).await[0],
        false,
    )
    .await;
    let report = output(
        vec![YoctoUnitResult {
            unit: unit("consumer"),
            status: YoctoUnitStatus::Blocked {
                dependency: unit("other"),
            },
        }],
        vec![],
    );
    let mut tx = pool.begin().await.expect("begin consumer-only import");
    let YoctoImportStart::Pending(handle) = composition.begin(&mut tx, consumer, &report).await
    else {
        panic!("consumer attempt must be pending");
    };
    let view = handle.view();
    assert_eq!(view.members.len(), 1);
    assert_eq!(view.members[0].unit, unit("consumer"));
    assert_eq!(view.current_plan.as_ref().expect("current plan").id, plan);
    let [failed, named] = view.unit_results.as_slice() else {
        panic!("expected the current-signature results of both direct dependencies");
    };
    assert_eq!(failed.job, dependencies);
    assert_eq!(failed.expected_signature, signature(B));
    assert_eq!(failed.result, failure);
    assert_eq!(named.expected_signature, signature(A));
    assert_eq!(named.result, success);
    let blocked = decision("consumer", YoctoResultState::Blocked, None, Some("dep"));
    handle
        .apply(std::slice::from_ref(&blocked), &[])
        .await
        .expect("apply a caller-confirmed block on an unreported direct dependency");
    tx.commit().await.expect("commit blocked consumer");

    let plan = composition.plan(pool, units).await;
    let batch = finish(
        pool,
        composition
            .enqueue(pool, plan, &[&["consumer", "dep"]])
            .await[0],
        false,
    )
    .await;
    let report = output(
        vec![
            YoctoUnitResult {
                unit: unit("consumer"),
                status: YoctoUnitStatus::Blocked {
                    dependency: unit("dep"),
                },
            },
            succeeded("dep", B),
        ],
        vec![],
    );
    let mut tx = pool.begin().await.expect("begin recovery batch import");
    let YoctoImportStart::Pending(handle) = composition.begin(&mut tx, batch, &report).await else {
        panic!("recovery batch must be pending");
    };
    let [stored_block, failed, _] = handle.view().unit_results.as_slice() else {
        panic!("expected the persisted block and both dependency results");
    };
    assert_eq!(stored_block.job, consumer);
    assert_eq!(stored_block.result, blocked);
    assert_eq!(failed.job, dependencies);
    assert_eq!(failed.result, failure);
    handle
        .apply(
            &[
                decision(
                    "consumer",
                    YoctoResultState::Failed,
                    None,
                    Some("blocking dependency dep is not failed"),
                ),
                decision("dep", YoctoResultState::Succeeded, Some(B), None),
            ],
            &[],
        )
        .await
        .expect("replace the historical failure with the same batch's recovery");
    tx.commit().await.expect("commit recovery batch");
    let latest: Vec<(String, String, i64)> =
        sqlx::query_as("SELECT unit, status, job_id FROM yocto_unit_results ORDER BY unit")
            .fetch_all(pool)
            .await
            .expect("read current results after recovery");
    assert_eq!(
        latest,
        [
            ("consumer".into(), "failed".into(), batch.id.get()),
            ("dep".into(), "succeeded".into(), batch.id.get()),
            ("other".into(), "succeeded".into(), dependencies.id.get()),
        ]
    );
    let history: Vec<(String, String, i64, Option<String>)> = sqlx::query_as(
        "SELECT unit, status, job_id, details FROM yocto_unit_history ORDER BY job_id, unit",
    )
    .fetch_all(pool)
    .await
    .expect("read all distinct attempts after recovery");
    assert_eq!(
        history,
        [
            (
                "dep".into(),
                "failed".into(),
                dependencies.id.get(),
                Some("compile failed".into())
            ),
            (
                "other".into(),
                "succeeded".into(),
                dependencies.id.get(),
                None
            ),
            (
                "consumer".into(),
                "blocked".into(),
                consumer.id.get(),
                Some("dep".into())
            ),
            (
                "consumer".into(),
                "failed".into(),
                batch.id.get(),
                Some("blocking dependency dep is not failed".into())
            ),
            ("dep".into(), "succeeded".into(), batch.id.get(), None),
        ]
    );
    // This older fixture context has no source pins. The import should keep
    // the timing and digest without claiming it can authorize the history.
    let mut conn = pool.acquire().await.expect("read incomplete history");
    let page = unit_history(
        &mut conn,
        composition.id,
        &composition.target,
        &unit("other"),
        None,
        1,
    )
    .await
    .expect("read the adopted success with incomplete context");
    let [row] = page.as_slice() else {
        panic!("one successful result");
    };
    let provenance = row.provenance.as_ref().expect("known attempt facts");
    assert_eq!(provenance.plan_digest, signature(B));
    assert_eq!(provenance.config_rev, None);
    assert_eq!(provenance.sources, None);
    for (name, job) in [("dep", dependencies), ("consumer", consumer)] {
        assert_eq!(
            unit_attempt_history(
                &mut conn,
                composition.id,
                &composition.target,
                &unit(name),
                job
            )
            .await
            .expect("look up the original failed or blocked attempt"),
            None,
            "{name} at {job:?}"
        );
    }
    drop(conn);
    db.close().await;
}

#[tokio::test]
async fn direct_success_context_survives_a_failure_under_new_inputs() {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let mut composition = Composition::seed(pool, "SuccessContext").await;
    let successful_context = composition.context;
    let groups: &[&[&str]] = &[&["recipe"]];
    let first = composition.plan(pool, &[("recipe", A)]).await;
    let job = composition.enqueue(pool, first, groups).await[0];
    let job = finish(pool, job, false).await;
    let report = output(vec![succeeded("recipe", A)], vec![]);
    let mut tx = pool.begin().await.unwrap();
    let YoctoImportStart::Pending(handle) = composition.begin(&mut tx, job, &report).await else {
        panic!("first result must be pending");
    };
    handle
        .apply(
            &[decision(
                "recipe",
                YoctoResultState::Succeeded,
                Some(A),
                None,
            )],
            &[],
        )
        .await
        .unwrap();
    let history = plans::dispatch_history(&mut tx, &composition.target, successful_context)
        .await
        .unwrap();
    assert_eq!(history.last_success_context_id, Some(successful_context));
    composition.context = obsr_db::yocto::tasks::store_context(
        &mut tx,
        &composition.target,
        &signature(C),
        &json!({"changed": true}),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let second = composition.plan(pool, &[("recipe", B)]).await;
    let job = composition.enqueue(pool, second, groups).await[0];
    let job = finish(pool, job, false).await;
    let report = output(
        vec![YoctoUnitResult {
            unit: unit("recipe"),
            status: YoctoUnitStatus::Failed {
                actual_signature: Some(signature(B)),
                details: None,
            },
        }],
        vec![],
    );
    let mut tx = pool.begin().await.unwrap();
    let YoctoImportStart::Pending(handle) = composition.begin(&mut tx, job, &report).await else {
        panic!("later failure must be pending");
    };
    handle
        .apply(
            &[decision("recipe", YoctoResultState::Failed, Some(B), None)],
            &[],
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let mut conn = pool.acquire().await.unwrap();
    let history = plans::dispatch_history(&mut conn, &composition.target, composition.context)
        .await
        .unwrap();
    assert_eq!(history.last_success_context_id, Some(successful_context));
    drop(conn);
    db.close().await;
}

#[tokio::test]
async fn successful_flavors_keep_original_import_proof_after_retention() {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let mut composition = Composition::seed(pool, "History").await;
    let tool = history_source(pool, &composition, "Tool", "", A).await;
    let core = history_source(pool, &composition, "Core", "", A).await;
    let original = history_source(pool, &composition, "Layer", "layers/demo", A).await;
    let extra = history_source(pool, &composition, "ZExtra", "", C).await;
    // The input order differs from both name and snapshot ID order.
    let old_context = history_context(
        pool,
        &composition,
        &tool,
        &core,
        &[(&extra, None), (&original, Some("layers/demo"))],
        C,
        1,
    )
    .await;
    composition.context = old_context;
    let units = [
        ("image:small", A),
        ("image:large", A),
        ("image:broken", A),
        ("image:staged", A),
        ("image:stale", A),
    ];
    let old = composition.plan(pool, &units).await;
    sqlx::query(
        "UPDATE yocto_plan_units SET recipe_path = CASE WHEN unit = 'image:large'
             THEN 'layers/demo-other/recipes/core.bb' ELSE 'layers/demo/recipes/core.bb' END
         WHERE plan_id = $1",
    )
    .bind(old)
    .execute(pool)
    .await
    .expect("pin the original recipe under the snapshot subdir");
    let id = composition
        .enqueue(
            pool,
            old,
            &[&[
                "image:small",
                "image:large",
                "image:broken",
                "image:staged",
                "image:stale",
            ]],
        )
        .await[0];
    let first_lease = JobLease {
        job: JobAttempt {
            id,
            attempt: Attempt::new(1),
        },
        lease_id: LeaseId::new(70),
    };
    let mut tx = pool.begin().await.expect("begin first assignment");
    dispatch_fixture(&mut tx, first_lease).await;
    PgBuildJobs
        .release(&mut tx, first_lease)
        .await
        .expect("release the first attempt for retry");
    tx.commit().await.expect("commit first attempt release");
    let job = finish_attempt(pool, id, false, 2).await;
    let finished: OffsetDateTime =
        sqlx::query_scalar("SELECT finished_at FROM build_jobs WHERE id = $1")
            .bind(id.get())
            .fetch_one(pool)
            .await
            .expect("read the worker's actual finish time");

    // A new live owner of the layer's name must never stand in for the
    // archived owner of the original job's snapshot.
    sqlx::query("UPDATE projects SET deleted_at = clock_timestamp() WHERE id = $1")
        .bind(original.project_id)
        .execute(pool)
        .await
        .expect("archive the original layer");
    let replacement = history_source(pool, &composition, "Layer", "layers/demo", B).await;
    composition.context = history_context(
        pool,
        &composition,
        &tool,
        &core,
        &[(&replacement, Some("layers/demo")), (&extra, None)],
        B,
        2,
    )
    .await;
    let current = composition.plan(pool, &units[..4]).await;
    sqlx::query("UPDATE yocto_plans SET blob_sha256 = $2 WHERE id = $1")
        .bind(current)
        .bind(A)
        .execute(pool)
        .await
        .expect("give the current plan a different graph digest");

    let report = output(
        vec![
            succeeded("image:small", A),
            succeeded("image:large", A),
            succeeded("image:staged", A),
            succeeded("image:stale", A),
            YoctoUnitResult {
                unit: unit("image:broken"),
                status: YoctoUnitStatus::Failed {
                    actual_signature: None,
                    details: Some("compile failed".into()),
                },
            },
        ],
        vec![
            artifact("image:small", "deploy/small.bin"),
            artifact("image:staged", "deploy/staged.bin"),
        ],
    );
    let mut tx = pool.begin().await.expect("begin partial adoption");
    assert!(matches!(
        begin_import(
            &mut tx,
            composition.shard,
            &composition.target,
            first_lease.job,
            first_lease.lease_id,
            &report
        )
        .await,
        Err(BuildError::Fenced)
    ));
    let YoctoImportStart::Pending(handle) = composition.begin(&mut tx, job, &report).await else {
        panic!("the retried attempt is ready to import");
    };
    assert_eq!(handle.view().pinned_plan.id, old);
    assert_eq!(
        handle.view().current_plan.as_ref().map(|plan| plan.id),
        Some(current)
    );
    handle
        .apply(
            &[
                decision("image:small", YoctoResultState::Succeeded, Some(A), None),
                decision("image:large", YoctoResultState::Succeeded, Some(A), None),
                decision("image:broken", YoctoResultState::Failed, None, None),
                decision("image:staged", YoctoResultState::Finished, Some(A), None),
            ],
            &report.artifacts,
        )
        .await
        .expect("import the compatible flavors and the failed result");
    tx.commit().await.expect("commit partial adoption");

    let successor = composition.plan(pool, &[("image:staged", A)]).await;
    let later = finish(
        pool,
        composition
            .enqueue(pool, successor, &[&["image:staged"]])
            .await[0],
        false,
    )
    .await;
    let failed_report = output(
        vec![YoctoUnitResult {
            unit: unit("image:staged"),
            status: YoctoUnitStatus::Failed {
                actual_signature: Some(signature(A)),
                details: None,
            },
        }],
        vec![],
    );
    let mut tx = pool.begin().await.expect("begin the superseding import");
    let YoctoImportStart::Pending(handle) = composition.begin(&mut tx, later, &failed_report).await
    else {
        panic!("the newer attempt is ready to import");
    };
    handle
        .apply(
            &[decision(
                "image:staged",
                YoctoResultState::Failed,
                Some(A),
                None,
            )],
            &[],
        )
        .await
        .expect("supersede the finished result with a failed attempt");
    tx.commit().await.expect("commit the superseding import");

    let mut conn = pool.acquire().await.expect("read imported history");
    let small = unit("image:small");
    let staged = unit("image:staged");
    let latest: (i64, i32, i64, String, String) = sqlx::query_as(
        "SELECT job_id, job_attempt, plan_id, status, expected_signature FROM yocto_unit_results
         WHERE repository_id = $1 AND arch = $2 AND unit = $3",
    )
    .bind(composition.target.repository_id)
    .bind(composition.target.arch.as_str())
    .bind(staged.as_str())
    .fetch_one(&mut *conn)
    .await
    .expect("read the superseding mutable result");
    assert_eq!(
        latest,
        (later.id.get(), 1, successor, "failed".into(), A.into())
    );
    let page = unit_history(
        &mut conn,
        composition.id,
        &composition.target,
        &small,
        None,
        10,
    )
    .await
    .expect("read the exact flavor");
    let [row] = page.as_slice() else {
        panic!("one matching history row");
    };
    assert_eq!(row.job, job);
    assert_eq!(row.plan_id, old);
    assert_eq!(row.expected_signature, signature(A));
    assert_eq!(row.actual_signature, Some(signature(A)));
    assert_eq!(row.recipe_version.as_deref(), Some("1.2"));
    assert!(row.adopted_at.is_some_and(|adopted| adopted >= finished));
    let proof = row.provenance.as_ref().expect("attempt metadata");
    assert_eq!(proof.finished_at, finished);
    assert_eq!(proof.plan_digest, signature(B));
    assert_eq!(proof.config_rev, Some(1));
    assert_eq!(
        proof.sources,
        Some(HistorySources {
            bitbake: tool,
            core,
            layers: vec![extra, original],
        })
    );
    assert_eq!(
        unit_attempt_history(&mut conn, composition.id, &composition.target, &small, job)
            .await
            .expect("read the exact succeeded attempt"),
        Some(UnitAttemptHistory {
            plan_id: old,
            status: UnitAttemptStatus::Succeeded,
            provenance: row.provenance.clone(),
        })
    );
    let expected_finished = Some(UnitAttemptHistory {
        plan_id: old,
        status: UnitAttemptStatus::Finished,
        provenance: row.provenance.clone(),
    });
    assert_eq!(
        unit_attempt_history(&mut conn, composition.id, &composition.target, &staged, job)
            .await
            .expect("read original proof despite a newer failed result"),
        expected_finished
    );
    assert_eq!(
        unit_attempt_history(
            &mut conn,
            composition.id,
            &composition.target,
            &staged,
            later
        )
        .await
        .expect("look up the exact superseding attempt"),
        None
    );
    let large = unit_history(
        &mut conn,
        composition.id,
        &composition.target,
        &unit("image:large"),
        None,
        10,
    )
    .await
    .expect("read the second successful flavor");
    let [large] = large.as_slice() else {
        panic!("the large flavor was also adopted");
    };
    assert_eq!(large.cursor(), row.cursor());
    assert_eq!(large.provenance, row.provenance);
    assert_eq!(large.recipe_version, None);
    for name in ["image", "image:broken", "image:staged", "image:stale"] {
        assert!(
            unit_history(
                &mut conn,
                composition.id,
                &composition.target,
                &unit(name),
                None,
                10
            )
            .await
            .expect("read an unadopted or unsuccessful flavor")
            .is_empty()
        );
    }
    let sources: Value = sqlx::query_scalar(
        "SELECT sources FROM yocto_history_provenance WHERE job_id = $1 AND attempt = 2",
    )
    .bind(id.get())
    .fetch_one(&mut *conn)
    .await
    .expect("read stored source proof");
    assert_eq!(
        sources["layers"][0]
            .as_object()
            .expect("source object")
            .len(),
        4
    );
    assert!(!sources.to_string().contains("secret"));
    drop(conn);

    let mut tx = pool.begin().await.expect("begin retention");
    sqlx::query("DELETE FROM yocto_unit_results WHERE plan_id = $1")
        .bind(old)
        .execute(&mut *tx)
        .await
        .expect("release old current-result pins");
    assert_eq!(
        plans::prune(&mut tx, composition.target.repository_id, Some(1))
            .await
            .expect("prune the original plan"),
        2
    );
    sqlx::query("DELETE FROM yocto_contexts WHERE id = $1")
        .bind(old_context)
        .execute(&mut *tx)
        .await
        .expect("prune the pinned context");
    tx.commit().await.expect("commit plan retention");

    let mut tx = pool.begin().await.expect("begin post-prune replay");
    assert!(matches!(
        composition.begin(&mut tx, job, &report).await,
        YoctoImportStart::Replay
    ));
    let cutoff = sqlx::query_scalar("SELECT clock_timestamp() + interval '1 day'")
        .fetch_one(&mut *tx)
        .await
        .expect("read retention cutoff");
    assert_eq!(
        PgBuildJobs
            .purge_terminal(&mut tx, cutoff)
            .await
            .expect("purge the job"),
        2
    );
    tx.commit().await.expect("commit terminal job retention");
    let mut conn = pool.acquire().await.expect("read retained history");
    assert_eq!(
        unit_history(
            &mut conn,
            composition.id,
            &composition.target,
            &small,
            None,
            10
        )
        .await
        .expect("history survives replay and retention"),
        page
    );
    assert_eq!(
        unit_attempt_history(&mut conn, composition.id, &composition.target, &staged, job)
            .await
            .expect("finished attempt proof survives job and plan retention"),
        expected_finished
    );
    assert!(
        unit_history(
            &mut conn,
            composition.id,
            &composition.target,
            &staged,
            None,
            10
        )
        .await
        .expect("finished attempts stay out of retained success history")
        .is_empty()
    );
    drop(conn);
    db.close().await;
}

#[tokio::test]
async fn history_keyset_crosses_equal_times_and_legacy_rows_without_leaking_scope() {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let composition = Composition::seed(pool, "PagedHistory").await;
    let other = Composition::seed(pool, "OtherHistory").await;
    let mut conn = pool.acquire().await.expect("acquire the history reader");
    sqlx::query("INSERT INTO yocto_targets (repository_id, arch) VALUES ($1, 'aarch64')")
        .bind(composition.target.repository_id)
        .execute(&mut *conn)
        .await
        .expect("seed a second architecture");
    let alternate_repository = sqlx::query_scalar(
        "WITH repository AS (
             INSERT INTO repositories (project_id, name) VALUES ($1, 'alternate') RETURNING id
         )
         INSERT INTO yocto_targets (repository_id, arch)
         SELECT id, 'x86_64' FROM repository RETURNING repository_id",
    )
    .bind(composition.id)
    .fetch_one(&mut *conn)
    .await
    .expect("seed a second repository in the same project");
    sqlx::query(
        "WITH timed AS (
             INSERT INTO yocto_history_provenance
                 (repository_id, arch, job_id, attempt, adopted_at, finished_at, plan_id, plan_digest,
                  config_rev, sources)
             SELECT $1, 'x86_64', job_id, attempt, TIMESTAMPTZ '2026-01-02 00:00:00+00',
                    TIMESTAMPTZ '2026-01-01 00:00:00+00', 1, $2,
                    CASE WHEN job_id = 12 THEN 1 END, CASE WHEN job_id = 12 THEN '{}'::jsonb END
             FROM (VALUES (10, 1), (10, 2), (11, 1), (12, 1)) AS batch(job_id, attempt)
             RETURNING repository_id, arch, job_id, attempt, adopted_at
         )
         INSERT INTO yocto_unit_history
             (repository_id, arch, job_id, attempt, adopted_at, unit,
              plan_id, expected_signature, status)
         SELECT repository_id, arch, job_id, attempt, adopted_at,
                CASE WHEN job_id = 12 THEN 'image:invalid' ELSE 'image:small' END, 1, $2, 'succeeded'
         FROM timed
         UNION ALL
         SELECT repository_id, arch, job_id, attempt, NULL, unit, 1, $2, status
         FROM (VALUES ($1::bigint, 'x86_64', 100, 1, 'image:small', 'succeeded'),
                      ($1, 'x86_64', 100, 0, 'image:small', 'succeeded'),
                      ($1, 'x86_64', 101, 1, 'image:large', 'succeeded'),
                      ($1, 'x86_64', 102, 1, 'image:small', 'finished'),
                      ($1, 'aarch64', 103, 1, 'image:small', 'succeeded'),
                      ($3::bigint, 'x86_64', 104, 1, 'image:small', 'succeeded'))
             AS legacy(repository_id, arch, job_id, attempt, unit, status)",
    )
    .bind(composition.target.repository_id)
    .bind(A)
    .bind(other.target.repository_id)
    .execute(&mut *conn)
    .await
    .expect("seed equal-time, legacy, malformed and out-of-scope history");

    let name = unit("image:small");
    let mut after = None;
    for (id, attempt) in [(11, 1), (10, 2), (10, 1), (100, 1), (100, 0)] {
        let page = unit_history(
            &mut conn,
            composition.id,
            &composition.target,
            &name,
            after.as_ref(),
            1,
        )
        .await
        .expect("read the next history row");
        let [row] = page.as_slice() else {
            panic!("one row for this keyset position");
        };
        assert_eq!((row.job.id.get(), row.job.attempt.get()), (id, attempt));
        if id == 100 {
            assert_eq!(row.adopted_at, None);
            assert_eq!(row.recipe_version, None);
            assert_eq!(row.provenance, None);
        } else {
            assert!(row.adopted_at.is_some());
            assert_eq!(
                row.provenance.as_ref().expect("timed provenance").sources,
                None
            );
        }
        assert_eq!(
            unit_attempt_history(
                &mut conn,
                composition.id,
                &composition.target,
                &name,
                row.job
            )
            .await
            .expect("read a legacy or timed attempt without source proof"),
            Some(UnitAttemptHistory {
                plan_id: 1,
                status: UnitAttemptStatus::Succeeded,
                provenance: row.provenance.clone(),
            })
        );
        after = Some(row.cursor());
    }
    let job = JobAttempt {
        id: JobId::new(11),
        attempt: Attempt::new(1),
    };
    let other_repository = Target {
        repository_id: alternate_repository,
        arch: composition.target.arch.clone(),
    };
    let other_arch = Target {
        repository_id: composition.target.repository_id,
        arch: "aarch64".parse().expect("fixture alternate architecture"),
    };
    let other_flavor = unit("image:large");
    let base_name = unit("image");
    for (mismatch, project_id, target, name, job) in [
        ("project", other.id, &composition.target, &name, job),
        ("repository", composition.id, &other_repository, &name, job),
        ("architecture", composition.id, &other_arch, &name, job),
        (
            "flavor",
            composition.id,
            &composition.target,
            &other_flavor,
            job,
        ),
        (
            "base name",
            composition.id,
            &composition.target,
            &base_name,
            job,
        ),
        (
            "job",
            composition.id,
            &composition.target,
            &name,
            JobAttempt {
                id: JobId::new(13),
                ..job
            },
        ),
        (
            "attempt",
            composition.id,
            &composition.target,
            &name,
            JobAttempt {
                attempt: Attempt::new(2),
                ..job
            },
        ),
    ] {
        assert_eq!(
            unit_attempt_history(&mut conn, project_id, target, name, job)
                .await
                .expect("look up an exact key with one mismatched field"),
            None,
            "mismatched {mismatch}"
        );
    }
    assert!(matches!(
        unit_attempt_history(
            &mut conn,
            composition.id,
            &composition.target,
            &unit("image:invalid"),
            JobAttempt {
                id: JobId::new(12),
                ..job
            }
        )
        .await,
        Err(ViewError::InvalidStoredValue(_))
    ));
    assert!(
        unit_history(
            &mut conn,
            composition.id,
            &composition.target,
            &name,
            after.as_ref(),
            1
        )
        .await
        .expect("read after the final legacy row")
        .is_empty()
    );
    assert!(
        unit_history(&mut conn, composition.id, &other.target, &name, None, 10)
            .await
            .expect("deny a target under another project ID")
            .is_empty()
    );
    assert!(matches!(
        unit_history(
            &mut conn,
            composition.id,
            &composition.target,
            &name,
            None,
            0
        )
        .await,
        Err(ViewError::InvalidInput)
    ));
    drop(conn);
    db.close().await;
}

async fn history_source(
    pool: &PgPool,
    composition: &Composition,
    name: &str,
    subdir: &str,
    digest: &str,
) -> HistorySource {
    let commit = &digest[..40];
    let (project_id, snapshot_id) = sqlx::query_as(
        "WITH source AS (
             INSERT INTO projects (name, src_shard_id, repo_shard_id)
             SELECT $2, src_shard_id, repo_shard_id FROM projects WHERE id = $1
             RETURNING id
         ), snapshot AS (
             INSERT INTO yocto_layer_snapshots (project_id, commit_sha, subdir, manifest_sha256)
             SELECT id, $3, $4, $5 FROM source RETURNING id, project_id
         ), entry AS (
             INSERT INTO yocto_layer_entries (snapshot_id, path, package_name, kind, version)
             SELECT id, 'recipes/core.bb', 'image', 'recipe', $6 FROM snapshot
         ) SELECT project_id, id FROM snapshot",
    )
    .bind(composition.id)
    .bind(name)
    .bind(commit)
    .bind(subdir)
    .bind(digest)
    .bind(if digest == A { "1.2" } else { "9.9" })
    .fetch_one(pool)
    .await
    .expect("seed the pinned source snapshot and indexed version");
    HistorySource {
        project: name.parse().expect("fixture source project name"),
        project_id,
        snapshot_id,
        commit: commit.parse().expect("fixture source commit"),
    }
}

async fn history_context(
    pool: &PgPool,
    composition: &Composition,
    tool: &HistorySource,
    core: &HistorySource,
    layers: &[(&HistorySource, Option<&str>)],
    digest: &str,
    revision: i64,
) -> i64 {
    let source = |source: &HistorySource, subdir: Option<&str>| {
        json!({
            "project": source.project,
            "snapshot_id": source.snapshot_id,
            "commit": source.commit,
            "subdir": subdir,
        })
    };
    let layer_inputs: Vec<_> = layers
        .iter()
        .map(|(layer, subdir)| {
            let mut input = source(layer, *subdir);
            input["mount"] = json!("secret-mount");
            input
        })
        .collect();
    let inputs = json!({
        "schema_version": YoctoSchemaVersion::V1,
        "bitbake": source(tool, None),
        "core_project": core.project,
        "core_snapshot": source(core, None),
        "layers": layer_inputs,
        "local_conf": "secret-config",
        "executor_image": "secret-image",
        "config_rev": revision,
    });
    sqlx::query_scalar(
        "INSERT INTO yocto_contexts (repository_id, arch, digest, inputs)
         VALUES ($1, $2, $3, $4) RETURNING id",
    )
    .bind(composition.target.repository_id)
    .bind(composition.target.arch.as_str())
    .bind(digest)
    .bind(inputs)
    .fetch_one(pool)
    .await
    .expect("seed the original planning inputs")
}

struct Composition {
    id: i64,
    target: Target,
    shard: i64,
    context: i64,
    epoch: SchedulerEpoch,
}

impl Composition {
    async fn seed(pool: &PgPool, name: &str) -> Self {
        let (repository_id, shard, id): (i64, i64, i64) = sqlx::query_as(
            "WITH shards AS (
                 INSERT INTO storage_shards (kind, name, internal_url, external_url)
                 VALUES ('src', $1, 'https://src.invalid', 'https://src.invalid'),
                        ('repo', $1, 'https://repo.invalid', 'https://repo.invalid')
                 RETURNING id, kind
             ), project AS (
                 INSERT INTO projects (name, src_shard_id, repo_shard_id)
                 SELECT $1, src.id, repo.id FROM shards src CROSS JOIN shards repo
                 WHERE src.kind = 'src' AND repo.kind = 'repo' RETURNING id, repo_shard_id
             ), composition AS (
                 INSERT INTO yocto_projects (project_id, role) SELECT id, 'composition' FROM project
             ), repository AS (
                 INSERT INTO repositories (project_id, name)
                 SELECT id, 'standard' FROM project RETURNING id
             ), configured AS (
                 INSERT INTO repository_architectures (repository_id, arch, position)
                 SELECT id, 'x86_64', 0 FROM repository
             ), target AS (
                 INSERT INTO yocto_targets (repository_id, arch)
                 SELECT id, 'x86_64' FROM repository RETURNING repository_id
             ) SELECT target.repository_id, project.repo_shard_id, project.id
               FROM target CROSS JOIN project",
        )
        .bind(name)
        .fetch_one(pool)
        .await
        .expect("seed the composition on its own repository shard");
        let target = Target {
            repository_id,
            arch: "x86_64".parse().expect("fixture architecture"),
        };
        let epoch = SchedulerEpoch {
            arch: target.arch.clone(),
            epoch: 1,
        };
        sqlx::query(
            "INSERT INTO leader_epochs (name, epoch, holder, acquired_at)
             VALUES ($1, $2, 'scheduler', clock_timestamp()) ON CONFLICT (name) DO NOTHING",
        )
        .bind(SchedulerEpoch::election_name(&epoch.arch))
        .bind(epoch.epoch)
        .execute(pool)
        .await
        .expect("seed the scheduler epoch");
        let context = sqlx::query_scalar(
            "INSERT INTO yocto_contexts (repository_id, arch, digest, inputs)
             VALUES ($1, $2, $3, '{}') RETURNING id",
        )
        .bind(repository_id)
        .bind(target.arch.as_str())
        .bind(A)
        .fetch_one(pool)
        .await
        .expect("seed the planning context");
        Self {
            id,
            target,
            shard,
            context,
            epoch,
        }
    }

    async fn plan(&self, pool: &PgPool, units: &[(&str, &str)]) -> i64 {
        let mut tx = pool.begin().await.expect("begin plan setup");
        let plan = sqlx::query_scalar(
            "WITH task AS (
                 INSERT INTO yocto_tasks (kind, context_id, repository_id, arch, state, max_attempts,
                     attempt, generation, settled_at, output)
                 SELECT 'plan', $1, t.repository_id, t.arch, 'succeeded', 1, 1,
                     GREATEST(t.requested_generation, COALESCE((
                         SELECT max(p.generation) + 1 FROM yocto_plans p
                         WHERE p.repository_id = t.repository_id AND p.arch = t.arch
                     ), 1)), t.settle_seq, '{}'
                 FROM yocto_targets t WHERE t.repository_id = $2 AND t.arch = $3
                 RETURNING id, generation, settled_at
             ) INSERT INTO yocto_plans (context_id, repository_id, arch, epoch, generation,
                 settled_at, task_id, blob_sha256)
               SELECT $1, $2, $3, $4, generation, settled_at, id, $5 FROM task RETURNING id",
        )
        .bind(self.context)
        .bind(self.target.repository_id)
        .bind(self.target.arch.as_str())
        .bind(self.epoch.epoch)
        .bind(B)
        .fetch_one(&mut *tx)
        .await
        .expect("seed a plan at the requested generation and settlement watermark");
        for (name, digest) in units {
            sqlx::query(
                "INSERT INTO yocto_plan_units (plan_id, unit, pn, layer, recipe_path, appends, signature)
                 VALUES ($1, $2, $2, 'Layer', 'recipes/core.bb', '[]', $3)",
            )
            .bind(plan)
            .bind(name)
            .bind(digest)
            .execute(&mut *tx)
            .await
            .expect("store a plan unit");
        }
        sqlx::query(
            "UPDATE yocto_targets t SET current_plan_id = p.id, requested_generation = p.generation
             FROM yocto_plans p WHERE p.id = $1 AND t.repository_id = p.repository_id AND t.arch = p.arch",
        )
        .bind(plan)
        .execute(&mut *tx)
        .await
        .expect("activate the plan");
        tx.commit().await.expect("commit plan setup");
        plan
    }

    async fn enqueue(&self, pool: &PgPool, plan_id: i64, groups: &[&[&str]]) -> Vec<JobId> {
        let units: Vec<Vec<_>> = groups
            .iter()
            .map(|group| group.iter().map(|name| unit(name)).collect())
            .collect();
        let jobs: Vec<_> = groups
            .iter()
            .zip(&units)
            .map(|(group, units)| YoctoWaveJob {
                job_name: group[0],
                units,
                dispatch_score: 0.0,
            })
            .collect();
        let mut tx = pool.begin().await.expect("begin enqueue");
        let mut spec = YoctoJobSpec {
            version: YoctoSchemaVersion::V1,
            plan_id,
            mode: YoctoJobMode::Batch,
            mode_reason: None,
            execution: Some(obsr_db::testing::yocto_execution()),
            inputs: Vec::new(),
            ignore_sstate: Vec::new(),
            check_disabled_units: Vec::new(),
        };
        let ids = if jobs.len() == 1 {
            enqueue_wave(&mut tx, &self.epoch, &self.target, &spec, &jobs).await
        } else {
            let digest: String = sqlx::query_scalar(
                "SELECT c.digest FROM yocto_plans p JOIN yocto_contexts c ON c.id = p.context_id
                 WHERE p.id = $1",
            )
            .bind(plan_id)
            .fetch_one(&mut *tx)
            .await
            .expect("read the installed plan's context digest");
            spec.mode = YoctoJobMode::Precise;
            spec.execution
                .as_mut()
                .expect("fixture has execution inputs")
                .context_digest = digest.parse().expect("valid context digest");
            let specs: Vec<_> = jobs
                .iter()
                .map(|job| {
                    let mut spec = spec.clone();
                    spec.execution
                        .as_mut()
                        .expect("fixture has execution inputs")
                        .targets = vec![job.job_name.to_owned()];
                    spec
                })
                .collect();
            let wave: Vec<_> = jobs.into_iter().zip(&specs).collect();
            enqueue_precise_wave(&mut tx, &self.epoch, &self.target, &wave).await
        }
        .expect("enqueue fixture jobs");
        tx.commit().await.expect("commit enqueue");
        ids
    }

    async fn begin<'a>(
        &'a self,
        tx: &'a mut PgTransaction<'_>,
        job: JobAttempt,
        report: &'a YoctoBuildOutput,
    ) -> YoctoImportStart<'a> {
        begin_import(tx, self.shard, &self.target, job, LEASE, report)
            .await
            .expect("begin the fixture import")
    }
}

async fn finish(pool: &PgPool, id: JobId, signing: bool) -> JobAttempt {
    finish_attempt(pool, id, signing, 1).await
}

async fn finish_attempt(pool: &PgPool, id: JobId, signing: bool, attempt: u32) -> JobAttempt {
    let job = JobAttempt {
        id,
        attempt: Attempt::new(attempt),
    };
    let mut tx = pool.begin().await.expect("begin fixture worker commit");
    dispatch_fixture(
        &mut tx,
        JobLease {
            job,
            lease_id: LEASE,
        },
    )
    .await;
    sqlx::query(
        "UPDATE build_jobs SET state = $3, lease_id = NULL, lease_expires_at = NULL,
             session_id = NULL, committed_lease_id = $2, committed_at = clock_timestamp(),
             finished_at = clock_timestamp(), result = 'succeeded', manifest = '[]',
             manifest_digest = decode(repeat('00', 32), 'hex') WHERE id = $1",
    )
    .bind(id.get())
    .bind(LEASE.get() as i64)
    .bind(if signing { "signing" } else { "finished" })
    .execute(&mut *tx)
    .await
    .expect("commit the fixture worker result");
    tx.commit().await.expect("commit fixture job changes");
    job
}

async fn dispatch_fixture(tx: &mut PgTransaction<'_>, lease: JobLease) {
    sqlx::query(
        "UPDATE build_jobs SET state = 'dispatched', attempt = $3, lease_id = $2,
             lease_expires_at = clock_timestamp() + interval '1 minute', session_id = 'worker',
             worker_id = 'worker', host_arch = arch, dispatched_at = clock_timestamp() WHERE id = $1",
    )
    .bind(lease.job.id.get())
    .bind(i64::try_from(lease.lease_id.get()).expect("fixture lease fits"))
    .bind(i32::try_from(lease.job.attempt.get()).expect("fixture attempt fits"))
    .execute(&mut **tx)
    .await
    .expect("assign the fixture worker lease");
}

async fn ordinary_job(pool: &PgPool, composition: &Composition, job: JobAttempt) -> JobAttempt {
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO build_jobs (repository_id, arch, package_name, repo_shard_id, job_name, srcmd5,
             versrel, bcnt, epoch, buildinfo, attempt, state, committed_lease_id, committed_at,
             finished_at, result, manifest, manifest_digest)
         SELECT repository_id, arch, 'ordinary', repo_shard_id, 'ordinary', srcmd5,
             versrel, bcnt, epoch, '<buildinfo/>', attempt, state, committed_lease_id, committed_at,
             finished_at, result, manifest, manifest_digest FROM build_jobs WHERE id = $1 RETURNING id",
    )
    .bind(job.id.get())
    .fetch_one(pool)
    .await
    .expect("seed a finished ordinary package job on the same shard");
    sqlx::query(
        "WITH package AS (
             INSERT INTO packages (project_id, name)
             SELECT project_id, 'ordinary' FROM repositories WHERE id = $1 RETURNING id
         ), producer AS (
             INSERT INTO build_job_producers (job_id, package_id) SELECT $4, id FROM package
         ), ordinary_binary AS (
             INSERT INTO binaries (repository_id, arch, package_name, filename, kind, sha256, size,
                 mtime, job_id, job_attempt)
             VALUES ($1, $2, 'ordinary', 'ordinary.bin', 'other', $3, 5, now(), $4, 1)
             RETURNING id, repository_id, arch, filename
         ), indexed AS (
             INSERT INTO binary_full_entries (repository_id, arch, name, binary_id)
             SELECT repository_id, arch, filename, id FROM ordinary_binary
         ) INSERT INTO prpa_full_state (repository_id, arch, generation) VALUES ($1, $2, 5)",
    )
    .bind(composition.target.repository_id)
    .bind(composition.target.arch.as_str())
    .bind(A)
    .bind(id)
    .execute(pool)
    .await
    .expect("seed the ordinary binary and :full index");
    JobAttempt {
        id: JobId::new(id),
        attempt: job.attempt,
    }
}

async fn ordinary_state(pool: &PgPool, job: JobAttempt) -> Value {
    sqlx::query_scalar(
        "SELECT jsonb_build_object(
             'job', (SELECT to_jsonb(j) FROM build_jobs j WHERE id = $1),
             'binaries', (SELECT jsonb_agg(to_jsonb(b) ORDER BY id) FROM binaries b),
             'full', (SELECT jsonb_agg(to_jsonb(f) ORDER BY repository_id, arch, name) FROM binary_full_entries f),
             'generation', (SELECT jsonb_agg(to_jsonb(s) ORDER BY repository_id, arch) FROM prpa_full_state s),
             'packages', (SELECT jsonb_agg(to_jsonb(p) ORDER BY id) FROM packages p),
             'producers', (SELECT jsonb_agg(to_jsonb(p) ORDER BY job_id) FROM build_job_producers p),
             'meta', (SELECT count(*) FROM build_meta),
             'history', (SELECT count(*) FROM build_history))",
    )
    .bind(job.id.get())
    .fetch_one(pool)
    .await
    .expect("snapshot ordinary job, binary, and :full state")
}

async fn settlement_state(
    pool: &PgPool,
    job: JobAttempt,
) -> (i64, i64, i64, i64, i64, String, i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM yocto_unit_results),
                (SELECT count(*) FROM yocto_unit_history),
                (SELECT count(*) FROM yocto_import_artifacts),
                (SELECT count(*) FROM events WHERE kind = 'yocto.unit_settled'),
                (SELECT count(*) FROM yocto_job_settlements WHERE job_id = j.id),
                j.state, t.requested_generation, t.settle_seq
         FROM build_jobs j JOIN yocto_targets t USING (repository_id, arch) WHERE j.id = $1",
    )
    .bind(job.id.get())
    .fetch_one(pool)
    .await
    .expect("read the import's durable effects")
}

async fn backend_pid(tx: &mut PgTransaction<'_>) -> i32 {
    sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut **tx)
        .await
        .expect("identify the transaction's PostgreSQL backend")
}

async fn wait_for_lock(tx: &mut PgTransaction<'_>, pid: i32) {
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if sqlx::query_scalar::<_, bool>("SELECT cardinality(pg_blocking_pids($1)) > 0")
                .bind(pid)
                .fetch_one(&mut **tx)
                .await
                .expect("inspect PostgreSQL blockers")
            {
                break;
            }
        }
    })
    .await
    .expect("the concurrent transaction must wait for the in-flight import");
}

fn assert_candidate(
    candidate: &FinishedYoctoImport,
    composition: &Composition,
    job: JobAttempt,
    name: &str,
) {
    assert_eq!(candidate.job, job);
    assert_eq!(candidate.target, composition.target);
    assert_eq!(candidate.committed_lease_id, LEASE);
    assert_eq!(candidate.job_name, name);
}

fn unit(name: &str) -> MultibuildName {
    name.parse().expect("fixture unit name")
}

fn signature(digest: &str) -> Sha256 {
    digest.parse().expect("fixture signature")
}

fn succeeded(name: &str, digest: &str) -> YoctoUnitResult {
    YoctoUnitResult {
        unit: unit(name),
        status: YoctoUnitStatus::Succeeded {
            actual_signature: signature(digest),
        },
    }
}

fn output(units: Vec<YoctoUnitResult>, artifacts: Vec<YoctoBuildArtifact>) -> YoctoBuildOutput {
    YoctoBuildOutput {
        schema_version: YoctoSchemaVersion::V1,
        units,
        artifacts,
    }
}

fn artifact(name: &str, path: &str) -> YoctoBuildArtifact {
    YoctoBuildArtifact {
        unit: unit(name),
        path: path.parse().expect("fixture artifact path"),
        sha256: signature(B),
        size: 42,
    }
}

fn decision(
    name: &str,
    state: YoctoResultState,
    actual: Option<&str>,
    details: Option<&str>,
) -> YoctoAppliedUnit {
    YoctoAppliedUnit {
        unit: unit(name),
        state,
        actual_signature: actual.map(signature),
        details: details.map(str::to_owned),
    }
}
