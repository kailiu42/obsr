#![cfg(feature = "testing")]

use obsr_db::build::jobs::{
    BuildJobRepository, BuildJobState, JobAttempt, JobLease, PgBuildJobQueue, PgBuildJobs,
    YoctoBuildJob,
};
use obsr_db::build::{BuildError, ReaperEpoch, SchedulerEpoch, Target};
use obsr_db::dispatch::DispatchQueue;
use obsr_db::testing::{TestDb, expire_build_job_lease};
use obsr_db::yocto::results::{
    YoctoAppliedUnit, YoctoImport, YoctoImportStart, YoctoResultState, YoctoWaveJob, begin_import,
    enqueue_wave, import_committed, job_units, reject_import, settle_lost, unit_results,
};
use obsr_model::types::{Attempt, JobId, LeaseId, MultibuildName, Sha256};
use obsr_model::yocto::{
    YoctoBuildArtifact, YoctoBuildOutput, YoctoJobMode, YoctoJobSpec, YoctoSchemaVersion,
    YoctoUnitResult, YoctoUnitStatus,
};
use sqlx::PgPool;

const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const LEASE: LeaseId = LeaseId::new(7);

#[tokio::test]
async fn a_wave_is_atomic_and_waits_for_a_plan_started_after_settlement() {
    let f = Fixture::new().await;
    let first = f.install_plan(1, 0, &[("a", A), ("b", B)]).await;
    let a = [unit("a")];
    let unknown = [unit("unknown")];
    let precise = [job("a", &a), job("unknown", &unknown)];
    let mut tx = f
        .pool()
        .begin()
        .await
        .expect("begin invalid wave transaction");
    assert!(matches!(
        enqueue_wave(
            &mut tx,
            &f.epoch,
            &f.target,
            &spec(first, YoctoJobMode::Precise),
            &precise
        )
        .await,
        Err(BuildError::InvalidInput)
    ));
    tx.commit().await.expect("commit after rejecting the wave");
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM build_jobs")
            .fetch_one(f.pool())
            .await
            .expect("count jobs after rejecting the wave"),
        0
    );

    let both = [unit("a"), unit("b")];
    let batch = [job("batch", &both)];
    let (left, right) = tokio::join!(f.enqueue(first, &batch), f.enqueue(first, &batch));
    let id = match (left, right) {
        (Ok(ids), Err(BuildError::Conflict)) | (Err(BuildError::Conflict), Ok(ids)) => ids[0],
        other => panic!("exactly one scheduler transaction must enqueue the wave: {other:?}"),
    };
    let pinned = {
        let mut conn = f.pool().acquire().await.expect("acquire job member reader");
        job_units(&mut conn, id)
            .await
            .expect("read pinned job units")
    };
    assert_eq!(
        pinned
            .into_iter()
            .map(|entry| (entry.unit, entry.expected_signature))
            .collect::<Vec<_>>(),
        [(unit("a"), signature(A)), (unit("b"), signature(B))],
    );
    let attempt = f.committed(id, true).await;
    let premature = f.install_plan(2, 0, &[("a", A), ("b", B)]).await;
    assert!(
        matches!(
            f.enqueue(premature, &batch).await,
            Err(BuildError::Conflict)
        ),
        "signing is unsettled"
    );
    sqlx::query("UPDATE build_jobs SET state = 'finished' WHERE id = $1")
        .bind(id.get())
        .execute(f.pool())
        .await
        .expect("move the signing job to finished");
    assert!(
        matches!(
            f.enqueue(premature, &batch).await,
            Err(BuildError::Conflict)
        ),
        "finished is unsettled"
    );
    let mut tx = f
        .pool()
        .begin()
        .await
        .expect("begin import rejection transaction");
    reject_import(&mut tx, &f.target, attempt, LEASE, "invalid output")
        .await
        .expect("reject the invalid committed output");
    tx.commit().await.expect("commit invalid import rejection");
    assert!(
        matches!(
            f.enqueue(premature, &batch).await,
            Err(BuildError::Conflict)
        ),
        "failed is unsettled until accounted for"
    );

    let mut tx = f.pool().begin().await.expect("begin lost job settlement");
    let stale = SchedulerEpoch {
        epoch: f.epoch.epoch - 1,
        ..f.epoch.clone()
    };
    assert!(matches!(
        settle_lost(&mut tx, &stale, &f.target, attempt, "invalid output").await,
        Err(BuildError::Fenced)
    ));
    let YoctoImport::Applied(lost) =
        settle_lost(&mut tx, &f.epoch, &f.target, attempt, "invalid output")
            .await
            .expect("settle the failed job")
    else {
        panic!("first loss must settle");
    };
    assert_eq!(lost.len(), 2);
    assert!(
        lost.iter()
            .all(|unit| unit.state == YoctoResultState::Failed && unit.actual_signature.is_none())
    );
    assert_eq!(
        settle_lost(&mut tx, &f.epoch, &f.target, attempt, "invalid output")
            .await
            .expect("replay the lost job settlement"),
        YoctoImport::Replay
    );
    tx.commit().await.expect("commit lost job settlement");
    let mut tx = f.pool().begin().await.expect("begin lost receipt check");
    assert!(
        !import_committed(&mut tx, f.repo_shard, &f.target, attempt, LEASE)
            .await
            .expect("lost settlement is not an import receipt")
    );
    tx.rollback().await.expect("close lost receipt check");
    assert_eq!(
        f.watermarks().await,
        (3, 1),
        "loss must request exactly one new plan"
    );
    assert_eq!(f.result("a").await, ("failed".into(), A.into(), None, None));
    assert!(matches!(
        f.enqueue(premature, &batch).await,
        Err(BuildError::Conflict)
    ));
    let fresh = f.install_plan(3, 1, &[("a", B), ("b", A)]).await;
    f.enqueue(fresh, &batch)
        .await
        .expect("new plan started after settlement");
    f.db.close().await;
}

#[tokio::test]
async fn expired_yocto_leases_retry_then_fail_and_require_a_fresh_plan() {
    let f = Fixture::new().await;
    let units = [unit("a")];
    let wave = [job("batch", &units)];
    let plan = f.install_plan(1, 0, &[("a", A)]).await;
    let id = f.enqueue_two_attempt_wave(plan, &wave).await;
    let queue = PgBuildJobQueue::new(f.db.db());
    let reaper = ReaperEpoch { epoch: 2 };
    let stale = ReaperEpoch { epoch: 1 };
    sqlx::query(
        "INSERT INTO leader_epochs (name, epoch, holder, acquired_at)
         VALUES ($1, $2, 'reaper', clock_timestamp())",
    )
    .bind(ReaperEpoch::ELECTION_NAME)
    .bind(reaper.epoch)
    .execute(f.pool())
    .await
    .expect("seed the current reaper epoch");

    let first = f.dispatch(id, LEASE).await;
    assert!(
        expire_build_job_lease(f.pool(), id)
            .await
            .expect("expire the first Yocto worker lease")
    );
    let expired = queue.expired_leases(10).await.expect("scan expired leases");
    assert_eq!(expired.len(), 1);
    assert_eq!(expired[0].lease, first);
    assert_eq!(expired[0].worker_id, "worker");
    assert_eq!(expired[0].arch, f.target.arch);
    assert!(matches!(
        queue.reap(&stale, &[first]).await,
        Err(BuildError::Fenced)
    ));
    assert!(matches!(
        queue.requeue_expired(&stale, 1).await,
        Err(BuildError::Fenced)
    ));

    let recovered = queue
        .reap(&reaper, &[first])
        .await
        .expect("recover the first expired attempt by token");
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0].job, first.job);
    assert_eq!(recovered[0].state, BuildJobState::Scheduled);
    let retry = f.stored_job(id).await;
    assert_eq!(retry.state, BuildJobState::Scheduled);
    assert_eq!(retry.lease_id, None);

    let last = f.dispatch(id, LeaseId::new(8)).await;
    assert_eq!(last.job.attempt, Attempt::new(2));
    assert!(
        expire_build_job_lease(f.pool(), id)
            .await
            .expect("expire the final Yocto worker lease")
    );
    let wrong_attempt = JobLease {
        job: first.job,
        ..last
    };
    let wrong_lease = JobLease {
        lease_id: first.lease_id,
        ..last
    };
    assert!(
        queue
            .reap(&reaper, &[first, wrong_attempt, wrong_lease])
            .await
            .expect("skip old and mismatched assignments")
            .is_empty()
    );
    let expired = queue
        .expired_leases(10)
        .await
        .expect("scan the final lease");
    assert_eq!(expired.len(), 1);
    assert_eq!(expired[0].lease, last);
    assert_eq!(
        queue
            .requeue_expired(&reaper, 1)
            .await
            .expect("recover the final attempt in a batch"),
        1
    );
    let failed = f.stored_job(id).await;
    assert_eq!(failed.job, last.job);
    assert_eq!(failed.state, BuildJobState::Failed);
    assert_eq!(failed.lease_id, None);

    let premature = f.install_plan(2, 0, &[("a", A)]).await;
    assert!(matches!(
        f.enqueue(premature, &wave).await,
        Err(BuildError::Conflict)
    ));
    let mut tx = f.pool().begin().await.expect("begin lost job settlement");
    let YoctoImport::Applied(lost) = settle_lost(
        &mut tx,
        &f.epoch,
        &f.target,
        last.job,
        "worker lease expired",
    )
    .await
    .expect("settle the exhausted job") else {
        panic!("the exhausted job must settle");
    };
    assert_eq!(lost.len(), 1);
    assert_eq!(lost[0].unit, units[0]);
    assert_eq!(lost[0].state, YoctoResultState::Failed);
    tx.commit().await.expect("commit lost job settlement");
    assert_eq!(f.watermarks().await, (3, 1));
    assert!(matches!(
        f.enqueue(premature, &wave).await,
        Err(BuildError::Conflict)
    ));
    let fresh = f.install_plan(3, 1, &[("a", B)]).await;
    let next = f
        .enqueue(fresh, &wave)
        .await
        .expect("a plan started after settlement can enqueue the next wave");
    assert_eq!(next.len(), 1);
    assert_ne!(next[0], id);
    f.db.close().await;
}

#[tokio::test]
async fn a_yocto_job_released_on_its_final_attempt_can_settle_as_lost() {
    let f = Fixture::new().await;
    let units = [unit("a")];
    let plan = f.install_plan(1, 0, &[("a", A)]).await;
    let id = f
        .enqueue_two_attempt_wave(plan, &[job("batch", &units)])
        .await;

    for (lease_id, expected_attempt) in [(LEASE, 1), (LeaseId::new(8), 2)] {
        let lease = f.dispatch(id, lease_id).await;
        assert_eq!(lease.job.attempt, Attempt::new(expected_attempt));
        let mut tx = f.pool().begin().await.expect("begin lease release");
        PgBuildJobs
            .release(&mut tx, lease)
            .await
            .expect("release the live worker lease without a result");
        tx.commit().await.expect("commit lease release");
        assert_eq!(f.stored_job(id).await.state, BuildJobState::Scheduled);

        let mut tx = f.pool().begin().await.expect("begin loss settlement");
        let settlement =
            settle_lost(&mut tx, &f.epoch, &f.target, lease.job, "worker released").await;
        if expected_attempt == 1 {
            assert!(matches!(settlement, Err(BuildError::InvalidTransition)));
        } else {
            assert!(matches!(settlement, Ok(YoctoImport::Applied(units)) if units.len() == 1));
        }
        tx.commit()
            .await
            .expect("commit the settlement transaction");
    }
    assert_eq!(f.watermarks().await, (2, 1));
    assert_eq!(f.result("a").await, ("failed".into(), A.into(), None, None));
    f.db.close().await;
}

#[tokio::test]
async fn import_fences_attempt_and_lease_and_replays_a_partial_batch_once() {
    let f = Fixture::new().await;
    let first = f
        .install_plan(1, 0, &[("a", A), ("b", B), ("c", A), ("d", B)])
        .await;
    let units = [unit("a"), unit("b"), unit("c"), unit("d")];
    let id = f
        .enqueue(first, &[job("batch", &units)])
        .await
        .expect("enqueue the partial batch")[0];
    let attempt = f.committed(id, false).await;
    let output = report(vec![
        success("a", B),
        YoctoUnitResult {
            unit: unit("b"),
            status: YoctoUnitStatus::Failed {
                actual_signature: Some(signature(B)),
                details: Some("compile failed".into()),
            },
        },
        blocked("c", "b"),
        blocked("d", "a"),
    ]);
    let mut tx = f.pool().begin().await.expect("begin reversible import");
    for (wrong_job, wrong_lease) in [
        (
            JobAttempt {
                attempt: Attempt::new(0),
                ..attempt
            },
            LEASE,
        ),
        (attempt, LeaseId::new(8)),
    ] {
        assert!(matches!(
            begin_import(
                &mut tx,
                f.repo_shard,
                &f.target,
                wrong_job,
                wrong_lease,
                &output
            )
            .await,
            Err(BuildError::Fenced)
        ));
        assert!(matches!(
            import_committed(&mut tx, f.repo_shard, &f.target, wrong_job, wrong_lease).await,
            Err(BuildError::Fenced)
        ));
    }
    let mut missing = output.clone();
    let mut foreign = output.clone();
    let mut duplicate = output.clone();
    let mut foreign_artifact = output.clone();
    let mut duplicate_artifact = output.clone();
    let mut failed_artifact = output.clone();
    missing.units.pop();
    foreign.units[0].unit = unit("other");
    duplicate.units[0].unit = unit("b");
    foreign_artifact
        .artifacts
        .push(build_artifact("other", "deploy/image.bin"));
    duplicate_artifact.artifacts.extend([
        build_artifact("a", "deploy/image.bin"),
        build_artifact("a", "deploy/image.bin"),
    ]);
    failed_artifact
        .artifacts
        .push(build_artifact("b", "deploy/image.bin"));
    for invalid in [
        missing,
        foreign,
        duplicate,
        foreign_artifact,
        duplicate_artifact,
        failed_artifact,
    ] {
        assert!(matches!(
            begin_import(&mut tx, f.repo_shard, &f.target, attempt, LEASE, &invalid).await,
            Err(BuildError::InvalidInput)
        ));
    }
    let decisions = [
        applied("a", YoctoResultState::Finished, Some(B), None),
        applied(
            "b",
            YoctoResultState::Failed,
            Some(B),
            Some("compile failed"),
        ),
        applied("c", YoctoResultState::Blocked, None, Some("b")),
        applied(
            "d",
            YoctoResultState::Failed,
            None,
            Some("blocking dependency a is not failed"),
        ),
    ];
    let YoctoImportStart::Pending(handle) =
        begin_import(&mut tx, f.repo_shard, &f.target, attempt, LEASE, &output)
            .await
            .expect("begin the valid report before rolling back")
    else {
        panic!("first import must be pending");
    };
    handle
        .apply(&decisions, &[])
        .await
        .expect("apply the valid report before rolling back");
    tx.rollback().await.expect("roll back the first import");
    assert_eq!(f.watermarks().await, (1, 0));
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM yocto_unit_results")
            .fetch_one(f.pool())
            .await
            .expect("count reconciled results after rollback"),
        0
    );

    let mut tx = f.pool().begin().await.expect("begin import retry");
    let YoctoImportStart::Pending(handle) =
        begin_import(&mut tx, f.repo_shard, &f.target, attempt, LEASE, &output)
            .await
            .expect("retry the rolled-back import")
    else {
        panic!("rolled-back import must apply on retry");
    };
    assert!(handle.view().unit_results.is_empty());
    handle
        .apply(&decisions, &[])
        .await
        .expect("apply the rolled-back import on retry");
    tx.commit().await.expect("commit the partial batch import");
    assert_eq!(
        f.result("a").await,
        ("finished".into(), A.into(), Some(B.into()), None)
    );
    assert_eq!(
        f.result("b").await,
        ("failed".into(), B.into(), Some(B.into()), None)
    );
    assert_eq!(
        f.result("c").await,
        ("blocked".into(), A.into(), None, None)
    );
    assert_eq!(f.result("d").await, ("failed".into(), B.into(), None, None));

    let mut tx = f.pool().begin().await.expect("begin import replay");
    let mut reordered = output;
    reordered.units.reverse();
    assert!(matches!(
        begin_import(&mut tx, f.repo_shard, &f.target, attempt, LEASE, &reordered)
            .await
            .expect("replay the same report with reordered units"),
        YoctoImportStart::Replay
    ));
    reordered.units[0] = success("d", B);
    assert!(matches!(
        begin_import(&mut tx, f.repo_shard, &f.target, attempt, LEASE, &reordered).await,
        Err(BuildError::Conflict)
    ));
    tx.commit().await.expect("commit replay transaction");
    assert_eq!(f.watermarks().await, (2, 1));
    f.db.close().await;
}

#[tokio::test]
async fn a_superseded_plan_only_updates_matching_units_without_newer_results() {
    let f = Fixture::new().await;
    let first = f.install_plan(1, 0, &[("a", A), ("b", A), ("c", A)]).await;
    let units = [unit("a"), unit("b"), unit("c")];
    let id = f
        .enqueue(first, &[job("batch", &units)])
        .await
        .expect("enqueue an older-plan batch")[0];
    let attempt = f.committed(id, false).await;
    let current = f.install_plan(2, 0, &[("a", B), ("b", B), ("c", A)]).await;
    // Result provenance survives its job's GC. A late older attempt must not
    // replace such a row, even if the signature still matches.
    sqlx::query(
        "INSERT INTO yocto_unit_results (repository_id, arch, unit, plan_id, job_id, job_attempt,
             expected_signature, actual_signature, status, last_success_signature)
         VALUES ($1, $2, 'c', $3, $4, 1, $5, $5, 'succeeded', $5)",
    )
    .bind(f.target.repository_id)
    .bind(f.target.arch.as_str())
    .bind(current)
    .bind(id.get() + 1)
    .bind(A)
    .execute(f.pool())
    .await
    .expect("seed the more recent unit result");
    let mut tx = f.pool().begin().await.expect("begin older-plan import");
    let mut output = report(vec![success("a", B), success("b", A), success("c", A)]);
    let accepted = build_artifact("a", "deploy/accepted.bin");
    output.artifacts = vec![accepted.clone(), build_artifact("b", "deploy/obsolete.bin")];
    let YoctoImportStart::Pending(handle) =
        begin_import(&mut tx, f.repo_shard, &f.target, attempt, LEASE, &output)
            .await
            .expect("begin the superseded plan's committed report")
    else {
        panic!("expected new import")
    };
    let view = handle.view();
    assert_eq!(view.pinned_plan.id, first);
    assert_eq!(view.pinned_plan.context_id, f.context);
    assert_eq!(view.pinned_plan.context_digest, signature(A));
    assert_eq!(view.pinned_plan.blob_sha256, Some(signature(B)));
    assert_eq!(view.pinned_plan.failure, None);
    assert_eq!(
        view.current_plan.as_ref().expect("current plan").id,
        current
    );
    assert_eq!(view.members.len(), 3);
    assert_eq!(view.members[0].unit, unit("a"));
    assert_eq!(view.members[0].expected_signature, signature(A));
    let [prior] = view.unit_results.as_slice() else {
        panic!("expected one existing unit result");
    };
    assert_eq!(prior.result.unit, unit("c"));
    assert_eq!(prior.job.id, JobId::new(id.get() + 1));
    assert!(matches!(
        handle
            .apply(
                &[applied("c", YoctoResultState::Succeeded, Some(A), None)],
                &[]
            )
            .await,
        Err(BuildError::Conflict)
    ));
    let YoctoImportStart::Pending(handle) =
        begin_import(&mut tx, f.repo_shard, &f.target, attempt, LEASE, &output)
            .await
            .expect("retry after the newer-result fence")
    else {
        panic!("fenced import must not settle");
    };
    handle
        .apply(
            &[applied("a", YoctoResultState::Succeeded, Some(B), None)],
            &[accepted],
        )
        .await
        .expect("only adopt the matching result without newer provenance");
    tx.commit().await.expect("commit older-plan import");
    assert_eq!(
        f.result("a").await,
        ("succeeded".into(), A.into(), Some(B.into()), Some(B.into()))
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT job_id FROM yocto_unit_results WHERE unit = 'c'")
            .fetch_one(f.pool())
            .await
            .expect("read retained provenance for the newer result"),
        id.get() + 1
    );
    assert_eq!(
        sqlx::query_as::<_, (String, String)>("SELECT unit, path FROM yocto_import_artifacts")
            .fetch_all(f.pool())
            .await
            .expect("read the output index for partial adoption"),
        [("a".into(), "deploy/accepted.bin".into())]
    );
    let fresh = f.install_plan(3, 1, &[("a", A)]).await;
    let id = f
        .enqueue(fresh, &[job("later", &[unit("a")])])
        .await
        .expect("enqueue the later job")[0];
    let attempt = f.committed(id, false).await;
    let mut tx = f.pool().begin().await.expect("begin later failed import");
    let output = report(vec![YoctoUnitResult {
        unit: unit("a"),
        status: YoctoUnitStatus::Failed {
            actual_signature: None,
            details: None,
        },
    }]);
    let YoctoImportStart::Pending(handle) =
        begin_import(&mut tx, f.repo_shard, &f.target, attempt, LEASE, &output)
            .await
            .expect("begin a failure after a confirmed success")
    else {
        panic!("expected new import")
    };
    handle
        .apply(&[applied("a", YoctoResultState::Failed, None, None)], &[])
        .await
        .expect("import a failure after a confirmed success");
    tx.commit().await.expect("commit later failed import");
    {
        let mut conn = f.pool().acquire().await.expect("acquire result reader");
        let results = unit_results(&mut conn, &f.target)
            .await
            .expect("read unit history");
        let a = results
            .iter()
            .find(|entry| entry.result.unit == unit("a"))
            .expect("find the rebuilt unit in target results");
        assert_eq!(a.job, attempt);
        assert_eq!(a.result.state, YoctoResultState::Failed);
        assert_eq!(a.expected_signature, signature(A));
        assert_eq!(a.last_success_signature, Some(signature(B)));
    }
    f.db.close().await;
}

struct Fixture {
    db: TestDb,
    target: Target,
    repo_shard: i64,
    epoch: SchedulerEpoch,
    context: i64,
}

impl Fixture {
    async fn new() -> Self {
        let db = TestDb::start().await;
        let pool = db.db().pool();
        let repository_id = sqlx::query_scalar(
            "WITH shards AS (
                 INSERT INTO storage_shards (kind, name, internal_url, external_url)
                 VALUES ('src', 'main', 'https://src.example', 'https://src.example'),
                        ('repo', 'main', 'https://repo.example', 'https://repo.example')
                 RETURNING kind, id
             ), project AS (
                 INSERT INTO projects (name, src_shard_id, repo_shard_id)
                 SELECT 'Composition', src.id, repo.id FROM shards src CROSS JOIN shards repo
                 WHERE src.kind = 'src' AND repo.kind = 'repo' RETURNING id
             ), composition AS (
                 INSERT INTO yocto_projects (project_id, role) SELECT id, 'composition' FROM project
             ), repo AS (
                 INSERT INTO repositories (project_id, name) SELECT id, 'standard' FROM project RETURNING id
             ), configured AS (
                 INSERT INTO repository_architectures (repository_id, arch, position)
                 SELECT id, 'x86_64', 0 FROM repo
             ) INSERT INTO yocto_targets (repository_id, arch)
               SELECT id, 'x86_64' FROM repo RETURNING repository_id",
        )
        .fetch_one(pool)
        .await
        .expect("seed a Yocto composition repository");
        let repo_shard = sqlx::query_scalar("SELECT id FROM storage_shards WHERE kind = 'repo'")
            .fetch_one(pool)
            .await
            .expect("read the composition's repository shard");
        let target = Target {
            repository_id,
            arch: "x86_64".parse().expect("valid target architecture"),
        };
        let epoch = SchedulerEpoch {
            arch: target.arch.clone(),
            epoch: 2,
        };
        sqlx::query(
            "INSERT INTO leader_epochs (name, epoch, holder, acquired_at)
             VALUES ($1, $2, 'scheduler', clock_timestamp())",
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
        .expect("store the fixture planning context");
        Self {
            db,
            target,
            repo_shard,
            epoch,
            context,
        }
    }

    fn pool(&self) -> &PgPool {
        self.db.db().pool()
    }

    async fn install_plan(&self, generation: i64, watermark: i64, units: &[(&str, &str)]) -> i64 {
        let mut tx = self
            .pool()
            .begin()
            .await
            .expect("begin plan fixture transaction");
        let plan = sqlx::query_scalar(
            "WITH task AS (
                 INSERT INTO yocto_tasks (kind, context_id, repository_id, arch, state,
                     max_attempts, attempt, generation, settled_at, output)
                 VALUES ('plan', $1, $2, $3, 'succeeded', 2, 1, $4, $5, '{}') RETURNING id
             ) INSERT INTO yocto_plans (context_id, repository_id, arch, epoch, generation,
                 settled_at, task_id, blob_sha256)
               SELECT $1, $2, $3, $6, $4, $5, id, $7 FROM task RETURNING id",
        )
        .bind(self.context)
        .bind(self.target.repository_id)
        .bind(self.target.arch.as_str())
        .bind(generation)
        .bind(watermark)
        .bind(self.epoch.epoch)
        .bind(B)
        .fetch_one(&mut *tx)
        .await
        .expect("seed a completed task and its plan");
        for (unit, signature) in units {
            sqlx::query(
                "INSERT INTO yocto_plan_units (plan_id, unit, pn, layer, recipe_path, appends, signature)
                 VALUES ($1, $2, $2, 'Layer', 'recipes/core.bb', '[]', $3)",
            )
            .bind(plan)
            .bind(*unit)
            .bind(*signature)
            .execute(&mut *tx)
            .await
            .expect("index the fixture plan unit");
        }
        sqlx::query("UPDATE yocto_targets SET current_plan_id = $1, requested_generation = $2 WHERE repository_id = $3")
            .bind(plan)
            .bind(generation)
            .bind(self.target.repository_id)
            .execute(&mut *tx)
            .await
            .expect("make the fixture plan current");
        tx.commit().await.expect("commit the fixture plan");
        plan
    }

    async fn enqueue(
        &self,
        plan: i64,
        jobs: &[YoctoWaveJob<'_>],
    ) -> Result<Vec<JobId>, BuildError> {
        let mut tx = self.pool().begin().await?;
        let jobs = enqueue_wave(
            &mut tx,
            &self.epoch,
            &self.target,
            &spec(plan, YoctoJobMode::Batch),
            jobs,
        )
        .await?;
        tx.commit().await?;
        Ok(jobs)
    }

    async fn enqueue_two_attempt_wave(&self, plan: i64, wave: &[YoctoWaveJob<'_>]) -> JobId {
        let jobs = self.enqueue(plan, wave).await.expect("enqueue a Yocto job");
        let [id] = jobs.as_slice() else {
            panic!("the wave must enqueue one job");
        };
        sqlx::query("UPDATE build_jobs SET max_attempts = 2 WHERE id = $1")
            .bind(id.get())
            .execute(self.pool())
            .await
            .expect("cap the fixture job at two attempts");
        *id
    }

    async fn dispatch(&self, id: JobId, lease_id: LeaseId) -> JobLease {
        // The ordinary dispatcher does not claim typed Yocto work.
        let attempt: i32 = sqlx::query_scalar(
            "UPDATE build_jobs SET state = 'dispatched', attempt = attempt + 1, lease_id = $2,
                 lease_expires_at = clock_timestamp() + interval '1 minute', session_id = 'worker',
                 worker_id = 'worker', host_arch = arch, dispatched_at = clock_timestamp()
             WHERE id = $1 AND state = 'scheduled' AND attempt < max_attempts RETURNING attempt",
        )
        .bind(id.get())
        .bind(i64::try_from(lease_id.get()).expect("valid fixture lease ID"))
        .fetch_one(self.pool())
        .await
        .expect("assign the fixture job's worker lease");
        JobLease {
            job: JobAttempt {
                id,
                attempt: Attempt::new(u32::try_from(attempt).expect("positive attempt")),
            },
            lease_id,
        }
    }

    async fn stored_job(&self, id: JobId) -> YoctoBuildJob {
        let mut conn = self.pool().acquire().await.expect("acquire job reader");
        PgBuildJobs
            .yocto_job(&mut conn, id)
            .await
            .expect("read the Yocto job")
            .expect("find the Yocto job")
    }

    async fn committed(&self, id: JobId, signing: bool) -> JobAttempt {
        let mut tx = self
            .pool()
            .begin()
            .await
            .expect("begin worker attempt fixture transaction");
        sqlx::query(
            "UPDATE build_jobs SET state = 'dispatched', attempt = 1, lease_id = $2,
                 lease_expires_at = clock_timestamp() + interval '1 minute', session_id = 'worker',
                 worker_id = 'worker', host_arch = arch, dispatched_at = clock_timestamp()
             WHERE id = $1",
        )
        .bind(id.get())
        .bind(LEASE.get() as i64)
        .execute(&mut *tx)
        .await
        .expect("assign the fixture job's worker lease");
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
        .expect("record a committed fixture attempt");
        tx.commit().await.expect("commit the fixture attempt");
        JobAttempt {
            id,
            attempt: Attempt::new(1),
        }
    }

    async fn watermarks(&self) -> (i64, i64) {
        sqlx::query_as("SELECT requested_generation, settle_seq FROM yocto_targets WHERE repository_id = $1 AND arch = $2")
            .bind(self.target.repository_id)
            .bind(self.target.arch.as_str())
            .fetch_one(self.pool())
            .await
            .expect("read the target's planning and settlement watermarks")
    }

    async fn result(&self, unit: &str) -> (String, String, Option<String>, Option<String>) {
        sqlx::query_as(
            "SELECT status, expected_signature, actual_signature, last_success_signature FROM yocto_unit_results
             WHERE repository_id = $1 AND arch = $2 AND unit = $3",
        )
        .bind(self.target.repository_id)
        .bind(self.target.arch.as_str())
        .bind(unit)
        .fetch_one(self.pool())
        .await
        .expect("read the reconciled unit result")
    }
}

fn job<'a>(job_name: &'a str, units: &'a [MultibuildName]) -> YoctoWaveJob<'a> {
    YoctoWaveJob {
        job_name,
        units,
        dispatch_score: 0.0,
    }
}

fn spec(plan_id: i64, mode: YoctoJobMode) -> YoctoJobSpec {
    YoctoJobSpec {
        version: YoctoSchemaVersion::V1,
        plan_id,
        mode,
    }
}

fn unit(name: &str) -> MultibuildName {
    name.parse().expect("valid fixture unit name")
}

fn signature(value: &str) -> Sha256 {
    value.parse().expect("valid fixture signature")
}

fn report(units: Vec<YoctoUnitResult>) -> YoctoBuildOutput {
    YoctoBuildOutput {
        schema_version: YoctoSchemaVersion::V1,
        units,
        artifacts: vec![],
    }
}

fn success(name: &str, actual: &str) -> YoctoUnitResult {
    YoctoUnitResult {
        unit: unit(name),
        status: YoctoUnitStatus::Succeeded {
            actual_signature: signature(actual),
        },
    }
}

fn blocked(name: &str, dependency: &str) -> YoctoUnitResult {
    YoctoUnitResult {
        unit: unit(name),
        status: YoctoUnitStatus::Blocked {
            dependency: unit(dependency),
        },
    }
}

fn build_artifact(name: &str, path: &str) -> YoctoBuildArtifact {
    YoctoBuildArtifact {
        unit: unit(name),
        path: path.parse().expect("valid artifact upload path"),
        sha256: signature(A),
        size: 4,
    }
}

fn applied(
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
