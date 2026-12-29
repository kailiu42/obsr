#![cfg(feature = "testing")]

use std::{
    num::{NonZeroU16, NonZeroU32},
    time::Duration,
};

use obsr_db::build::jobs::{
    BuildJobRepository, BuildJobState, CancelMode, CancelOutcome, CommitStatus, JobAttempt,
    JobLease, PgBuildJobQueue, PgBuildJobs, ResultFile, YoctoBuildJob, YoctoCommit,
};
use obsr_db::build::prpa_state::{
    PackStatusSnapshot, PgPrpaState, PrpaStateRepository, PrpaStateUpdate,
};
use obsr_db::build::scheduling::list_scheduling_targets;
use obsr_db::build::{BuildError, ReaperEpoch, SchedulerEpoch, Target};
use obsr_db::dispatch::DispatchQueue;
use obsr_db::source::meta::RepositoryPathKind;
use obsr_db::testing::{TestDb, expire_build_job_lease};
use obsr_db::yocto::planning::{
    self, Input, InputAction, PlanReceipt, Reconcile, Snapshot, Version,
};
use obsr_db::yocto::plans::{self, PlanIndex};
use obsr_db::yocto::results::{
    YoctoAppliedUnit, YoctoImport, YoctoImportStart, YoctoResultState, YoctoWaveJob, begin_import,
    enqueue_precise_wave, enqueue_wave, import_committed, job_units, reject_import, settle_lost,
    unit_results, unsettled_lost,
};
use obsr_db::yocto::tasks::{self, Completion, TaskKind};
use obsr_db::yocto::views::unit_history;
use obsr_model::types::{
    Attempt, BuildOutcome, FailureResolution, JobId, LeaseId, MultibuildName, RepoStateCode,
    ResourceTelemetry, ResourceVector, RetryState, Sha256,
};
use obsr_model::yocto::{
    YoctoBuildArtifact, YoctoBuildOutput, YoctoJobMode, YoctoJobSpec, YoctoModeReason,
    YoctoPackageKind, YoctoPlanUnit, YoctoRole, YoctoSchemaVersion, YoctoUnitResult,
    YoctoUnitStatus,
};
use serde_json::json;
use sqlx::postgres::PgListener;
use sqlx::{PgPool, PgTransaction};
use time::OffsetDateTime;
use tokio::sync::Barrier;
use tokio::time::{sleep, timeout};

const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const LEASE: LeaseId = LeaseId::new(7);
const DEADLINE: Duration = Duration::from_secs(5);
const MD5: &str = "0123456789abcdef0123456789abcdef";

#[path = "common/yocto_rebuild_requests.rs"]
mod rebuild_requests;

#[tokio::test]
async fn precise_wave_rejects_invalid_members_and_contexts_without_dispatching() {
    let f = Fixture::new().await;
    let plan = f.install_plan(1, 0, &[("a", A), ("b", B)]).await;
    let digest = f.plan_context_digest(plan).await;
    let a = [unit("a")];
    let b = [unit("b")];
    let unknown = [unit("unknown")];
    let spec_a = precise_spec(plan, &digest, "a");
    let spec_b = precise_spec(plan, &digest, "b:do_populate_sysroot");
    // B is the plan artifact digest, not its context digest.
    let wrong_a = precise_spec(plan, &signature(B), "a");
    let wrong_b = precise_spec(plan, &signature(B), "b");
    let bad_target = precise_spec(plan, &digest, "-invalid");
    let mut other_machine = spec_b.clone();
    other_machine.execution.as_mut().unwrap().machine = "different-machine".into();
    let other_plan = YoctoJobSpec {
        plan_id: plan + 1,
        ..spec_b.clone()
    };
    let other_reason = YoctoJobSpec {
        mode_reason: Some(YoctoModeReason::ColdStart),
        ..spec_b.clone()
    };
    let known = [(job("a", &a), &spec_a), (job("b", &b), &spec_b)];
    let stale = SchedulerEpoch {
        epoch: f.epoch.epoch - 1,
        ..f.epoch.clone()
    };
    let mut tx = f.pool().begin().await.expect("begin rejected waves");
    assert!(matches!(
        enqueue_precise_wave(&mut tx, &stale, &f.target, &known).await,
        Err(BuildError::Fenced)
    ));
    for wave in [
        [known[0], (job("unknown", &unknown), &spec_b)],
        [known[0], (job("duplicate-a", &a), &spec_b)],
        [known[0], (job("b", &b), &wrong_b)],
        [(job("a", &a), &wrong_a), (job("b", &b), &wrong_b)],
        [known[0], (job("b", &b), &bad_target)],
        [known[0], (job("b", &b), &other_machine)],
        [known[0], (job("b", &b), &other_plan)],
        [known[0], (job("b", &b), &other_reason)],
    ] {
        assert!(matches!(
            enqueue_precise_wave(&mut tx, &f.epoch, &f.target, &wave).await,
            Err(BuildError::InvalidInput)
        ));
    }
    tx.commit().await.expect("commit after rejecting the wave");
    let state: (i64, i64, bool, Option<String>) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM build_jobs), (SELECT count(*) FROM yocto_job_units),
                dispatched, wave_mode
         FROM yocto_plans WHERE id = $1",
    )
    .bind(plan)
    .fetch_one(f.pool())
    .await
    .expect("read wave state after rejection");
    assert_eq!(state, (0, 0, false, None));

    let enqueue = || async {
        let mut tx = f.pool().begin().await?;
        let result = enqueue_precise_wave(&mut tx, &f.epoch, &f.target, &known).await;
        tx.commit().await?;
        result
    };
    let (left, right) = tokio::join!(enqueue(), enqueue());
    assert!(matches!(
        (left, right),
        (Ok(ids), Err(BuildError::Conflict)) | (Err(BuildError::Conflict), Ok(ids))
            if ids.len() == 2
    ));
    f.db.close().await;
}

#[tokio::test]
async fn a_wave_waits_for_a_plan_started_after_settlement() {
    let f = Fixture::new().await;
    let first = f.install_plan(1, 0, &[("a", A), ("b", B)]).await;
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
        !obsr_db::yocto::results::unsettled_job(&mut tx, &f.target)
            .await
            .expect("read unsettled work after settlement")
    );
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
async fn settlement_and_explicit_requests_start_same_digest_plans() {
    let f = Fixture::new().await;
    // The installed plan predates the cursor. Recovery must use that plan's
    // context, not the newest immutable context for the target.
    let first = f.install_plan(1, 0, &[("a", A)]).await;
    let id = f
        .enqueue(first, &[job("batch", &[unit("a")])])
        .await
        .expect("enqueue work from the legacy plan")[0];
    let attempt = f.committed(id, false).await;

    let digest = signature(A);
    let inputs = json!({});
    let fixed = InputAction::Fixed(Input {
        digest: &digest,
        inputs: &inputs,
    });
    let before = f.planning_snapshot().await;
    let installed = before.current_plan.expect("recover the legacy plan");
    assert_eq!((installed.id, &installed.context_digest), (first, &digest));
    let mut tx = f.pool().begin().await.expect("begin result import");
    tasks::store_context(&mut tx, &f.target, &signature(B), &json!({"other": true}))
        .await
        .expect("store a newer context unassociated with the plan");
    let output = report(vec![success("a", B)]);
    let YoctoImportStart::Pending(handle) =
        begin_import(&mut tx, f.repo_shard, &f.target, attempt, LEASE, &output)
            .await
            .expect("begin importing the completed build")
    else {
        panic!("first import must be pending");
    };
    handle
        .apply(
            &[applied("a", YoctoResultState::Finished, Some(B), None)],
            &[],
        )
        .await
        .expect("settle the completed build");
    tx.commit().await.expect("commit result import");

    let mut tx = f.pool().begin().await.expect("begin import receipt check");
    assert!(
        import_committed(&mut tx, f.repo_shard, &f.target, attempt, LEASE)
            .await
            .expect("read the committed import receipt")
    );
    tx.rollback().await.expect("close import receipt check");
    assert_eq!(
        f.result("a").await,
        ("finished".into(), A.into(), Some(B.into()), None)
    );

    let after = f.planning_snapshot().await;
    assert_eq!(
        (after.state.requested_generation, after.state.settle_seq),
        (2, 1)
    );
    let legacy = after
        .effective
        .expect("recover the effective input from the legacy plan");
    assert_eq!(
        (legacy.input.id, legacy.generation, legacy.settled_at),
        (f.context, 1, Some(0))
    );
    assert_eq!(legacy.input.digest, digest);

    let mut tx = f.pool().begin().await.expect("begin settlement reconcile");
    assert_eq!(
        f.reconcile(&mut tx, before.version, fixed).await,
        Reconcile::Stale
    );
    let Reconcile::PlanStarted(task_id) = f.reconcile(&mut tx, after.version, fixed).await else {
        panic!("a settlement must start another plan without changing the context");
    };
    tx.commit().await.expect("commit post-settlement planning");

    let mut tx = f.pool().begin().await.expect("begin planner completion");
    let task = tasks::claim(&mut tx, TaskKind::Plan, 1, Duration::from_secs(30))
        .await
        .expect("claim the post-settlement plan")
        .pop()
        .expect("post-settlement task is pending");
    assert_eq!((task.lease.task_id, task.context_id), (task_id, f.context));
    let blob = signature(B);
    tasks::complete(
        &mut tx,
        task.lease,
        Completion::Planned {
            blob_sha256: &blob,
            stats: &json!({}),
        },
    )
    .await
    .expect("record the post-settlement planner artifact");
    tx.commit().await.expect("commit the planner completion");
    let ready = f
        .planning_snapshot()
        .await
        .ready_plan
        .expect("recover the planner completion without a task ID");
    assert_eq!(
        (ready.task_id, ready.generation, ready.settled_at),
        (task_id, 2, 1)
    );
    assert_eq!(ready.input.context_id, f.context);
    assert_eq!(ready.input.digest, digest);
    assert_eq!(ready.input.inputs, inputs);
    assert!(matches!(ready.receipt, PlanReceipt::Artifact(ref result) if result == &blob));

    let units = [plan_unit("a", B)];
    let mut tx = f.pool().begin().await.expect("begin plan installation");
    plans::ingest(
        &mut tx,
        &f.epoch,
        &f.target,
        task_id,
        Some(PlanIndex {
            blob_sha256: &blob,
            units: &units,
        }),
    )
    .await
    .expect("install the settlement replan");
    tx.commit().await.expect("commit replan installation");
    assert_eq!(
        f.result("a").await,
        ("succeeded".into(), A.into(), Some(B.into()), Some(B.into()))
    );

    let clean = f.planning_snapshot().await;
    let mut tx = f
        .pool()
        .begin()
        .await
        .expect("begin explicit request exercise");
    assert_eq!(
        f.reconcile(&mut tx, clean.version, fixed).await,
        Reconcile::Unchanged
    );
    let projection = PrpaStateUpdate {
        state: RepoStateCode::Finished,
        details: None,
        dirty: false,
        packstatus: PackStatusSnapshot {
            format: 1,
            packages: Default::default(),
        },
        lastcheck: None,
    };
    PgPrpaState
        .store_if_changed(&mut tx, &f.epoch, &f.target, &projection)
        .await
        .expect("publish the clean composition state");
    tx.commit().await.expect("commit the clean check");

    let mut tx = f.pool().begin().await.expect("begin rebuild request");
    plans::request(&mut tx, &f.target)
        .await
        .expect("request an explicit rebuild");
    assert_eq!(
        PgPrpaState
            .mark_dirty(&mut tx, &f.epoch, std::slice::from_ref(&f.target))
            .await
            .expect("mark the existing composition state dirty"),
        1
    );
    tx.commit()
        .await
        .expect("commit the explicit rebuild request");
    let pending = f.planning_snapshot().await;
    assert_eq!(
        (pending.state.requested_generation, pending.state.settle_seq),
        (3, 1)
    );
    let mut tx = f.pool().begin().await.expect("begin rebuild reconcile");
    assert!(
        PgPrpaState
            .load(&mut tx, &f.target)
            .await
            .expect("read the composition state for the rebuild")
            .expect("composition state exists")
            .content
            .dirty
    );
    assert!(matches!(
        f.reconcile(&mut tx, pending.version, InputAction::Resume).await,
        Reconcile::PlanStarted(rebuild) if rebuild != task_id
    ));
    let projection = PrpaStateUpdate {
        state: RepoStateCode::Scheduling,
        ..projection
    };
    PgPrpaState
        .store_if_changed(&mut tx, &f.epoch, &f.target, &projection)
        .await
        .expect("project the rebuild's scheduling state in the same transaction");
    tx.commit()
        .await
        .expect("commit the rebuild and projection");
    assert_eq!(
        f.watermarks().await,
        (3, 1),
        "reconcile must use the requested generation"
    );
    {
        let mut conn = f
            .pool()
            .acquire()
            .await
            .expect("acquire composition reader");
        let state = PgPrpaState
            .load(&mut conn, &f.target)
            .await
            .expect("read composition after rebuild reconcile")
            .expect("composition state exists");
        assert_eq!(state.content.state, RepoStateCode::Scheduling);
        assert!(!state.content.dirty);
    }
    f.db.close().await;
}

#[tokio::test]
async fn composition_discovery_preserves_explicit_path_order() {
    let f = Fixture::new().await;
    sqlx::query(
        "WITH ordinary AS (
             INSERT INTO projects (name, src_shard_id, repo_shard_id)
             SELECT 'Ordinary', src_shard_id, repo_shard_id FROM projects WHERE name = 'Composition'
             RETURNING id
         ), dependencies AS (
             INSERT INTO repositories (project_id, name)
             SELECT id, name FROM ordinary CROSS JOIN (VALUES ('alpha'), ('zeta')) AS names(name)
             RETURNING id, name
         ), configured AS (
             INSERT INTO repository_architectures (repository_id, arch, position)
             SELECT id, $2, 0 FROM dependencies WHERE name = 'alpha'
         ) INSERT INTO repository_paths (repository_id, kind, position, target_repository_id)
           SELECT $1::bigint, 'path', CASE name WHEN 'alpha' THEN 1 ELSE 0 END, id FROM dependencies
           UNION ALL
           SELECT $1, 'hostsystem', 0, id FROM dependencies WHERE name = 'alpha'",
    )
    .bind(f.target.repository_id)
    .bind(f.target.arch.as_str())
    .execute(f.pool())
    .await
    .expect("seed a composition with explicit paths and a host system");

    let mut conn = f.pool().acquire().await.expect("acquire target reader");
    let compositions: Vec<_> = list_scheduling_targets(&mut conn, &f.target.arch)
        .await
        .expect("discover targets for the scheduler architecture")
        .into_iter()
        .filter(|target| target.yocto_role == Some(YoctoRole::Composition))
        .collect();
    let [composition] = compositions.as_slice() else {
        panic!("only the configured composition belongs to the Yocto scheduler");
    };
    assert_eq!(composition.target, f.target);
    assert_eq!(
        composition
            .paths
            .iter()
            .filter(|path| path.kind == RepositoryPathKind::Path)
            .map(|path| path.target.repository().as_str())
            .collect::<Vec<_>>(),
        ["zeta", "alpha"]
    );
    assert!(
        composition
            .paths
            .iter()
            .any(|path| path.kind == RepositoryPathKind::HostSystem)
    );
    drop(conn);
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
    let output = report(vec![success("a", A)]);
    assert!(matches!(
        f.commit(
            first,
            YoctoCommit {
                outcome: &BuildOutcome::Succeeded,
                manifest: &[],
                output: Some(&output),
                telemetry: None,
                resolution: None,
            },
        )
        .await,
        Err(BuildError::Fenced)
    ));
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
    let mut listener = dispatch_listener(&f).await;
    assert_eq!(
        queue
            .requeue_expired(&reaper, 1)
            .await
            .expect("recover the final attempt in a batch"),
        1
    );
    assert_eq!(receive_hint(&mut listener).await, "job:x86_64");
    drop(listener);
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

#[tokio::test]
async fn commit_routes_by_job_kind_and_repository_shard() {
    let f = Fixture::new().await;
    let yocto = f.leased_batch(&["a"]).await;
    let package = f
        .dispatch(f.schedule_package().await, LeaseId::new(8))
        .await;
    let other_shard: i64 = sqlx::query_scalar(
        "INSERT INTO storage_shards (kind, name, internal_url, external_url)
         VALUES ('repo', 'alternate', 'https://other.example', 'https://other.example')
         RETURNING id",
    )
    .fetch_one(f.pool())
    .await
    .expect("seed another repository shard");
    let output = report(vec![success("a", A)]);
    let submission = || YoctoCommit {
        outcome: &BuildOutcome::Succeeded,
        manifest: &[],
        output: Some(&output),
        telemetry: None,
        resolution: None,
    };

    // Neither commit entry point may accept the wrong kind, even as a replay.
    for expected in [CommitStatus::Accepted, CommitStatus::AlreadyCommitted] {
        let mut tx = f
            .pool()
            .begin()
            .await
            .expect("begin rejected package commit");
        assert!(matches!(
            PgBuildJobs
                .commit_result(&mut tx, yocto, &BuildOutcome::Succeeded, &[])
                .await,
            Err(BuildError::Fenced)
        ));
        tx.rollback().await.expect("end rejected package commit");
        let mut tx = f.pool().begin().await.expect("begin wrong-shard commit");
        assert!(matches!(
            PgBuildJobs
                .commit_yocto_result(&mut tx, other_shard, yocto, submission())
                .await,
            Err(BuildError::Fenced)
        ));
        tx.rollback().await.expect("end wrong-shard commit");
        assert!(matches!(
            f.commit(package, submission()).await,
            Err(BuildError::Fenced)
        ));

        assert_eq!(
            f.commit(yocto, submission())
                .await
                .expect("commit Yocto result"),
            expected
        );
        let mut tx = f.pool().begin().await.expect("begin package result");
        assert_eq!(
            PgBuildJobs
                .commit_result(&mut tx, package, &BuildOutcome::Succeeded, &[])
                .await
                .expect("commit ordinary package result"),
            expected
        );
        tx.commit().await.expect("persist package result");
    }
    f.db.close().await;
}

#[tokio::test]
async fn commit_fences_old_attempts_and_leases_after_handover() {
    let f = Fixture::new().await;
    let first = f.leased_batch(&["a"]).await;
    let mut tx = f.pool().begin().await.expect("begin lease release");
    PgBuildJobs
        .release(&mut tx, first)
        .await
        .expect("release the first attempt");
    tx.commit().await.expect("persist lease release");

    let second = f.dispatch(first.job.id, LeaseId::new(8)).await;
    let mut tx = f.pool().begin().await.expect("begin lease handover");
    // The fixture assigns leases directly; handover uses the real sequence.
    sqlx::query("SELECT setval('build_job_lease_seq', $1)")
        .bind(i64::try_from(second.lease_id.get()).expect("valid fixture lease ID"))
        .execute(&mut *tx)
        .await
        .expect("advance the sequence to the fixture lease");
    let current = PgBuildJobs
        .hand_over(&mut tx, second, "replacement", Duration::from_secs(60))
        .await
        .expect("hand over the second attempt")
        .lease;
    tx.commit().await.expect("persist lease handover");
    let output = report(vec![success("a", A)]);
    let submission = || YoctoCommit {
        outcome: &BuildOutcome::Succeeded,
        manifest: &[],
        output: Some(&output),
        telemetry: None,
        resolution: None,
    };
    let stale = [
        first,
        JobLease {
            job: first.job,
            ..current
        },
        second,
    ];
    for expected in [CommitStatus::Accepted, CommitStatus::AlreadyCommitted] {
        for lease in stale {
            assert!(matches!(
                f.commit(lease, submission()).await,
                Err(BuildError::Fenced)
            ));
        }
        assert_eq!(
            f.commit(current, submission())
                .await
                .expect("commit with current lease"),
            expected
        );
    }
    f.db.close().await;
}

#[tokio::test]
async fn commit_fences_an_expired_yocto_lease() {
    let f = Fixture::new().await;
    let lease = f.leased_batch(&["a"]).await;
    let mut listener = PgListener::connect(f.db.url())
        .await
        .expect("open a dedicated dispatch listener");
    listener
        .listen("obsr_dispatch")
        .await
        .expect("listen for import hints");

    assert!(
        expire_build_job_lease(f.pool(), lease.job.id)
            .await
            .expect("expire the Yocto worker lease")
    );
    let output = report(vec![success("a", A)]);
    let status = f
        .commit(
            lease,
            YoctoCommit {
                outcome: &BuildOutcome::Succeeded,
                manifest: &[],
                output: Some(&output),
                telemetry: None,
                resolution: None,
            },
        )
        .await;
    assert!(matches!(status, Err(BuildError::Fenced)), "{status:?}");

    let stored = f.stored_job(lease.job.id).await;
    assert_eq!(stored.state, BuildJobState::Dispatched);
    assert_eq!(stored.committed_lease_id, None);

    let mut conn = f
        .pool()
        .acquire()
        .await
        .expect("acquire discovery connection");
    assert!(
        PgBuildJobs
            .finished_yocto_imports(&mut conn, f.repo_shard, None, 10)
            .await
            .expect("scan after the fenced commit")
            .is_empty()
    );
    sqlx::query("SELECT pg_notify('obsr_dispatch', 'end-of-commit-notifications')")
        .execute(&mut *conn)
        .await
        .expect("send an ordering marker after the rejected commit");
    assert_eq!(
        receive_hint(&mut listener).await,
        "end-of-commit-notifications"
    );

    drop(conn);
    drop(listener);
    f.db.close().await;
}

#[tokio::test]
async fn cancellation_fences_results_except_for_the_requested_outcome() {
    for mode in [CancelMode::Discard, CancelMode::Kill, CancelMode::BadHost] {
        let f = Fixture::new().await;
        let lease = f.leased_batch(&["a"]).await;
        let mut tx = f.pool().begin().await.expect("begin cancellation");
        PgBuildJobs
            .cancel(&mut tx, &f.epoch, lease.job, mode)
            .await
            .expect("request worker cancellation");
        tx.commit().await.expect("persist cancellation");

        let succeeded = report(vec![success("a", A)]);
        assert!(matches!(
            f.commit(
                lease,
                YoctoCommit {
                    outcome: &BuildOutcome::Succeeded,
                    manifest: &[],
                    output: Some(&succeeded),
                    telemetry: None,
                    resolution: None,
                },
            )
            .await,
            Err(BuildError::Fenced)
        ));
        let failed = report(vec![failed("a", None)]);
        let manifest = [result_file("logfile", 4, signature(A))];
        let status = f
            .commit(
                lease,
                YoctoCommit {
                    outcome: &BuildOutcome::Failed,
                    manifest: &manifest,
                    output: Some(&failed),
                    telemetry: None,
                    resolution: Some(resource_retry()),
                },
            )
            .await;
        if mode == CancelMode::Kill {
            assert_eq!(
                status.expect("accept killed build's failure"),
                CommitStatus::Accepted
            );
            let result: String = sqlx::query_scalar(
                "SELECT result FROM build_jobs WHERE id = $1 AND state = 'finished'",
            )
            .bind(lease.job.id.get())
            .fetch_one(f.pool())
            .await
            .expect("find finished result after kill");
            assert_eq!(result, "failed");
        } else {
            assert!(matches!(status, Err(BuildError::Fenced)));
            assert_eq!(f.stored_job(lease.job.id).await.committed_lease_id, None);
        }
        let badhost = f
            .commit(lease, log_only(&BuildOutcome::BadHost, &manifest))
            .await;
        match mode {
            CancelMode::BadHost => {
                assert_eq!(
                    badhost.expect("accept the requested bad host"),
                    CommitStatus::Accepted
                );
                let row: (String, bool) = sqlx::query_as(
                    "SELECT state, badhost_deadline(badhosts, badhost_generations, 'worker', 0)
                         = committed_at + interval '15 minutes'
                     FROM build_jobs WHERE id = $1",
                )
                .bind(lease.job.id.get())
                .fetch_one(f.pool())
                .await
                .expect("read the requeue and worker penalty");
                assert_eq!(row, ("scheduled".to_owned(), true));
            }
            // An accepted kill can only be replayed with the original outcome.
            CancelMode::Kill => assert!(matches!(badhost, Err(BuildError::Conflict))),
            _ => assert!(matches!(badhost, Err(BuildError::Fenced))),
        }
        f.db.close().await;
    }
}

#[tokio::test]
async fn yocto_cancel_fences_leadership_and_leaves_nonmatching_attempts_untouched() {
    let f = Fixture::new().await;
    let plan = f.install_plan(1, 0, &[("a", A), ("b", A)]).await;
    let id = f
        .enqueue_two_attempt_wave(plan, &[job("batch", &[unit("a")])])
        .await;
    let first = f.dispatch(id, LEASE).await;
    let mut tx = f.pool().begin().await.expect("begin lease release");
    PgBuildJobs
        .release(&mut tx, first)
        .await
        .expect("release the first attempt");
    tx.commit().await.expect("persist the release");
    let current = f.dispatch(id, LeaseId::new(8)).await;
    sqlx::query("UPDATE build_jobs SET updated_at = '-infinity' WHERE id = $1")
        .bind(id.get())
        .execute(f.pool())
        .await
        .expect("mark the current attempt's timestamp");

    let other_repository = Target {
        repository_id: sqlx::query_scalar(
            "INSERT INTO repositories (project_id, name)
             SELECT project_id, 'other' FROM repositories WHERE id = $1 RETURNING id",
        )
        .bind(f.target.repository_id)
        .fetch_one(f.pool())
        .await
        .expect("create another repository"),
        ..f.target.clone()
    };
    let other_arch = Target {
        arch: "aarch64".parse().expect("valid target architecture"),
        ..f.target.clone()
    };
    let other_epoch = SchedulerEpoch {
        arch: other_arch.arch.clone(),
        epoch: f.epoch.epoch,
    };
    sqlx::query(
        "INSERT INTO leader_epochs (name, epoch, holder, acquired_at)
         VALUES ($1, $2, 'scheduler', clock_timestamp())",
    )
    .bind(SchedulerEpoch::election_name(&other_epoch.arch))
    .bind(other_epoch.epoch)
    .execute(f.pool())
    .await
    .expect("seed the other architecture's scheduler epoch");
    let stale = SchedulerEpoch {
        epoch: f.epoch.epoch - 1,
        ..f.epoch.clone()
    };
    for (epoch, target) in [(&f.epoch, &other_arch), (&stale, &f.target)] {
        let mut tx = f.pool().begin().await.expect("begin fenced cancellation");
        assert!(matches!(
            PgBuildJobs
                .cancel_yocto(&mut tx, epoch, target, current.job, None, CancelMode::Kill)
                .await,
            Err(BuildError::Fenced)
        ));
        tx.rollback().await.expect("end fenced cancellation");
    }

    let unpinned = unit("b");
    for (epoch, target, job, unit) in [
        (&f.epoch, &other_repository, current.job, None),
        (&other_epoch, &other_arch, current.job, None),
        (&f.epoch, &f.target, current.job, Some(&unpinned)),
        (&f.epoch, &f.target, first.job, None),
    ] {
        let mut tx = f
            .pool()
            .begin()
            .await
            .expect("begin nonmatching cancellation");
        assert_eq!(
            PgBuildJobs
                .cancel_yocto(&mut tx, epoch, target, job, unit, CancelMode::Kill)
                .await
                .expect("ignore the nonmatching cancellation"),
            None
        );
        tx.commit().await.expect("end nonmatching cancellation");
        let unchanged: bool =
            sqlx::query_scalar("SELECT updated_at = '-infinity' FROM build_jobs WHERE id = $1")
                .bind(id.get())
                .fetch_one(f.pool())
                .await
                .expect("read the untouched timestamp");
        assert!(unchanged);
    }
    let stored = f.stored_job(id).await;
    assert_eq!(stored.job, current.job);
    assert_eq!(stored.lease_id, Some(current.lease_id));
    assert_eq!(stored.state, BuildJobState::Dispatched);
    assert_eq!(stored.cancel_mode, None);

    let mut tx = f
        .pool()
        .begin()
        .await
        .expect("begin dispatched cancellation");
    for (requested, mode, changed) in [
        (CancelMode::Kill, CancelMode::Kill, true),
        (CancelMode::BadHost, CancelMode::Kill, false),
        (CancelMode::Discard, CancelMode::Discard, true),
    ] {
        assert_eq!(
            PgBuildJobs
                .cancel_yocto(&mut tx, &f.epoch, &f.target, current.job, None, requested)
                .await
                .expect("keep the stronger cancellation mode"),
            Some(CancelOutcome::Requested { mode, changed })
        );
    }
    tx.commit().await.expect("persist the cancellation request");
    f.db.close().await;
}

#[tokio::test]
async fn yocto_cancel_wins_the_row_lock_and_fences_a_successful_result() {
    let f = Fixture::new().await;
    let lease = f.leased_batch(&["a"]).await;
    let mut tx = f.pool().begin().await.expect("begin build start");
    PgBuildJobs
        .mark_started(&mut tx, lease)
        .await
        .expect("start the leased build");
    tx.commit().await.expect("persist build start");

    let mut cancel = f.pool().begin().await.expect("begin cancellation");
    assert_eq!(
        PgBuildJobs
            .cancel_yocto(
                &mut cancel,
                &f.epoch,
                &f.target,
                lease.job,
                None,
                CancelMode::Kill,
            )
            .await
            .expect("request a kill before committing the result"),
        Some(CancelOutcome::Requested {
            mode: CancelMode::Kill,
            changed: true,
        })
    );
    let mut commit = f.pool().begin().await.expect("begin result commit");
    let waiter_pid = backend_pid(&mut commit).await;
    let output = report(vec![success("a", A)]);
    let submission = YoctoCommit {
        output: Some(&output),
        ..log_only(&BuildOutcome::Succeeded, &[])
    };
    let (result, ()) = timeout(DEADLINE, async {
        tokio::join!(
            PgBuildJobs.commit_yocto_result(&mut commit, f.repo_shard, lease, submission),
            commit_after_lock_wait(f.pool(), cancel, waiter_pid)
        )
    })
    .await
    .expect("the result commit must wait for cancellation and then resume");
    assert!(matches!(result, Err(BuildError::Fenced)));
    commit.rollback().await.expect("end rejected result commit");

    let stored = f.stored_job(lease.job.id).await;
    assert_eq!(stored.state, BuildJobState::Building);
    assert_eq!(stored.cancel_mode, Some(CancelMode::Kill));
    assert_eq!(stored.committed_lease_id, None);
    let mut conn = f.pool().acquire().await.expect("open history reader");
    assert!(
        unit_history(&mut conn, f.project_id, &f.target, &unit("a"), None, 1)
            .await
            .expect("read history after cancellation won")
            .is_empty()
    );
    drop(conn);
    f.db.close().await;
}

#[tokio::test]
async fn yocto_result_wins_the_row_lock_and_remains_importable_after_cancellation() {
    let f = Fixture::new().await;
    let lease = f.leased_batch(&["a"]).await;
    let output = report(vec![success("a", A)]);
    let manifest = [result_file("logfile", 4, signature(A))];
    let submission = YoctoCommit {
        output: Some(&output),
        ..log_only(&BuildOutcome::Succeeded, &manifest)
    };
    let mut commit = f.pool().begin().await.expect("begin result commit");
    assert_eq!(
        PgBuildJobs
            .commit_yocto_result(&mut commit, f.repo_shard, lease, submission)
            .await
            .expect("accept the successful result"),
        CommitStatus::Accepted
    );
    let updated_at: OffsetDateTime =
        sqlx::query_scalar("SELECT updated_at FROM build_jobs WHERE id = $1")
            .bind(lease.job.id.get())
            .fetch_one(&mut *commit)
            .await
            .expect("read the timestamp of the accepted result");
    let mut cancel = f.pool().begin().await.expect("begin cancellation");
    let waiter_pid = backend_pid(&mut cancel).await;
    let (result, ()) = timeout(DEADLINE, async {
        tokio::join!(
            PgBuildJobs.cancel_yocto(
                &mut cancel,
                &f.epoch,
                &f.target,
                lease.job,
                None,
                CancelMode::Discard,
            ),
            commit_after_lock_wait(f.pool(), commit, waiter_pid)
        )
    })
    .await
    .expect("cancellation must wait for the result commit and then resume");
    assert_eq!(result.expect("ignore the finished job"), None);
    cancel.commit().await.expect("end ignored cancellation");

    let mut conn = f.pool().acquire().await.expect("open result reader");
    let (result, sqlx::types::Json(stored_manifest), unchanged): (
        String,
        sqlx::types::Json<Vec<ResultFile>>,
        bool,
    ) = sqlx::query_as("SELECT result, manifest, updated_at = $2 FROM build_jobs WHERE id = $1")
        .bind(lease.job.id.get())
        .bind(updated_at)
        .fetch_one(&mut *conn)
        .await
        .expect("read the preserved result and manifest");
    assert_eq!(result, "succeeded");
    assert_eq!(stored_manifest, manifest);
    assert!(unchanged);

    let [import]: [_; 1] = PgBuildJobs
        .finished_yocto_imports(&mut conn, f.repo_shard, None, 10)
        .await
        .expect("discover the finished result")
        .try_into()
        .expect("exactly one import survives the cancellation");
    assert_eq!(import.job, lease.job);
    assert_eq!(import.committed_lease_id, lease.lease_id);
    assert_eq!(import.target, f.target);

    let mut tx = f.pool().begin().await.expect("begin result import");
    let YoctoImportStart::Pending(handle) = begin_import(
        &mut tx,
        f.repo_shard,
        &import.target,
        import.job,
        import.committed_lease_id,
        &output,
    )
    .await
    .expect("open the import that survived cancellation") else {
        panic!("the result has not been imported yet");
    };
    handle
        .apply(
            &[applied("a", YoctoResultState::Succeeded, Some(A), None)],
            &[],
        )
        .await
        .expect("adopt the preserved result");
    let name = unit("a");
    assert!(
        unit_history(&mut conn, f.project_id, &f.target, &name, None, 2)
            .await
            .expect("read history before commit")
            .is_empty()
    );
    tx.commit()
        .await
        .expect("publish adopted history atomically");
    let [record]: [_; 1] = unit_history(&mut conn, f.project_id, &f.target, &name, None, 2)
        .await
        .expect("read history after import")
        .try_into()
        .expect("exactly one adopted result");
    assert_eq!(record.job, lease.job);
    drop(conn);
    f.db.close().await;
}

#[tokio::test]
async fn rollback_allows_reacceptance_and_only_the_finished_commit_is_discoverable() {
    let f = Fixture::new().await;
    let lease = f.leased_batch(&["a"]).await;
    let output = report(vec![success("a", A)]);
    let submission = || YoctoCommit {
        outcome: &BuildOutcome::Succeeded,
        manifest: &[],
        output: Some(&output),
        telemetry: None,
        resolution: None,
    };
    let mut listener = PgListener::connect(f.db.url())
        .await
        .expect("open a dedicated dispatch listener");
    listener
        .listen("obsr_dispatch")
        .await
        .expect("listen for import hints");

    let mut tx = f
        .pool()
        .begin()
        .await
        .expect("begin reversible worker commit");
    assert_eq!(
        PgBuildJobs
            .commit_yocto_result(&mut tx, f.repo_shard, lease, submission())
            .await
            .expect("accept result inside the transaction"),
        CommitStatus::Accepted
    );
    tx.rollback().await.expect("roll back result");

    let mut conn = f
        .pool()
        .acquire()
        .await
        .expect("acquire discovery connection");
    assert!(
        PgBuildJobs
            .finished_yocto_imports(&mut conn, f.repo_shard, None, 10)
            .await
            .expect("scan after the rollback")
            .is_empty()
    );
    assert_eq!(
        f.commit(lease, submission())
            .await
            .expect("retry the rolled-back commit"),
        CommitStatus::Accepted
    );
    assert_eq!(
        f.commit(lease, submission())
            .await
            .expect("replay the persisted commit"),
        CommitStatus::AlreadyCommitted
    );
    assert_eq!(
        receive_hint(&mut listener).await,
        format!("import:{}", f.repo_shard)
    );
    assert_eq!(receive_hint(&mut listener).await, "job:x86_64");
    sqlx::query("SELECT pg_notify('obsr_dispatch', 'end-of-commit-notifications')")
        .execute(&mut *conn)
        .await
        .expect("send an ordering marker after the replay");
    assert_eq!(
        receive_hint(&mut listener).await,
        "end-of-commit-notifications"
    );

    let [import]: [_; 1] = PgBuildJobs
        .finished_yocto_imports(&mut conn, f.repo_shard, None, 10)
        .await
        .expect("discover finished jobs on the repository shard")
        .try_into()
        .expect("exactly one import from the persisted result");
    assert_eq!(import.job, lease.job);
    assert_eq!(import.committed_lease_id, lease.lease_id);
    assert_eq!(import.target, f.target);
    assert_eq!(import.job_name, "batch");

    let mut tx = f.pool().begin().await.expect("begin discovered import");
    let YoctoImportStart::Pending(handle) = begin_import(
        &mut tx,
        f.repo_shard,
        &import.target,
        import.job,
        import.committed_lease_id,
        &output,
    )
    .await
    .expect("start the discovered import") else {
        panic!("the finished result must be pending import");
    };
    handle
        .apply(
            &[applied("a", YoctoResultState::Succeeded, Some(A), None)],
            &[],
        )
        .await
        .expect("settle the discovered import");
    tx.commit().await.expect("commit import settlement");
    assert!(
        PgBuildJobs
            .finished_yocto_imports(&mut conn, f.repo_shard, None, 10)
            .await
            .expect("rescan after import")
            .is_empty()
    );
    drop(conn);
    drop(listener);
    f.db.close().await;
}

#[tokio::test]
async fn concurrent_commits_accept_one_result_and_replay_only_its_payload() {
    for same_payload in [true, false] {
        let f = Fixture::new().await;
        let lease = f.leased_batch(&["a"]).await;
        let left = report(vec![success("a", A)]);
        let right = report(vec![success("a", if same_payload { A } else { B })]);
        let ready = Barrier::new(2);
        let submit = async |output: &YoctoBuildOutput| {
            let mut tx = f.pool().begin().await.expect("begin concurrent commit");
            ready.wait().await;
            let result = PgBuildJobs
                .commit_yocto_result(
                    &mut tx,
                    f.repo_shard,
                    lease,
                    YoctoCommit {
                        outcome: &BuildOutcome::Succeeded,
                        manifest: &[],
                        output: Some(output),
                        telemetry: None,
                        resolution: None,
                    },
                )
                .await;
            if result.is_ok() {
                tx.commit().await.expect("persist concurrent result");
            } else {
                tx.rollback().await.expect("end rejected concurrent commit");
            }
            result
        };
        let (first, second) = timeout(DEADLINE, async {
            tokio::join!(submit(&left), submit(&right))
        })
        .await
        .expect("both commit transactions must complete");
        match (same_payload, first, second) {
            (true, Ok(CommitStatus::Accepted), Ok(CommitStatus::AlreadyCommitted))
            | (true, Ok(CommitStatus::AlreadyCommitted), Ok(CommitStatus::Accepted)) => (),
            (false, Ok(CommitStatus::Accepted), Err(BuildError::Conflict))
            | (false, Err(BuildError::Conflict), Ok(CommitStatus::Accepted)) => (),
            actual => panic!("unexpected results from competing commits: {actual:?}"),
        }
        f.db.close().await;
    }
}

#[tokio::test]
async fn replay_canonicalizes_order_but_binds_unit_signatures_states_and_artifact_owners() {
    let f = Fixture::new().await;
    let lease = f.leased_batch(&["a", "b", "c", "d"]).await;
    let mut output = report(vec![
        success("a", A),
        success("b", A),
        success("c", A),
        failed("d", None),
    ]);
    output.artifacts = vec![
        build_artifact("a", "deploy/a.bin"),
        build_artifact("b", "deploy/b.bin"),
    ];
    let mut manifest = vec![
        artifact_file(&output.artifacts[0]),
        result_file("meta", 8, signature(B)),
        artifact_file(&output.artifacts[1]),
        result_file("logfile", 16, signature(A)),
    ];
    let outcome = &BuildOutcome::Failed;
    assert_eq!(
        f.commit(
            lease,
            YoctoCommit {
                outcome,
                manifest: &manifest,
                output: Some(&output),
                telemetry: None,
                resolution: None,
            }
        )
        .await
        .expect("commit the partially successful report"),
        CommitStatus::Accepted
    );
    let mut reordered = output.clone();
    reordered.units.reverse();
    reordered.artifacts.reverse();
    manifest.reverse();
    assert_eq!(
        f.commit(
            lease,
            YoctoCommit {
                outcome,
                manifest: &manifest,
                output: Some(&reordered),
                telemetry: None,
                resolution: None,
            }
        )
        .await
        .expect("replay report and manifest in a different order"),
        CommitStatus::AlreadyCommitted
    );

    let mut signature_changed = output.clone();
    signature_changed.units[0] = success("a", B);
    let mut state_changed = output.clone();
    state_changed.units[2].status = YoctoUnitStatus::Failed {
        actual_signature: Some(signature(A)),
        details: None,
    };
    let mut owner_changed = output;
    owner_changed.artifacts[0].unit = unit("b");
    for (change, output) in [
        ("actual signature", signature_changed),
        ("artifact-less unit's state", state_changed),
        ("artifact owner (another succeeded unit)", owner_changed),
    ] {
        let result = f
            .commit(
                lease,
                YoctoCommit {
                    outcome,
                    manifest: &manifest,
                    output: Some(&output),
                    telemetry: None,
                    resolution: None,
                },
            )
            .await;
        assert!(
            matches!(result, Err(BuildError::Conflict)),
            "{change}: {result:?}"
        );
    }
    f.db.close().await;
}

#[tokio::test]
async fn commit_rejects_incomplete_members_and_unverified_or_invalid_outputs() {
    let f = Fixture::new().await;
    let lease = f.leased_batch(&["a", "b"]).await;
    let mut output = report(vec![success("a", A), failed("b", None)]);
    output.artifacts = vec![build_artifact("a", "deploy/a.bin")];
    let manifest = vec![artifact_file(&output.artifacts[0])];
    let outcome = &BuildOutcome::Failed;

    let mut absent_member = output.clone();
    absent_member.units.pop();
    let mut extra_member = output.clone();
    extra_member.units.push(success("extra", A));
    let mut duplicate_member = output.clone();
    duplicate_member.units.push(success("a", A));
    let mut duplicate_artifact = output.clone();
    duplicate_artifact
        .artifacts
        .push(output.artifacts[0].clone());
    let mut failed_owner = output.clone();
    failed_owner.artifacts[0].unit = unit("b");
    let mut unknown_owner = output.clone();
    unknown_owner.artifacts[0].unit = unit("extra");
    let mut nul = output.clone();
    nul.units[1] = failed("b", Some("invalid\0diagnostic"));
    for (change, output) in [
        ("absent member", absent_member),
        ("extra member", extra_member),
        ("duplicate member", duplicate_member),
        ("duplicate artifact", duplicate_artifact),
        ("failed artifact owner", failed_owner),
        ("unknown artifact owner", unknown_owner),
        ("NUL diagnostic", nul),
    ] {
        let result = f
            .commit(
                lease,
                YoctoCommit {
                    outcome,
                    manifest: &manifest,
                    output: Some(&output),
                    telemetry: None,
                    resolution: None,
                },
            )
            .await;
        assert!(
            matches!(result, Err(BuildError::InvalidInput)),
            "{change}: {result:?}"
        );
    }
    let mut wrong_size = manifest.clone();
    wrong_size[0].size += 1;
    let mut wrong_sha = manifest.clone();
    wrong_sha[0].sha256 = signature(B);
    let mut duplicated_file = manifest.clone();
    duplicated_file.push(manifest[0].clone());
    let mut extra_file = manifest.clone();
    extra_file.push(result_file("arbitrary.txt", 1, signature(B)));
    for (change, manifest) in [
        ("missing artifact upload", vec![]),
        ("artifact size mismatch", wrong_size),
        ("artifact SHA-256 mismatch", wrong_sha),
        ("duplicate manifest entry", duplicated_file),
        ("arbitrary extra file", extra_file),
    ] {
        let result = f
            .commit(
                lease,
                YoctoCommit {
                    outcome,
                    manifest: &manifest,
                    output: Some(&output),
                    telemetry: None,
                    resolution: None,
                },
            )
            .await;
        assert!(
            matches!(result, Err(BuildError::InvalidInput)),
            "{change}: {result:?}"
        );
    }
    assert!(matches!(
        f.commit(
            lease,
            YoctoCommit {
                outcome: &BuildOutcome::BadHost,
                manifest: &manifest,
                output: Some(&output),
                telemetry: None,
                resolution: None,
            },
        )
        .await,
        Err(BuildError::InvalidInput)
    ));
    assert_eq!(
        f.commit(
            lease,
            YoctoCommit {
                outcome,
                manifest: &manifest,
                output: Some(&output),
                telemetry: None,
                resolution: None,
            }
        )
        .await
        .expect("accept the original valid submission after all rejections"),
        CommitStatus::Accepted
    );
    f.db.close().await;
}

#[tokio::test]
async fn outputless_failure_settles_without_importing() {
    let f = Fixture::new().await;
    let lease = f.leased_batch(&["a"]).await;
    let manifest = [
        result_file("meta", 4, signature(B)),
        result_file("logfile", 4, signature(A)),
    ];
    for (outcome, files) in [
        (BuildOutcome::Succeeded, &manifest[..]),
        (BuildOutcome::BadHost, &manifest[..1]),
        (
            BuildOutcome::Failed,
            &[result_file("deploy/a.bin", 4, signature(A))][..],
        ),
    ] {
        assert!(matches!(
            f.commit(lease, log_only(&outcome, files)).await,
            Err(BuildError::InvalidInput)
        ));
    }

    sqlx::query("UPDATE build_jobs SET max_attempts = 1 WHERE id = $1")
        .bind(lease.job.id.get())
        .execute(f.pool())
        .await
        .expect("exhaust the job's attempt budget");
    let mut listener = dispatch_listener(&f).await;
    assert_eq!(
        f.commit(
            lease,
            YoctoCommit {
                resolution: Some(resource_retry()),
                ..log_only(&BuildOutcome::Failed, &manifest)
            },
        )
        .await
        .expect("accept outputless failure when a retry cannot be applied"),
        CommitStatus::Accepted
    );
    assert_eq!(
        f.commit(lease, log_only(&BuildOutcome::Failed, &manifest))
            .await
            .expect("replay outputless failure"),
        CommitStatus::AlreadyCommitted
    );
    assert!(matches!(
        f.commit(lease, log_only(&BuildOutcome::Failed, &manifest[..1]))
            .await,
        Err(BuildError::Conflict)
    ));
    assert_eq!(receive_hint(&mut listener).await, "job:x86_64");
    drop(listener);

    let mut conn = f.pool().acquire().await.expect("open discovery connection");
    assert!(
        PgBuildJobs
            .finished_yocto_imports(&mut conn, f.repo_shard, None, 10)
            .await
            .expect("scan finished jobs")
            .is_empty()
    );
    let [lost]: [_; 1] = unsettled_lost(&mut conn, &f.epoch, &f.target.arch, 10)
        .await
        .expect("discover lost attempt")
        .try_into()
        .expect("one lost attempt");
    assert_eq!(lost.target, f.target);
    assert_eq!(lost.job, lease.job);
    assert_eq!(lost.state, BuildJobState::Failed);
    let reason = lost
        .failure_reason
        .as_deref()
        .expect("record failure reason");
    assert_eq!(reason, "worker_failed");
    let mut tx = f.pool().begin().await.expect("begin lost settlement");
    let YoctoImport::Applied(applied) =
        settle_lost(&mut tx, &f.epoch, &lost.target, lost.job, reason)
            .await
            .expect("settle the failure without importing it")
    else {
        panic!("first settlement must apply");
    };
    assert_eq!(applied[0].unit, unit("a"));
    assert_eq!(applied[0].state, YoctoResultState::Failed);
    tx.commit().await.expect("commit lost settlement");
    assert!(
        unsettled_lost(&mut conn, &f.epoch, &f.target.arch, 10)
            .await
            .expect("scan after settlement")
            .is_empty()
    );
    drop(conn);
    f.db.close().await;
}

#[tokio::test]
async fn lost_discovery_lists_cancelled_and_exhausted_jobs_in_id_order() {
    let f = Fixture::new().await;
    let plan = f.install_plan(1, 0, &[("a", A), ("b", A), ("c", A)]).await;
    let digest = f.plan_context_digest(plan).await;
    let mut tx = f.pool().begin().await.expect("begin precise wave");
    let [finished, exhausted, cancelled]: [_; 3] = enqueue_precise_wave(
        &mut tx,
        &f.epoch,
        &f.target,
        &[
            (job("a", &[unit("a")]), &precise_spec(plan, &digest, "a")),
            (job("b", &[unit("b")]), &precise_spec(plan, &digest, "b")),
            (job("c", &[unit("c")]), &precise_spec(plan, &digest, "c")),
        ],
    )
    .await
    .expect("enqueue a precise wave")
    .try_into()
    .expect("one job per unit");
    tx.commit().await.expect("commit wave");
    let finished = f.dispatch(finished, LEASE).await;
    f.commit(
        finished,
        YoctoCommit {
            output: Some(&report(vec![success("a", A)])),
            ..log_only(&BuildOutcome::Succeeded, &[])
        },
    )
    .await
    .expect("finish the importable job");
    sqlx::query("UPDATE build_jobs SET max_attempts = 1 WHERE id = $1")
        .bind(exhausted.get())
        .execute(f.pool())
        .await
        .expect("limit another job to one attempt");
    let exhausted = f.dispatch(exhausted, LeaseId::new(8)).await;
    f.commit(exhausted, log_only(&BuildOutcome::BadHost, &[]))
        .await
        .expect("return a final bad host to the exhausted queue");
    let cancelled = JobAttempt {
        id: cancelled,
        attempt: Attempt::new(0),
    };
    let mut listener = dispatch_listener(&f).await;
    let mut tx = f
        .pool()
        .begin()
        .await
        .expect("begin immediate cancellation");
    assert_eq!(
        PgBuildJobs
            .cancel_yocto(
                &mut tx,
                &f.epoch,
                &f.target,
                cancelled,
                Some(&unit("c")),
                CancelMode::Discard,
            )
            .await
            .expect("cancel the unleased job"),
        Some(CancelOutcome::Cancelled)
    );
    tx.commit().await.expect("commit cancellation");
    assert_eq!(receive_hint(&mut listener).await, "job:x86_64");
    drop(listener);

    let package = f.schedule_package().await;
    sqlx::query("UPDATE build_jobs SET state = 'failed' WHERE id = $1")
        .bind(package.get())
        .execute(f.pool())
        .await
        .expect("fail a package job in this architecture");
    sqlx::query(
        "INSERT INTO build_jobs (repository_id, arch, package_name, repo_shard_id, job_name,
                                 srcmd5, versrel, bcnt, epoch, kind, task_spec, state)
         SELECT repository_id, 'aarch64', package_name, repo_shard_id, job_name, srcmd5, versrel,
                bcnt, epoch, kind, task_spec, 'failed' FROM build_jobs WHERE id = $1",
    )
    .bind(exhausted.job.id.get())
    .execute(f.pool())
    .await
    .expect("seed a lost Yocto job in another architecture");
    let mut conn = f.pool().acquire().await.expect("open discovery connection");
    let stale = SchedulerEpoch {
        epoch: f.epoch.epoch - 1,
        ..f.epoch.clone()
    };
    assert!(matches!(
        unsettled_lost(&mut conn, &stale, &f.target.arch, 10).await,
        Err(BuildError::Fenced)
    ));
    for limit in [1, 256] {
        let observed: Vec<_> = unsettled_lost(&mut conn, &f.epoch, &f.target.arch, limit)
            .await
            .expect("scan lost jobs")
            .into_iter()
            .map(|row| (row.job, row.state))
            .collect();
        let expected = [
            (exhausted.job, BuildJobState::Scheduled),
            (cancelled, BuildJobState::Cancelled),
        ];
        assert_eq!(observed, expected[..(limit as usize).min(expected.len())]);
    }
    drop(conn);
    f.db.close().await;
}

#[tokio::test]
async fn resource_retry_archives_telemetry_without_finishing_or_importing_output() {
    let f = Fixture::new().await;
    let lease = f.leased_batch(&["a", "b"]).await;
    let mut output = report(vec![success("a", A), failed("b", None)]);
    output.artifacts.push(build_artifact("a", "deploy/a.bin"));
    let manifest = [artifact_file(&output.artifacts[0])];
    let mut listener = dispatch_listener(&f).await;
    let submission = YoctoCommit {
        outcome: &BuildOutcome::Failed,
        manifest: &manifest,
        output: Some(&output),
        telemetry: Some(ResourceTelemetry {
            oom_kills: Some(1),
            ..ResourceTelemetry::default()
        }),
        resolution: Some(resource_retry()),
    };
    assert_eq!(
        f.commit(lease, submission)
            .await
            .expect("requeue for resources"),
        CommitStatus::Requeued
    );
    assert_eq!(
        f.commit(
            lease,
            YoctoCommit {
                output: Some(&output),
                ..log_only(&BuildOutcome::Failed, &manifest)
            },
        )
        .await
        .expect("replay the accepted retry without resubmitting telemetry"),
        CommitStatus::AlreadyCommitted
    );
    assert_eq!(receive_hint(&mut listener).await, "job:x86_64");
    let row: (String, i32, bool, bool, serde_json::Value, i32) = sqlx::query_as(
        "SELECT state, resource_retries, weak_retry_used, race_retry_used, resource_floor, retry_jobs_cap
         FROM build_jobs WHERE id = $1 AND lease_id IS NULL",
    )
    .bind(lease.job.id.get())
    .fetch_one(f.pool())
    .await
    .expect("read the requeue's effective retry bounds");
    assert_eq!(
        row,
        ("scheduled".into(), 1, true, false, json!(RETRY_FLOOR), 3)
    );
    let telemetry: Vec<(i64, String)> = sqlx::query_as(
        "SELECT oom_kills, decision->'reasons'->>0 FROM build_resource_telemetry
         WHERE job_id = $1 AND attempt = 1",
    )
    .bind(lease.job.id.get())
    .fetch_all(f.pool())
    .await
    .expect("read telemetry for the first attempt");
    assert_eq!(telemetry, [(1, "increase memory".into())]);

    let mut conn = f.pool().acquire().await.expect("open discovery connection");
    assert!(
        PgBuildJobs
            .finished_yocto_imports(&mut conn, f.repo_shard, None, 10)
            .await
            .expect("discover importable jobs")
            .is_empty()
    );
    assert!(
        unsettled_lost(&mut conn, &f.epoch, &f.target.arch, 10)
            .await
            .expect("discover lost jobs")
            .is_empty()
    );
    drop(conn);
    drop(listener);
    f.db.close().await;
}

#[tokio::test]
async fn a_stored_v1_fingerprint_replays_before_live_membership_checks() {
    let f = Fixture::new().await;
    let lease = f.leased_batch(&["a"]).await;
    let output = report(vec![success("a", A)]);
    let v1 = json!({
        "schema_version": output.schema_version,
        "units": { "a": &output.units[0] },
        "artifacts": {},
    });
    sqlx::query(
        "UPDATE build_jobs SET state = 'finished', result = 'succeeded', manifest = '[]',
             manifest_digest = sha256(convert_to(jsonb_build_array('obsr.yocto_commit.v1'::text,
                 id, attempt, lease_id, 'succeeded'::text, '[]'::jsonb, $2::jsonb)::text, 'UTF8')),
             committed_lease_id = lease_id, committed_at = clock_timestamp(),
             finished_at = clock_timestamp(), lease_id = NULL, lease_expires_at = NULL, session_id = NULL
         WHERE id = $1",
    )
    .bind(lease.job.id.get())
    .bind(v1)
    .execute(f.pool())
    .await
    .expect("seed a commit from the original v1 serialization");
    assert_eq!(
        f.commit(
            lease,
            YoctoCommit {
                output: Some(&output),
                ..log_only(&BuildOutcome::Succeeded, &[])
            },
        )
        .await
        .expect("replay legacy commit"),
        CommitStatus::AlreadyCommitted
    );
    let changed = report(vec![success("not-assigned", A)]);
    assert!(matches!(
        f.commit(
            lease,
            YoctoCommit {
                output: Some(&changed),
                ..log_only(&BuildOutcome::Succeeded, &[])
            },
        )
        .await,
        Err(BuildError::Conflict)
    ));
    f.db.close().await;
}

struct Fixture {
    db: TestDb,
    project_id: i64,
    target: Target,
    repo_shard: i64,
    epoch: SchedulerEpoch,
    context: i64,
}

impl Fixture {
    async fn new() -> Self {
        let db = TestDb::start().await;
        let pool = db.db().pool();
        let (repository_id, project_id) = sqlx::query_as(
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
                 INSERT INTO repositories (project_id, name) SELECT id, 'standard' FROM project
                 RETURNING id, project_id
             ), configured AS (
                 INSERT INTO repository_architectures (repository_id, arch, position)
                 SELECT id, 'x86_64', 0 FROM repo
             ) INSERT INTO yocto_targets (repository_id, arch)
               SELECT id, 'x86_64' FROM repo RETURNING repository_id, (SELECT project_id FROM repo)",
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
            project_id,
            target,
            repo_shard,
            epoch,
            context,
        }
    }

    fn pool(&self) -> &PgPool {
        self.db.db().pool()
    }

    async fn schedule_package(&self) -> JobId {
        let id = sqlx::query_scalar(
            "INSERT INTO build_jobs (repository_id, arch, package_name, repo_shard_id,
                 job_name, srcmd5, versrel, bcnt, buildinfo, epoch)
             VALUES ($1, $2, 'pkg', $3, 'package-job', $4, '1-1', 1, '<buildinfo/>', $5)
             RETURNING id",
        )
        .bind(self.target.repository_id)
        .bind(self.target.arch.as_str())
        .bind(self.repo_shard)
        .bind(MD5)
        .bind(self.epoch.epoch)
        .fetch_one(self.pool())
        .await
        .expect("schedule a package job on the shard");
        JobId::new(id)
    }

    async fn leased_batch(&self, names: &[&str]) -> JobLease {
        let members: Vec<_> = names.iter().map(|&name| (name, A)).collect();
        let units: Vec<_> = names.iter().map(|name| unit(name)).collect();
        let plan = self.install_plan(1, 0, &members).await;
        let id = self
            .enqueue_two_attempt_wave(plan, &[job("batch", &units)])
            .await;
        self.dispatch(id, LEASE).await
    }

    async fn commit(
        &self,
        lease: JobLease,
        result: YoctoCommit<'_>,
    ) -> Result<CommitStatus, BuildError> {
        let mut tx = self
            .pool()
            .begin()
            .await
            .expect("begin Yocto result transaction");
        let status = PgBuildJobs
            .commit_yocto_result(&mut tx, self.repo_shard, lease, result)
            .await;
        if status.is_ok() {
            tx.commit().await.expect("persist Yocto result");
        } else {
            tx.rollback().await.expect("end rejected Yocto result");
        }
        status
    }

    async fn planning_snapshot(&self) -> Snapshot {
        let mut conn = self
            .pool()
            .acquire()
            .await
            .expect("acquire planning reader");
        planning::snapshot(&mut conn, &self.target)
            .await
            .expect("read target planning cursor")
            .expect("the planning target is registered")
    }

    async fn reconcile(
        &self,
        tx: &mut PgTransaction<'_>,
        version: Version,
        action: InputAction<'_>,
    ) -> Reconcile {
        planning::reconcile(
            tx,
            &self.epoch,
            &self.target,
            Some(version),
            action,
            NonZeroU16::MIN,
        )
        .await
        .expect("reconcile the target planning cursor")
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

    async fn plan_context_digest(&self, plan: i64) -> Sha256 {
        let digest: String = sqlx::query_scalar(
            "SELECT c.digest FROM yocto_plans p JOIN yocto_contexts c ON c.id = p.context_id
             WHERE p.id = $1",
        )
        .bind(plan)
        .fetch_one(self.pool())
        .await
        .expect("read the installed plan's context digest");
        signature(&digest)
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

async fn backend_pid(tx: &mut PgTransaction<'_>) -> i32 {
    sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut **tx)
        .await
        .expect("read the transaction's backend PID")
}

async fn commit_after_lock_wait(pool: &PgPool, mut blocker: PgTransaction<'_>, waiter_pid: i32) {
    let blocker_pid = backend_pid(&mut blocker).await;
    while !sqlx::query_scalar::<_, bool>("SELECT $1 = ANY(pg_blocking_pids($2))")
        .bind(blocker_pid)
        .bind(waiter_pid)
        .fetch_one(pool)
        .await
        .expect("observe the waiting transaction's lock dependency")
    {
        sleep(Duration::from_millis(10)).await;
    }
    blocker
        .commit()
        .await
        .expect("release the blocking row lock");
}

fn job<'a>(job_name: &'a str, units: &'a [MultibuildName]) -> YoctoWaveJob<'a> {
    YoctoWaveJob {
        job_name,
        units,
        dispatch_score: 0.0,
    }
}

fn plan_unit(name: &str, sha256: &str) -> YoctoPlanUnit {
    YoctoPlanUnit {
        unit: unit(name),
        pn: name.into(),
        kind: YoctoPackageKind::Recipe,
        layer: "Layer".parse().expect("valid fixture layer"),
        recipe_path: "recipes/core.bb"
            .parse()
            .expect("valid fixture recipe path"),
        appends: Vec::new(),
        signature: signature(sha256),
        dependencies: Vec::new(),
        missing_sstate: Vec::new(),
        downloads: Vec::new(),
        skip_reason: None,
        reason: None,
    }
}

fn spec(plan_id: i64, mode: YoctoJobMode) -> YoctoJobSpec {
    YoctoJobSpec {
        version: YoctoSchemaVersion::V1,
        plan_id,
        mode,
        mode_reason: None,
        execution: Some(obsr_db::testing::yocto_execution()),
        inputs: Vec::new(),
        ignore_sstate: Vec::new(),
        check_disabled_units: Vec::new(),
    }
}

fn precise_spec(plan_id: i64, digest: &Sha256, target: &str) -> YoctoJobSpec {
    let mut spec = spec(plan_id, YoctoJobMode::Precise);
    let execution = spec
        .execution
        .as_mut()
        .expect("fixture has execution inputs");
    execution.context_digest = digest.clone();
    execution.targets = vec![target.to_owned()];
    spec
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

fn failed(name: &str, details: Option<&str>) -> YoctoUnitResult {
    YoctoUnitResult {
        unit: unit(name),
        status: YoctoUnitStatus::Failed {
            actual_signature: None,
            details: details.map(str::to_owned),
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

fn result_file(name: &str, size: u64, sha256: Sha256) -> ResultFile {
    ResultFile {
        name: name.to_owned(),
        size,
        sha256,
        md5: MD5.parse().expect("valid file MD5"),
    }
}

fn artifact_file(artifact: &YoctoBuildArtifact) -> ResultFile {
    result_file(
        artifact.path.as_str(),
        artifact.size,
        artifact.sha256.clone(),
    )
}

fn log_only<'a>(outcome: &'a BuildOutcome, manifest: &'a [ResultFile]) -> YoctoCommit<'a> {
    YoctoCommit {
        outcome,
        manifest,
        output: None,
        telemetry: None,
        resolution: None,
    }
}

const RETRY_FLOOR: ResourceVector = ResourceVector {
    cpu_millis: 2_000,
    memory_bytes: 8 << 30,
    disk_bytes: 16 << 30,
};

fn resource_retry() -> FailureResolution {
    FailureResolution::Retry {
        state: RetryState {
            resource_retries: 1,
            weak_used: true,
            race_used: false,
        },
        floor: RETRY_FLOOR,
        jobs_cap: NonZeroU32::new(3).expect("valid jobs cap"),
        reason: "increase\0 memory".into(),
    }
}

async fn dispatch_listener(f: &Fixture) -> PgListener {
    let mut listener = PgListener::connect(f.db.url())
        .await
        .expect("connect listener");
    listener
        .listen("obsr_dispatch")
        .await
        .expect("listen for freed slots");
    listener
}

async fn receive_hint(listener: &mut PgListener) -> String {
    timeout(DEADLINE, listener.recv())
        .await
        .expect("receive dispatch hint before deadline")
        .expect("receive PostgreSQL notification")
        .payload()
        .to_owned()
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
