use obsr_db::build::jobs::{
    BuildJobRepository, CommitStatus, JobAttempt, JobLease, MatchCursor, NewBuildJob,
    PgBuildJobQueue, PgBuildJobs,
};
use obsr_db::build::workers::{PgWorkers, WorkerHello, WorkerRepository};
use obsr_db::build::{BuildError, SchedulerEpoch, Target, telemetry};
use obsr_db::leader::LeaderElector;
use obsr_model::types::{
    Attempt, BuildOutcome, ExecutionClass, GrantRecord, IsolationPolicy, JobId, ResourceGrant,
    ResourceTelemetry, ResourceVector, SizingDecision, SizingMode,
};
use time::{Duration, OffsetDateTime};

use super::paused_runtime::run_with_paused_queue_cleanup;
use super::{DEADLINE, Fixture, JOB_META_MD5, LEASE, SRCMD5, selector, undispatched};

fn grant() -> GrantRecord {
    let actual = ResourceGrant {
        charged: ResourceVector {
            cpu_millis: 2_000,
            memory_bytes: 2 << 30,
            disk_bytes: 4 << 30,
        },
        jobs: 2,
        cpu_limit_millis: 3_000,
    };
    GrantRecord {
        attempt: -1,
        pool: "dispatch".into(),
        mode: SizingMode::Shadow,
        actual,
        shadow: Some(ResourceGrant { jobs: 1, ..actual }),
        decision: Some(SizingDecision {
            reasons: vec!["memory cap".into()],
            ..SizingDecision::default()
        }),
        recipe_type: "spec".into(),
        execution_class: ExecutionClass::Kvm,
    }
}

#[tokio::test]
async fn observations_commit_with_result_once_and_preserve_unknowns() {
    let fixture = Fixture::start().await;
    let id = fixture.schedule("usage:flavor", false).await;
    let pool = fixture.test.db().pool();
    let package = "usage:flavor".parse().expect("package flavor");
    let expected = grant();
    let lease = fixture
        .queue
        .claim_priced(
            &selector("session"),
            LEASE,
            "worker",
            &mut MatchCursor::default(),
            |page| {
                assert_eq!(page[0].policy.isolation_policy, IsolationPolicy::Vm);
                assert_eq!(page[0].package_name, package);
                Some((id, expected.clone()))
            },
        )
        .await
        .expect("claim priced job")
        .expect("eligible job")
        .item
        .lease;
    let evidence = format!("\0{}z", "❄".repeat(2_000));
    let observations = ResourceTelemetry {
        main_cpu_ms: Some(0),
        disk_peak: Some(u64::MAX),
        evidence: Some(evidence),
        execution_class: Some(ExecutionClass::Container), // Cannot replace the dispatch record.
        ..ResourceTelemetry::default()
    };

    let mut tx = fixture.begin().await;
    assert_eq!(
        PgBuildJobs
            .commit_result_with_telemetry(
                &mut tx,
                lease,
                &BuildOutcome::Failed,
                &[],
                Some(observations.clone()),
                None,
            )
            .await
            .expect("accept result in caller transaction"),
        CommitStatus::Accepted,
    );
    let in_tx = telemetry::package_history(&mut tx, &fixture.target, &package, 5)
        .await
        .expect("read own telemetry write");
    assert_eq!(in_tx[0].job, lease.job);
    tx.rollback().await.expect("roll back result and telemetry");

    let mut conn = pool.acquire().await.expect("history reader");
    assert!(
        telemetry::package_history(&mut conn, &fixture.target, &package, 5)
            .await
            .expect("read after rollback")
            .is_empty()
    );
    let state: String = sqlx::query_scalar("SELECT state FROM build_jobs WHERE id = $1")
        .bind(id.get())
        .fetch_one(&mut *conn)
        .await
        .expect("read original job state");
    assert_eq!(state, "dispatched");

    for (observations, status) in [
        (observations, CommitStatus::Accepted),
        (ResourceTelemetry::default(), CommitStatus::AlreadyCommitted),
    ] {
        let mut tx = fixture.begin().await;
        assert_eq!(
            PgBuildJobs
                .commit_result_with_telemetry(
                    &mut tx,
                    lease,
                    &BuildOutcome::Failed,
                    &[],
                    Some(observations),
                    None,
                )
                .await
                .expect("submit same build result"),
            status,
        );
        tx.commit().await.expect("commit attempt result");
    }

    let [row]: [_; 1] = telemetry::package_history(&mut conn, &fixture.target, &package, 5)
        .await
        .expect("load telemetry history")
        .try_into()
        .expect("one observation, not one per retry");
    assert_eq!(row.outcome, BuildOutcome::Failed);
    assert_eq!(row.grant, Some(expected.actual));
    assert_eq!(row.shadow_grant, expected.shadow);
    assert_eq!(row.decision, expected.decision);
    assert_eq!(row.observations.execution_class, Some(ExecutionClass::Kvm));
    assert_eq!(row.observations.recipe_type.as_deref(), Some("spec"));
    assert_eq!(row.observations.main_cpu_ms, Some(0));
    assert_eq!(row.observations.main_wall_ms, None);
    assert_eq!(row.observations.disk_peak, None);
    assert_eq!(
        row.observations.evidence.expect("bounded UTF-8 evidence"),
        "❄".repeat(ResourceTelemetry::MAX_EVIDENCE_BYTES / 3),
    );
    drop(conn);
    fixture.close().await;
}

async fn register_in_pool(fixture: &Fixture, pool: &str) {
    let arch = &fixture.target.arch;
    let hello = WorkerHello {
        capacity: None,
        execution_class: None,
        capabilities: Default::default(),
        worker_id: "worker".into(),
        pool: pool.into(),
        host_arch: arch.clone(),
        build_arches: vec![arch.clone()],
        hardware: None,
        sandbox: "kvm".into(),
        host_labels: Vec::new(),
        linux: None,
        worker_version: "test".into(),
        protocol_revision: 2,
        slots: 1,
    };
    let mut tx = fixture.begin().await;
    PgWorkers
        .register(&mut tx, &hello, "worker")
        .await
        .expect("register the worker in its new pool");
    tx.commit().await.expect("publish the worker registration");
}

async fn commit_observation(fixture: &Fixture, lease: JobLease) -> CommitStatus {
    let mut tx = fixture.begin().await;
    let status = PgBuildJobs
        .commit_result_with_telemetry(
            &mut tx,
            lease,
            &BuildOutcome::Succeeded,
            &[],
            Some(ResourceTelemetry {
                working_set_peak: Some(64),
                ..ResourceTelemetry::default()
            }),
            None,
        )
        .await
        .expect("submit a result with telemetry");
    tx.commit().await.expect("publish the result");
    status
}

#[tokio::test]
async fn pool_stats_keep_the_attempts_dispatch_pool_and_mode() {
    let fixture = Fixture::start().await;
    for (package, mode) in [
        ("shadow", SizingMode::Shadow),
        ("enforce", SizingMode::Enforce),
    ] {
        register_in_pool(&fixture, "dispatch").await;
        let id = fixture.schedule(package, false).await;
        let lease = fixture
            .queue
            .claim_priced(
                &selector("session"),
                LEASE,
                "worker",
                &mut MatchCursor::default(),
                |_| Some((id, GrantRecord { mode, ..grant() })),
            )
            .await
            .expect("claim with the current pool mode")
            .expect("one priced job")
            .item
            .lease;

        register_in_pool(&fixture, "before-commit").await;
        assert_eq!(
            commit_observation(&fixture, lease).await,
            CommitStatus::Accepted
        );
        register_in_pool(&fixture, "after-commit").await;
        assert_eq!(
            commit_observation(&fixture, lease).await,
            CommitStatus::AlreadyCommitted,
        );
    }

    fixture.schedule("unpriced", false).await;
    let unpriced = fixture.claim_one().await.item.lease;
    assert_eq!(
        commit_observation(&fixture, unpriced).await,
        CommitStatus::Accepted
    );

    let id = fixture.schedule("stale", false).await;
    let first = fixture
        .queue
        .claim_priced(
            &selector("session"),
            LEASE,
            "worker",
            &mut MatchCursor::default(),
            |_| Some((id, grant())),
        )
        .await
        .expect("claim the first attempt with a grant")
        .expect("one priced job")
        .item
        .lease;
    let mut tx = fixture.begin().await;
    let stale = PgBuildJobs
        .resource_grant(&mut tx, first.job)
        .await
        .expect("read the first attempt's grant")
        .expect("first attempt has a grant");
    PgBuildJobs.release(&mut tx, first).await.expect("requeue");
    tx.commit().await.expect("publish the release");
    let retry = fixture.claim_one().await.item.lease;
    assert_eq!(retry.job.attempt.get(), 2);
    sqlx::query("UPDATE build_jobs SET resource_grant = $2 WHERE id = $1")
        .bind(id.get())
        .bind(sqlx::types::Json(stale))
        .execute(fixture.test.db().pool())
        .await
        .expect("simulate legacy dispatch leaving the prior grant behind");
    assert_eq!(
        commit_observation(&fixture, retry).await,
        CommitStatus::Accepted
    );

    let mut conn = fixture
        .test
        .db()
        .pool()
        .acquire()
        .await
        .expect("stats reader");
    let observations: Vec<(String, Option<String>, Option<String>, OffsetDateTime)> =
        sqlx::query_as(
            "SELECT package_name, worker_pool, sizing_mode, finished_at
         FROM build_resource_telemetry ORDER BY job_id",
        )
        .fetch_all(&mut *conn)
        .await
        .expect("read the attribution persisted at commit");
    let attribution: Vec<_> = observations
        .iter()
        .map(|(name, pool, mode, _)| (name.as_str(), pool.as_deref(), mode.as_deref()))
        .collect();
    assert_eq!(
        attribution,
        [
            ("shadow", Some("dispatch"), Some("shadow")),
            ("enforce", Some("dispatch"), Some("enforce")),
            ("unpriced", None, None),
            ("stale", None, None),
        ],
    );
    let start = observations
        .iter()
        .map(|row| row.3)
        .min()
        .expect("first finish");
    let last = observations
        .iter()
        .map(|row| row.3)
        .max()
        .expect("last finish");
    let end = last + Duration::seconds(1);
    let stats = telemetry::pool_stats(&mut conn, start..end)
        .await
        .expect("read stats after worker pool changes");
    assert_eq!(stats.len(), 2);
    for mode in [SizingMode::Shadow, SizingMode::Enforce] {
        let row = stats
            .iter()
            .find(|row| row.pool == "dispatch" && row.mode == mode)
            .expect("one group for the assigned pool and mode");
        assert_eq!(row.samples, 1);
    }
    drop(conn);
    fixture.close().await;
}

#[tokio::test]
async fn repository_delete_can_wait_on_a_result_commit_without_leaking_telemetry() {
    let fixture = Fixture::start().await;
    let id = fixture.schedule("removed", false).await;
    let lease = fixture.claim_one().await.item.lease;

    // Establish the two sides of the potentially inverted lock order before
    // running the repository delete and telemetry insert concurrently.
    let mut result = fixture.begin().await;
    sqlx::query("SELECT id FROM build_jobs WHERE id = $1 FOR UPDATE")
        .bind(id.get())
        .execute(&mut *result)
        .await
        .expect("lock job");
    let mut delete = fixture.begin().await;
    sqlx::query("SELECT id FROM repositories WHERE id = $1 FOR UPDATE")
        .bind(fixture.target.repository_id)
        .execute(&mut *delete)
        .await
        .expect("lock repository");
    tokio::time::timeout(DEADLINE, async {
        tokio::join!(
            async {
                assert_eq!(
                    PgBuildJobs
                        .commit_result_with_telemetry(
                            &mut result,
                            lease,
                            &BuildOutcome::Succeeded,
                            &[],
                            Some(ResourceTelemetry::default()),
                            None,
                        )
                        .await
                        .expect("commit without locking the repository"),
                    CommitStatus::Accepted,
                );
                result.commit().await.expect("publish attempt");
            },
            async {
                let deleted = sqlx::query("DELETE FROM repositories WHERE id = $1")
                    .bind(fixture.target.repository_id)
                    .execute(&mut *delete)
                    .await
                    .expect("delete waits for job before removing telemetry");
                assert_eq!(deleted.rows_affected(), 1);
                delete.commit().await.expect("publish deletion");
            }
        )
    })
    .await
    .expect("repository removal and result commit must not deadlock");
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM build_resource_telemetry")
        .fetch_one(fixture.test.db().pool())
        .await
        .expect("count telemetry after delete");
    assert_eq!(rows, 0);
    fixture.close().await;
}

#[tokio::test]
async fn tail_refresh_changes_only_unlocked_scheduled_attempts_in_its_architecture() {
    let fixture = Fixture::start().await;
    fixture.schedule("dispatched", false).await;
    let dispatched = fixture.claim_one().await.item.lease.job;
    let stale = undispatched(fixture.schedule("requeued", false).await);
    let lease = fixture.claim_one().await.item.lease;
    assert_eq!(lease.job.id, stale.id);
    let mut tx = fixture.begin().await;
    PgBuildJobs
        .release(&mut tx, lease)
        .await
        .expect("requeue attempt");
    tx.commit().await.expect("publish requeue");
    let changed = undispatched(fixture.schedule("changed", false).await);
    let same = undispatched(fixture.schedule("same", false).await);
    let clear = undispatched(fixture.schedule("clear", false).await);
    let locked = undispatched(fixture.schedule("locked", false).await);

    let arch = "aarch64".parse().expect("valid architecture");
    let other_leader = LeaderElector::new(fixture.test.db())
        .acquire(&SchedulerEpoch::election_name(&arch), "other-arch")
        .await
        .expect("elect scheduler for the other architecture")
        .expect("become scheduler for the other architecture");
    let other_target = Target {
        repository_id: fixture.target.repository_id,
        arch: arch.clone(),
    };
    let other_epoch = SchedulerEpoch {
        arch,
        epoch: other_leader.epoch(),
    };
    let package = "other".parse().expect("valid package");
    let srcmd5 = SRCMD5.parse().expect("valid source hash");
    let meta_md5 = JOB_META_MD5.parse().expect("valid meta checksum");
    let mut tx = fixture.begin().await;
    let other = undispatched(
        PgBuildJobs
            .create(
                &mut tx,
                &other_epoch,
                NewBuildJob {
                    target: &other_target,
                    ..fixture.new_job(&package, &srcmd5, &meta_md5)
                },
            )
            .await
            .expect("schedule job on the other architecture"),
    );
    assert_eq!(
        PgBuildJobs
            .refresh_tail_seconds(
                &mut tx,
                &fixture.epoch,
                &[(changed, Some(5)), (same, Some(7)), (clear, Some(9))],
            )
            .await
            .expect("seed existing estimates"),
        3,
    );
    tx.commit().await.expect("publish test jobs and estimates");
    drop(other_leader);

    let pool = fixture.test.db().pool();
    let read_timestamps = || {
        sqlx::query_scalar::<_, String>("SELECT updated_at::text FROM build_jobs ORDER BY id")
            .fetch_all(pool)
    };
    let timestamps = read_timestamps().await.expect("read original timestamps");
    let mut lock_holder = fixture.begin().await;
    sqlx::query("SELECT id FROM build_jobs WHERE id = $1 FOR UPDATE")
        .bind(locked.id.get())
        .fetch_one(&mut *lock_holder)
        .await
        .expect("lock scheduled job outside refresh");
    let tails = [
        (other, Some(99)),
        (clear, None),
        (stale, Some(33)),
        (same, Some(7)),
        (dispatched, Some(11)),
        (locked, Some(88)),
        (changed, Some(21)),
    ];
    let mut tx = fixture.begin().await;
    let updated = tokio::time::timeout(
        DEADLINE,
        PgBuildJobs.refresh_tail_seconds(&mut tx, &fixture.epoch, &tails),
    )
    .await
    .expect("refresh must not wait for the externally locked job")
    .expect("refresh mixed batch");
    assert_eq!(updated, 2);
    sqlx::query("SELECT id FROM build_jobs WHERE id = $1 FOR UPDATE NOWAIT")
        .bind(same.id.get())
        .fetch_one(&mut *lock_holder)
        .await
        .expect("unchanged estimate must not lock its job");
    tx.commit().await.expect("publish changed estimates");
    lock_holder
        .rollback()
        .await
        .expect("release external row locks");
    let actual =
        sqlx::query_scalar::<_, Option<i64>>("SELECT tail_seconds FROM build_jobs ORDER BY id")
            .fetch_all(pool)
            .await
            .expect("read persisted estimates");
    assert_eq!(actual, [None, None, Some(21), Some(7), None, None, None]);
    assert_eq!(
        read_timestamps().await.expect("read final timestamps"),
        timestamps,
    );
    fixture.close().await;
}

#[tokio::test]
async fn tail_refresh_fences_empty_batches_and_rejects_invalid_batches_without_writes() {
    let fixture = Fixture::start().await;
    let job = undispatched(fixture.schedule("candidate", false).await);
    let second = undispatched(fixture.schedule("second", false).await);
    let stale = SchedulerEpoch {
        epoch: fixture.epoch.epoch + 1,
        ..fixture.epoch.clone()
    };
    let mut tx = fixture.begin().await;
    let valid = (job, Some(42));
    for tails in [&[][..], &[valid][..]] {
        assert!(matches!(
            PgBuildJobs
                .refresh_tail_seconds(&mut tx, &stale, tails)
                .await,
            Err(BuildError::Fenced),
        ));
    }
    assert_eq!(
        PgBuildJobs
            .refresh_tail_seconds(&mut tx, &fixture.epoch, &[])
            .await
            .expect("accept empty batch from current scheduler"),
        0,
    );
    for invalid in [
        (
            JobAttempt {
                attempt: Attempt::new(1),
                ..job
            },
            None,
        ),
        (undispatched(JobId::new(0)), None),
        (undispatched(JobId::new(-1)), None),
        (second, Some(i64::MAX.unsigned_abs() + 1)),
    ] {
        let result = PgBuildJobs
            .refresh_tail_seconds(&mut tx, &fixture.epoch, &[valid, invalid])
            .await;
        assert!(
            matches!(result, Err(BuildError::InvalidInput)),
            "{invalid:?}: {result:?}"
        );
    }
    tx.commit().await.expect("commit rejected batches");
    let actual =
        sqlx::query_scalar::<_, Option<i64>>("SELECT tail_seconds FROM build_jobs ORDER BY id")
            .fetch_all(fixture.test.db().pool())
            .await
            .expect("read estimates after rejected batches");
    assert_eq!(actual, [None, None]);
    fixture.close().await;
}

#[tokio::test]
async fn rejected_out_of_page_price_releases_row_before_next_claim() {
    let fixture = Fixture::start().await;
    let id = fixture.schedule("out-of-page", false).await;
    let (paused_runtime, rejected) =
        run_with_paused_queue_cleanup(&fixture.test, move |db| async move {
            PgBuildJobQueue::new(&db)
                .claim_priced(
                    &selector("rejected"),
                    LEASE,
                    "worker",
                    &mut MatchCursor::default(),
                    |page| {
                        assert!(
                            page.iter().any(|candidate| candidate.id == id),
                            "the rejected price must run with job {id:?} in its locked page"
                        );
                        Some((JobId::new(id.get() + 1), grant()))
                    },
                )
                .await
        })
        .await;
    assert!(
        matches!(rejected, Err(BuildError::InvalidInput)),
        "pricing an out-of-page job must return InvalidInput, got {rejected:?}"
    );
    let claimed = fixture
        .queue
        .claim_priced(
            &selector("alternate"),
            LEASE,
            "worker",
            &mut MatchCursor::default(),
            |page| page.first().map(|candidate| (candidate.id, grant())),
        )
        .await
        .expect("claim priced work from an independent database connection")
        .expect("the next claim must not skip the job after its price was rejected");
    assert_eq!(
        claimed.item.lease.job.id, id,
        "claim the same scheduled job"
    );

    drop(paused_runtime);
    fixture.close().await;
}

#[tokio::test]
async fn price_failure_leaves_reservation_and_claim_fences_grants_by_attempt() {
    let fixture = Fixture::start().await;
    let id = fixture.schedule("reserved", false).await;
    let pool = fixture.test.db().pool();
    sqlx::query(
        "INSERT INTO workers (worker_id, auth_subject, pool, host_arch, build_arches, sandbox,
             host_labels, worker_version, protocol_revision, slots)
         VALUES ('worker', 'worker', 'default', 'x86_64', ARRAY['x86_64'], 'kvm', '{}', 'test', 2, 1)",
    )
    .execute(pool)
    .await
    .expect("create reservation owner");
    let mut tx = fixture.begin().await;
    sqlx::query(
        "INSERT INTO dispatch_reservations (worker_id, job_id, pool, arch, reserved, starts_at, expires_at)
         VALUES ('worker', $1, 'default', 'x86_64', $2, clock_timestamp(),
                 clock_timestamp() + interval '1 minute')",
    )
    .bind(id.get())
    .bind(sqlx::types::Json(grant().actual.charged))
    .execute(&mut *tx)
    .await
    .expect("reserve scheduled job");
    let stale = SchedulerEpoch {
        epoch: fixture.epoch.epoch + 1,
        ..fixture.epoch.clone()
    };
    assert!(matches!(
        PgBuildJobs
            .refresh_tail_seconds(&mut tx, &stale, &[(undispatched(id), Some(200))])
            .await,
        Err(BuildError::Fenced),
    ));
    assert_eq!(
        PgBuildJobs
            .refresh_tail_seconds(&mut tx, &fixture.epoch, &[(undispatched(id), Some(100))])
            .await
            .expect("set fenced tail duration"),
        1,
    );
    tx.commit().await.expect("publish reservation and tail");

    let mut cursor = MatchCursor::default();
    assert!(matches!(
        fixture
            .queue
            .claim_priced(&selector("session"), LEASE, "worker", &mut cursor, |_| {
                Some((JobId::new(id.get() + 1), grant()))
            })
            .await,
        Err(BuildError::InvalidInput),
    ));
    let reserved: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT FROM dispatch_reservations WHERE job_id = $1)")
            .bind(id.get())
            .fetch_one(pool)
            .await
            .expect("read surviving reservation");
    assert!(reserved);

    let first = fixture
        .queue
        .claim_priced(&selector("session"), LEASE, "worker", &mut cursor, |page| {
            assert_eq!(page[0].id, id);
            assert_eq!(page[0].tail_seconds, Some(100));
            Some((id, grant()))
        })
        .await
        .expect("claim with grant")
        .expect("one job")
        .item
        .lease;
    let mut tx = fixture.begin().await;
    let record = PgBuildJobs
        .resource_grant(&mut tx, first.job)
        .await
        .expect("read attempt grant")
        .expect("grant stored with claim");
    assert_eq!(record.attempt, 1);
    let reserved: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT FROM dispatch_reservations WHERE job_id = $1)")
            .bind(id.get())
            .fetch_one(&mut *tx)
            .await
            .expect("check consumed reservation");
    assert!(!reserved);
    assert_eq!(
        PgBuildJobs
            .refresh_tail_seconds(&mut tx, &fixture.epoch, &[(first.job, Some(900))])
            .await
            .expect("dispatched jobs are ineligible"),
        0,
    );
    PgBuildJobs.release(&mut tx, first).await.expect("requeue");
    let old_lease: i64 = sqlx::query_scalar(
        "UPDATE build_jobs SET state = 'dispatched', attempt = attempt + 1,
             lease_id = nextval('build_job_lease_seq'), lease_expires_at = now() + interval '1 minute',
             session_id = 'legacy', worker_id = 'worker'
         WHERE id = $1 RETURNING lease_id",
    )
    .bind(id.get())
    .fetch_one(&mut *tx)
    .await
    .expect("old dispatcher updates no sizing fields");
    let legacy = obsr_db::build::jobs::JobLease::from_wire(
        id.get().try_into().expect("positive job ID"),
        2,
        old_lease.try_into().expect("positive lease ID"),
    )
    .expect("legacy lease");
    assert!(
        PgBuildJobs
            .resource_grant(&mut tx, legacy.job)
            .await
            .expect("load grant after legacy assignment")
            .is_none()
    );
    PgBuildJobs.release(&mut tx, legacy).await.expect("requeue");
    tx.commit().await.expect("publish releases");

    let third = fixture.claim_one().await.item.lease;
    assert_eq!(third.job.attempt.get(), 3);
    let cleared: bool =
        sqlx::query_scalar("SELECT resource_grant IS NULL FROM build_jobs WHERE id = $1")
            .bind(id.get())
            .fetch_one(pool)
            .await
            .expect("read grant after unpriced assignment");
    assert!(cleared);
    fixture.close().await;
}
