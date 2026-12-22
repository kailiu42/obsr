use obsr_db::build::jobs::{BuildJobRepository, CommitStatus, MatchCursor, PgBuildJobs};
use obsr_db::build::{BuildError, SchedulerEpoch, telemetry};
use obsr_model::types::{
    BuildOutcome, ExecutionClass, GrantRecord, IsolationPolicy, JobId, ResourceGrant,
    ResourceTelemetry, ResourceVector, SizingDecision, SizingMode,
};

use super::{DEADLINE, Fixture, LEASE, selector, undispatched};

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
        "INSERT INTO dispatch_reservations (worker_id, job_id, reserved, starts_at, expires_at)
         VALUES ('worker', $1, $2, clock_timestamp(), clock_timestamp() + interval '1 minute')",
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
            .set_tail_seconds(&mut tx, &stale, undispatched(id), Some(200))
            .await,
        Err(BuildError::Fenced),
    ));
    assert!(
        PgBuildJobs
            .set_tail_seconds(&mut tx, &fixture.epoch, undispatched(id), Some(100))
            .await
            .expect("set fenced tail duration")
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
    assert!(
        !PgBuildJobs
            .set_tail_seconds(&mut tx, &fixture.epoch, first.job, Some(900))
            .await
            .expect("dispatched jobs are ineligible")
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
