use std::sync::atomic::{AtomicUsize, Ordering};

use obsr_db::build::jobs::{
    BuildJobRepository, BuildJobSelector, CancelMode, CancelOutcome, CheckFormat, FrozenCheck,
    MatchCursor, PgBuildJobs, PricedCandidate, ReservedClaim,
};
use obsr_db::build::reservations::{self, ReservationRequest, WorkerReservation};
use obsr_model::types::{
    ExecutionClass, GrantRecord, JobId, ResourceGrant, ResourceVector, SizingMode,
};
use time::{Duration, OffsetDateTime};
use tokio::time::timeout;

use super::build_dispatch_claims::{RPM_DISABLED, assert_unassigned, set_frozen_payload};
use super::{DEADLINE, Fixture, LEASE, selector};

const WORKER: &str = "reserved-worker";
const POOL: &str = "reserved-pool";
const CAPACITY: ResourceVector = ResourceVector {
    cpu_millis: 2_000,
    memory_bytes: 2 << 30,
    disk_bytes: 4 << 30,
};

fn grant() -> GrantRecord {
    GrantRecord {
        attempt: -1,
        pool: POOL.into(),
        mode: SizingMode::Enforce,
        actual: ResourceGrant {
            charged: CAPACITY,
            jobs: 2,
            cpu_limit_millis: 2_000,
        },
        shadow: None,
        decision: None,
        recipe_type: "spec".into(),
        execution_class: ExecutionClass::Kvm,
    }
}

async fn reserve(fixture: &Fixture, job_id: JobId) -> WorkerReservation {
    let mut tx = fixture.begin().await;
    sqlx::query(
        "INSERT INTO workers (worker_id, auth_subject, pool, host_arch, build_arches, sandbox,
             host_labels, worker_version, protocol_revision, slots)
         VALUES ($1, $1, $2, $3, ARRAY[$3::text, 'aarch64'], 'kvm', '{}', 'test', 2, 1)",
    )
    .bind(WORKER)
    .bind(POOL)
    .bind(fixture.target.arch.as_str())
    .execute(&mut *tx)
    .await
    .expect("register the reservation owner");
    let now: OffsetDateTime = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut *tx)
        .await
        .expect("read the database clock");
    let hold = reservations::reserve(
        &mut tx,
        &ReservationRequest {
            worker_id: WORKER,
            worker_incarnation: None,
            job_id,
            reserved: CAPACITY,
            starts_at: now + Duration::minutes(2),
            expires_at: now + Duration::minutes(3),
        },
    )
    .await
    .expect("reserve capacity")
    .expect("the worker and job have no competing reservations");
    tx.commit().await.expect("publish the hold");
    hold
}

fn assert_same_hold(actual: &WorkerReservation, expected: &WorkerReservation) {
    assert_eq!(actual.job_id, expected.job_id);
    assert_eq!(actual.worker_id, expected.worker_id);
    assert_eq!(actual.pool, expected.pool);
    assert_eq!(actual.arch, expected.arch);
    assert_eq!(actual.reserved, expected.reserved);
    assert_eq!(actual.starts_at, expected.starts_at);
    assert_eq!(actual.expires_at, expected.expires_at);
}

async fn assert_held_without_pricing(
    fixture: &Fixture,
    selector: &BuildJobSelector,
    hold: &WorkerReservation,
) {
    let result = timeout(
        DEADLINE,
        fixture
            .queue
            .claim_reserved(selector, LEASE, WORKER, |_, _| {
                panic!("ineligible reservation must not reach the pricing callback")
            }),
    )
    .await
    .expect("an ineligible reserved claim must not wait for the job row")
    .expect("check the reserved job");
    let ReservedClaim::Held(actual) = result else {
        panic!("an ineligible job must leave the reservation held");
    };
    assert_same_hold(&actual, hold);
}

#[tokio::test]
async fn reserved_claim_bypasses_higher_scores_and_publishes_the_attempt_grant() {
    let fixture = Fixture::start().await;
    let higher = fixture.seed(65).await;
    let mut tx = fixture.begin().await;
    let id = fixture
        .create(&mut tx, "reserved", -1.0, false)
        .await
        .expect("schedule a job beyond the first pricing page");
    tx.commit().await.expect("publish the lower-priority job");
    let hold = reserve(&fixture, id).await;
    let repository_id = fixture.target.repository_id;

    let result = fixture
        .queue
        .claim_reserved(
            &selector("reserved-session"),
            LEASE,
            WORKER,
            |actual, job| {
                assert_same_hold(actual, &hold);
                assert_eq!(job.id, id);
                assert_eq!(job.repository_id, repository_id);
                assert_eq!(job.package_name.as_str(), "reserved");
                assert_eq!(job.versrel, "1-1");
                Some(grant())
            },
        )
        .await
        .expect("claim the reserved job directly");
    let ReservedClaim::Claimed(claim) = result else {
        panic!("higher-scoring jobs must not hide the reserved job");
    };
    assert_eq!(claim.id, id.get());
    let attempt = claim.item.lease.job;
    assert_eq!(attempt.id, id);
    assert_eq!(attempt.attempt.get(), 1);
    assert_eq!(fixture.state(JobId::new(higher[0])).await, "scheduled");

    let pool = fixture.test.db().pool();
    let mut conn = pool.acquire().await.expect("read the committed assignment");
    assert_eq!(
        PgBuildJobs
            .resource_grant(&mut conn, attempt)
            .await
            .expect("read the grant for the new attempt"),
        Some(GrantRecord {
            attempt: 1,
            ..grant()
        }),
    );
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT FROM dispatch_reservations WHERE job_id = $1)")
            .bind(id.get())
            .fetch_one(&mut *conn)
            .await
            .expect("check whether the assignment consumed the hold");
    assert!(!exists, "success must delete the reservation row");
    drop(conn);
    fixture.close().await;
}

#[tokio::test]
async fn declined_reserved_claim_returns_the_hold_and_allows_backfill() {
    let fixture = Fixture::start().await;
    let id = fixture.schedule("reserved", false).await;
    set_frozen_payload(&fixture, id, Some("spec"), RPM_DISABLED).await;
    let backfill = fixture.schedule("backfill", false).await;
    let hold = reserve(&fixture, id).await;
    let selector = selector("reserved-session");
    let mut priced = false;

    let result = fixture
        .queue
        .claim_reserved(&selector, LEASE, WORKER, |actual, job| {
            priced = true;
            assert_same_hold(actual, &hold);
            assert_eq!(job.id, id);
            assert_eq!(job.check, FrozenCheck::Disabled(CheckFormat::Rpm));
            None
        })
        .await
        .expect("decline the reserved job without assigning it");
    assert!(priced, "the eligible reservation must reach pricing");
    let ReservedClaim::Held(actual) = result else {
        panic!("declining a grant must return the reservation for backfill");
    };
    assert_same_hold(&actual, &hold);

    let claim = fixture
        .queue
        .claim_priced(
            &selector,
            LEASE,
            WORKER,
            &mut MatchCursor::default(),
            |page| {
                page.iter()
                    .find(|job| job.id == backfill)
                    .map(|job| (job.id, grant()))
            },
        )
        .await
        .expect("claim through the ordinary pricing path")
        .expect("the other job can backfill the worker");
    assert_eq!(claim.item.lease.job.id, backfill);
    assert_unassigned(&fixture, &[id.get()]).await;
    let mut conn = fixture
        .test
        .db()
        .pool()
        .acquire()
        .await
        .expect("read the reservation after backfill");
    let active = reservations::active_for_worker(&mut conn, WORKER)
        .await
        .expect("look up the hold")
        .expect("backfill must not consume the reservation");
    assert_same_hold(&active, &hold);
    drop(conn);
    fixture.close().await;
}

#[tokio::test]
async fn invalid_frozen_payload_leaves_the_reservation_held_without_pricing() {
    let fixture = Fixture::start().await;
    let id = fixture.schedule("invalid-reserved", false).await;
    set_frozen_payload(&fixture, id, Some("dsc"), RPM_DISABLED).await;
    let hold = reserve(&fixture, id).await;

    assert_held_without_pricing(&fixture, &selector("reserved-session"), &hold).await;
    assert_unassigned(&fixture, &[id.get()]).await;
    let mut conn = fixture
        .test
        .db()
        .pool()
        .acquire()
        .await
        .expect("read the reservation after the rejected claim");
    let active = reservations::active_for_worker(&mut conn, WORKER)
        .await
        .expect("look up the hold")
        .expect("the invalid payload must not consume the reservation");
    assert_same_hold(&active, &hold);
    drop(conn);
    fixture.close().await;
}

#[tokio::test]
async fn concurrent_reserved_claims_price_and_assign_only_once() {
    let fixture = Fixture::start().await;
    let id = fixture.schedule("reserved", false).await;
    set_frozen_payload(&fixture, id, Some("spec"), RPM_DISABLED).await;
    let hold = reserve(&fixture, id).await;
    let pricing_calls = AtomicUsize::new(0);
    let price = |actual: &WorkerReservation, job: &PricedCandidate| {
        pricing_calls.fetch_add(1, Ordering::Relaxed);
        assert_same_hold(actual, &hold);
        assert_eq!(job.id, id);
        assert_eq!(job.check, FrozenCheck::Disabled(CheckFormat::Rpm));
        Some(grant())
    };
    let first = selector("first-session");
    let second = selector("second-session");
    let (first, second) = timeout(DEADLINE, async {
        tokio::join!(
            fixture.queue.claim_reserved(&first, LEASE, WORKER, price),
            fixture.queue.claim_reserved(&second, LEASE, WORKER, price),
        )
    })
    .await
    .expect("competing reserved claims must not deadlock");
    let mut winner = None;
    for result in [first, second] {
        match result.expect("concurrent reserved claim should finish") {
            ReservedClaim::Claimed(claim) => {
                assert!(
                    winner.replace(claim).is_none(),
                    "both callers assigned the job"
                );
            }
            ReservedClaim::Held(actual) => assert_same_hold(&actual, &hold),
            ReservedClaim::None => {}
        }
    }
    let claim = winner.expect("one of the callers must assign the reserved job");
    assert_eq!(claim.item.lease.job.id, id);
    assert_eq!(claim.item.lease.job.attempt.get(), 1);
    assert_eq!(claim.item.buildinfo, RPM_DISABLED);
    assert_eq!(pricing_calls.load(Ordering::Relaxed), 1);
    let mut conn = fixture
        .test
        .db()
        .pool()
        .acquire()
        .await
        .expect("read the concurrent winner's assignment");
    assert_eq!(
        PgBuildJobs
            .resource_grant(&mut conn, claim.item.lease.job)
            .await
            .expect("read the winner's grant"),
        Some(GrantRecord {
            attempt: 1,
            ..grant()
        }),
    );
    drop(conn);
    fixture.close().await;
}

#[tokio::test]
async fn wrong_architecture_and_locked_job_leave_the_hold_without_pricing() {
    let fixture = Fixture::start().await;
    let id = fixture.schedule("reserved", false).await;
    let hold = reserve(&fixture, id).await;
    let mut other_arch = selector("other-arch-session");
    other_arch.arch = "aarch64".parse().expect("valid alternative architecture");
    assert_held_without_pricing(&fixture, &other_arch, &hold).await;

    let mut tx = fixture.begin().await;
    sqlx::query("SELECT id FROM build_jobs WHERE id = $1 FOR UPDATE")
        .bind(id.get())
        .fetch_one(&mut *tx)
        .await
        .expect("lock the reserved job through another connection");
    assert_held_without_pricing(&fixture, &selector("reserved-session"), &hold).await;
    tx.rollback().await.expect("release the reserved job lock");
    fixture.close().await;
}

#[tokio::test]
async fn badhost_and_attempt_exhaustion_leave_the_hold_without_pricing() {
    let fixture = Fixture::start().await;
    let id = fixture.schedule("reserved", false).await;
    let hold = reserve(&fixture, id).await;
    let pool = fixture.test.db().pool();
    sqlx::query(
        "UPDATE build_jobs
         SET badhosts = jsonb_build_object($2::text, clock_timestamp() + interval '24 hours')
         WHERE id = $1",
    )
    .bind(id.get())
    .bind(WORKER)
    .execute(pool)
    .await
    .expect("simulate a prior badhost penalty for the reservation owner");
    let selector = selector("reserved-session");
    assert_held_without_pricing(&fixture, &selector, &hold).await;

    sqlx::query("UPDATE build_jobs SET badhosts = '{}', attempt = max_attempts WHERE id = $1")
        .bind(id.get())
        .execute(pool)
        .await
        .expect("clear the penalty and bring the job to its attempt limit");
    assert_held_without_pricing(&fixture, &selector, &hold).await;
    fixture.close().await;
}

#[tokio::test]
async fn cancelled_job_leaves_the_hold_without_pricing() {
    let fixture = Fixture::start().await;
    let id = fixture.schedule("reserved", false).await;
    let hold = reserve(&fixture, id).await;
    let mut tx = fixture.begin().await;
    let cancelled = PgBuildJobs
        .cancel_package(
            &mut tx,
            &fixture.epoch,
            &fixture.target,
            &"reserved".parse().expect("valid package"),
            CancelMode::Discard,
        )
        .await
        .expect("cancel the scheduled job")
        .expect("the reserved job was scheduled");
    assert_eq!(cancelled.outcome, CancelOutcome::Cancelled);
    tx.commit().await.expect("publish cancellation");
    assert_held_without_pricing(&fixture, &selector("reserved-session"), &hold).await;
    fixture.close().await;
}

#[tokio::test]
async fn expired_reservation_does_not_reach_pricing() {
    let fixture = Fixture::start().await;
    let id = fixture.schedule("reserved", false).await;
    reserve(&fixture, id).await;
    sqlx::query(
        "UPDATE dispatch_reservations
         SET starts_at = statement_timestamp() - interval '2 minutes',
             expires_at = statement_timestamp() - interval '1 minute'
         WHERE job_id = $1",
    )
    .bind(id.get())
    .execute(fixture.test.db().pool())
    .await
    .expect("expire the reservation without waiting for the clock");

    let result = fixture
        .queue
        .claim_reserved(&selector("expired-session"), LEASE, WORKER, |_, _| {
            panic!("expired reservations must not reach pricing")
        })
        .await
        .expect("inspect expired reservation");
    assert!(matches!(result, ReservedClaim::None));
    assert_eq!(fixture.state(id).await, "scheduled");
    fixture.close().await;
}
