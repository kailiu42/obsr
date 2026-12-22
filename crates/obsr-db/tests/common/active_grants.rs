use obsr_db::build::jobs::{BuildJobRepository, JobLease, MatchCursor, PgBuildJobs};
use obsr_db::testing::expire_build_job_lease;
use obsr_model::types::{
    BuildOutcome, ExecutionClass, GrantRecord, JobId, ResourceGrant, ResourceVector, SizingMode,
};

use super::{Fixture, LEASE, file, selector};

#[tokio::test]
async fn active_grants_count_current_attempts_and_cap_charged_resources() {
    let fixture = Fixture::start().await;
    let cap = i64::MAX.unsigned_abs();
    let small = ResourceVector {
        cpu_millis: 3,
        memory_bytes: 5,
        disk_bytes: 13,
    };

    let missing = fixture.schedule("missing-grant", false).await;
    assert_eq!(
        fixture.claim_one().await.item.lease.job.id,
        missing,
        "the unpriced assignment belongs to the default worker"
    );
    let string_attempt = fixture.schedule("string-attempt", false).await;
    claim_priced(&fixture, string_attempt, "worker-z", small).await;
    let building = fixture.schedule("expired-building", false).await;
    let building_lease = claim_priced(
        &fixture,
        building,
        "worker",
        ResourceVector {
            cpu_millis: u64::MAX,
            memory_bytes: cap - 1,
            disk_bytes: 11,
        },
    )
    .await;
    fixture.start_build(building_lease).await;
    let dispatched = fixture.schedule("dispatched", false).await;
    claim_priced(&fixture, dispatched, "worker", small).await;

    let stale = fixture.schedule("stale-grant", false).await;
    claim_priced(&fixture, stale, "worker", small).await;
    let signing = fixture.schedule("signing", true).await;
    let signing_lease = claim_priced(&fixture, signing, "worker", small).await;
    fixture
        .commit(signing_lease, &BuildOutcome::Succeeded, &[file("out.rpm")])
        .await
        .expect("commit a result that needs signing");
    let terminal = fixture.schedule("terminal", false).await;
    let terminal_lease = claim_priced(&fixture, terminal, "worker-z", small).await;
    fixture
        .commit(terminal_lease, &BuildOutcome::Failed, &[])
        .await
        .expect("commit a result for import");

    assert!(
        expire_build_job_lease(fixture.test.db().pool(), building)
            .await
            .expect("backdate the lease without reaping it")
    );

    let mut tx = fixture.begin().await;
    PgBuildJobs
        .mark_imported(&mut tx, terminal_lease.job)
        .await
        .expect("settle the terminal attempt");
    sqlx::query(
        "UPDATE build_jobs SET resource_grant = jsonb_set(resource_grant, '{attempt}',
             CASE WHEN id = $1 THEN to_jsonb(attempt - 1) ELSE to_jsonb(attempt::text) END)
         WHERE id IN ($1, $2)",
    )
    .bind(stale.get())
    .bind(string_attempt.get())
    .execute(&mut *tx)
    .await
    .expect("seed stale and incorrectly typed attempt records");

    let [worker, worker_z]: [_; 2] = PgBuildJobs
        .active_grants(&mut tx)
        .await
        .expect("read active grants")
        .try_into()
        .expect("one summary for each worker");
    assert_eq!(worker.worker_id, "worker");
    assert_eq!(worker.priced_jobs, 2, "expired assignments still count");
    assert_eq!(worker.unpriced_jobs, 2, "stale and missing grants count");
    assert_eq!(
        worker.charged,
        Some(ResourceVector {
            cpu_millis: cap,
            memory_bytes: cap,
            disk_bytes: 24,
        }),
        "sum the two current charges, including the expired building assignment"
    );
    assert_eq!(worker_z.worker_id, "worker-z");
    assert_eq!(worker_z.priced_jobs, 0, "a JSON string is not an attempt");
    assert_eq!(worker_z.unpriced_jobs, 1, "only the active attempt counts");
    assert_eq!(worker_z.charged, None, "no current grants means no charge");
    tx.rollback().await.expect("release the test transaction");
    fixture.close().await;
}

async fn claim_priced(
    fixture: &Fixture,
    id: JobId,
    worker: &str,
    charged: ResourceVector,
) -> JobLease {
    fixture
        .queue
        .claim_priced(
            &selector("active-grants"),
            LEASE,
            worker,
            &mut MatchCursor::default(),
            |page| {
                page.iter().find(|candidate| candidate.id == id).map(|_| {
                    (
                        id,
                        GrantRecord {
                            attempt: 0,
                            pool: "default".into(),
                            mode: SizingMode::Enforce,
                            actual: ResourceGrant {
                                charged,
                                jobs: 1,
                                cpu_limit_millis: charged.cpu_millis,
                            },
                            shadow: None,
                            decision: None,
                            recipe_type: "spec".into(),
                            execution_class: ExecutionClass::Kvm,
                        },
                    )
                })
            },
        )
        .await
        .expect("claim a priced job")
        .expect("job is ready to claim")
        .item
        .lease
}
