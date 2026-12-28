use std::collections::HashSet;
use std::num::NonZeroU32;
use std::time::Duration;

use obsr_db::build::jobs::{
    BuildJobRepository, CancelMode, CancelOutcome, CommitStatus, JobLease, MatchCursor,
    PgBuildJobs, ResultFile,
};
use obsr_db::build::{BuildError, telemetry};
use obsr_db::dispatch::DispatchQueue;
use obsr_db::testing::expire_build_job_lease;
use obsr_db::wakeup::{PgWakeupBus, Topic, WakeupBus};
use obsr_model::types::{
    BuildOutcome, ExecutionClass, FailureResolution, GrantRecord, JobId, ResourceGrant,
    ResourceTelemetry, ResourceVector, RetryState, SizingDecision, SizingMode, WaitReason,
};
use serde_json::{Value, json};
use sqlx::postgres::PgTransaction;
use sqlx::types::Json;
use tokio::time::{sleep, timeout};

use super::{DEADLINE, Fixture, LEASE, backend_pid, expect_hint, file, selector};

const GRANT: ResourceVector = ResourceVector {
    cpu_millis: 4_000,
    memory_bytes: 4 << 30,
    disk_bytes: 8 << 30,
};
const FLOOR: ResourceVector = ResourceVector {
    memory_bytes: 8 << 30,
    ..GRANT
};
const RESOURCE_RETRY: RetryState = RetryState {
    resource_retries: 1,
    weak_used: true,
    race_used: false,
};

fn retry(state: RetryState, reason: &str) -> FailureResolution {
    FailureResolution::Retry {
        state,
        floor: FLOOR,
        jobs_cap: NonZeroU32::new(3).expect("valid jobs cap"),
        reason: reason.into(),
    }
}

fn resource_retry(reason: &str) -> FailureResolution {
    retry(RESOURCE_RETRY, reason)
}

fn grant() -> GrantRecord {
    GrantRecord {
        attempt: -1,
        pool: "sizing".into(),
        mode: SizingMode::Enforce,
        actual: ResourceGrant {
            charged: GRANT,
            jobs: 4,
            cpu_limit_millis: 5_000,
        },
        shadow: None,
        decision: Some(SizingDecision {
            reasons: vec!["initial size".into()],
            ..SizingDecision::default()
        }),
        recipe_type: "spec".into(),
        execution_class: ExecutionClass::Kvm,
    }
}

async fn claim_priced(fixture: &Fixture, id: JobId) -> JobLease {
    fixture
        .queue
        .claim_priced(
            &selector("session"),
            LEASE,
            "worker",
            &mut MatchCursor::default(),
            |page| {
                assert_eq!(page[0].id, id);
                Some((id, grant()))
            },
        )
        .await
        .expect("price the scheduled job")
        .expect("same worker can claim scheduled work")
        .item
        .lease
}

async fn commit(
    fixture: &Fixture,
    lease: JobLease,
    outcome: &BuildOutcome,
    manifest: &[ResultFile],
    observations: Option<ResourceTelemetry>,
    resolution: Option<FailureResolution>,
) -> Result<CommitStatus, BuildError> {
    let mut tx = fixture.begin().await;
    let result = PgBuildJobs
        .commit_result_with_telemetry(&mut tx, lease, outcome, manifest, observations, resolution)
        .await;
    if result.is_ok() {
        tx.commit().await.expect("publish submitted result");
    } else {
        tx.rollback().await.expect("roll back rejected submission");
    }
    result
}

#[tokio::test]
async fn retry_after_budgeted_failures_reclaims_on_the_same_worker_and_fences_the_old_lease() {
    let fixture = Fixture::start().await;
    let id = fixture.schedule("resource-retry", false).await;
    let pool = fixture.test.db().pool();
    sqlx::query("UPDATE build_jobs SET badhosts = $2 WHERE id = $1")
        .bind(id.get())
        .bind(json!({"previous-worker": "9999-01-01T00:00:00Z"}))
        .execute(pool)
        .await
        .expect("seed an existing worker penalty");
    let first = claim_priced(&fixture, id).await;
    fixture.start_build(first).await;
    let bus = PgWakeupBus::connect(fixture.test.db())
        .await
        .expect("start dispatch listener");
    let mut dispatch = bus
        .subscribe(&[Topic::Dispatch])
        .await
        .expect("subscribe after the initial claim");
    let manifest = [file("logfile")];
    assert_eq!(
        commit(
            &fixture,
            first,
            &BuildOutcome::Failed,
            &manifest,
            Some(ResourceTelemetry {
                oom_kills: Some(1),
                ..ResourceTelemetry::default()
            }),
            Some(resource_retry("increase memory")),
        )
        .await
        .expect("requeue a resource failure"),
        CommitStatus::Requeued,
    );
    expect_hint(&mut dispatch, "job:x86_64").await;
    assert_eq!(
        commit(
            &fixture,
            first,
            &BuildOutcome::Failed,
            &manifest,
            None,
            Some(FailureResolution::Stop {
                reason: "replacement explanation".into(),
            }),
        )
        .await
        .expect("the decision does not change submission identity"),
        CommitStatus::AlreadyCommitted,
    );
    assert!(matches!(
        commit(
            &fixture,
            first,
            &BuildOutcome::Failed,
            &[file("different-log")],
            None,
            Some(resource_retry("increase memory")),
        )
        .await,
        Err(BuildError::Conflict),
    ));
    assert_scheduled(&fixture, first, 1, true, false, 3).await;

    let package = "resource-retry".parse().expect("valid package name");
    let mut conn = pool.acquire().await.expect("connect for telemetry history");
    let history = telemetry::package_history(&mut conn, &fixture.target, &package, 5)
        .await
        .expect("read failed-attempt observations");
    let [observed] = history.as_slice() else {
        panic!("expected one archived attempt, got {}", history.len());
    };
    assert_eq!(observed.job, first.job);
    assert_eq!(observed.outcome, BuildOutcome::Failed);
    assert_eq!(observed.grant, Some(grant().actual));
    assert_eq!(observed.observations.oom_kills, Some(1));
    assert_eq!(
        observed
            .decision
            .as_ref()
            .expect("retry sizing decision")
            .reasons,
        ["initial size", "increase memory"],
    );
    drop(conn);

    assert_waiter(&fixture, id).await;
    let second = fixture
        .queue
        .claim_priced(
            &selector("session"),
            LEASE,
            "worker",
            &mut MatchCursor::default(),
            |page| {
                let [candidate] = page else {
                    panic!("expected just the retried job, got {page:?}");
                };
                assert_eq!(candidate.id, id);
                assert_eq!(candidate.resource_retries, 1);
                assert_eq!(candidate.resource_floor, Some(FLOOR));
                assert_eq!(candidate.retry_jobs_cap, Some(3));
                let mut adjusted = grant();
                adjusted.actual.charged = FLOOR;
                adjusted.actual.jobs = 3;
                Some((id, adjusted))
            },
        )
        .await
        .expect("reclaim without a host penalty")
        .expect("retry can run on the very same worker")
        .item
        .lease;
    assert_eq!(second.job.id, id);
    assert_eq!(second.job.attempt.get(), first.job.attempt.get() + 1);
    assert_ne!(second.lease_id, first.lease_id);
    assert!(matches!(
        commit(
            &fixture,
            first,
            &BuildOutcome::Failed,
            &manifest,
            None,
            Some(resource_retry("old attempt")),
        )
        .await,
        Err(BuildError::Fenced),
    ));
    assert_eq!(
        commit(
            &fixture,
            second,
            &BuildOutcome::Failed,
            &manifest,
            Some(ResourceTelemetry::default()),
            Some(FailureResolution::Retry {
                state: RetryState {
                    resource_retries: 1,
                    weak_used: true,
                    race_used: true,
                },
                floor: FLOOR,
                jobs_cap: NonZeroU32::new(1).expect("valid jobs cap"),
                reason: "retry with one job".into(),
            }),
        )
        .await
        .expect("requeue a suspected race without consuming another resource retry"),
        CommitStatus::Requeued,
    );
    expect_hint(&mut dispatch, "job:x86_64").await;
    assert_scheduled(&fixture, second, 1, true, true, 1).await;
    assert_eq!(
        observed_decision(&fixture, "resource-retry")
            .await
            .expect("race sizing decision")
            .reasons,
        ["initial size", "retry with one job"],
    );
    drop(dispatch);
    drop(bus);
    fixture.close().await;
}

async fn assert_scheduled(
    fixture: &Fixture,
    lease: JobLease,
    retries: i32,
    weak: bool,
    race: bool,
    cap: i32,
) {
    let saved = sqlx::query_as::<_, (String, i32, bool, i64, Value)>(
        "SELECT state, attempt,
                result IS NULL AND lease_id IS NULL AND session_id IS NULL
                    AND lease_expires_at IS NULL AND finished_at IS NULL
                    AND committed_at IS NOT NULL AND manifest_digest IS NOT NULL,
                committed_lease_id, badhosts
         FROM build_jobs WHERE id = $1",
    )
    .bind(lease.job.id.get())
    .fetch_one(fixture.test.db().pool())
    .await
    .expect("read retry scheduling state");
    assert_eq!(saved.0, "scheduled");
    assert_eq!(i64::from(saved.1), i64::from(lease.job.attempt.get()));
    assert!(
        saved.2,
        "retry releases the lease and retains submission identity"
    );
    assert_eq!(
        u64::try_from(saved.3).expect("positive lease ID"),
        lease.lease_id.get()
    );
    assert_eq!(saved.4, json!({"previous-worker": "9999-01-01T00:00:00Z"}));
    let budget = sqlx::query_as::<_, (i32, bool, bool, Json<ResourceVector>, i32)>(
        "SELECT resource_retries, weak_retry_used, race_retry_used, resource_floor, retry_jobs_cap
         FROM build_jobs WHERE id = $1",
    )
    .bind(lease.job.id.get())
    .fetch_one(fixture.test.db().pool())
    .await
    .expect("read persisted retry budget and new bounds");
    assert_eq!(budget, (retries, weak, race, Json(FLOOR), cap));
}

async fn assert_waiter(fixture: &Fixture, id: JobId) {
    let (leader, epoch) = fixture.elect_reaper().await;
    let mut classified = false;
    fixture
        .queue
        .refresh_wait_reasons(&epoch, None, 2, |job| {
            assert_eq!(job.id, id);
            assert_eq!(job.resource_floor, Some(FLOOR));
            assert_eq!(job.retry_jobs_cap, Some(3));
            classified = true;
            Some(WaitReason::NoWorker.into())
        })
        .await
        .expect("classify the retried job using its revised bounds");
    assert!(classified);
    let reason: Option<String> =
        sqlx::query_scalar("SELECT wait_reason FROM build_jobs WHERE id = $1")
            .bind(id.get())
            .fetch_one(fixture.test.db().pool())
            .await
            .expect("read stored classification");
    assert_eq!(reason.as_deref(), Some("no_worker"));
    drop(leader);
}

async fn observed_decision(fixture: &Fixture, package: &str) -> Option<SizingDecision> {
    let package = package.parse().expect("valid package");
    let mut conn = fixture.test.db().pool().acquire().await.expect("connect");
    telemetry::package_history(&mut conn, &fixture.target, &package, 1)
        .await
        .expect("read observation")
        .pop()
        .expect("one accepted submission archived")
        .decision
}

#[tokio::test]
async fn refused_retry_keeps_the_original_result_budget_and_explanation() {
    let fixture = Fixture::start().await;
    let skipped = RetryState {
        resource_retries: 2,
        ..RESOURCE_RETRY
    };
    let exhausted = RetryState {
        resource_retries: 3,
        ..RESOURCE_RETRY
    };
    for (name, current, next, max_attempts, outcome) in [
        (
            "last-attempt",
            RetryState::default(),
            RESOURCE_RETRY,
            1,
            BuildOutcome::Failed,
        ),
        (
            "counter-skip",
            RetryState::default(),
            skipped,
            5,
            BuildOutcome::Failed,
        ),
        (
            "unchanged-budget",
            RESOURCE_RETRY,
            RESOURCE_RETRY,
            5,
            BuildOutcome::Failed,
        ),
        (
            "reset-weak",
            RESOURCE_RETRY,
            RetryState {
                weak_used: false,
                ..skipped
            },
            5,
            BuildOutcome::Failed,
        ),
        (
            "fourth-retry",
            exhausted,
            RetryState {
                resource_retries: 4,
                ..exhausted
            },
            5,
            BuildOutcome::Failed,
        ),
        (
            "successful-build",
            RetryState::default(),
            RESOURCE_RETRY,
            5,
            BuildOutcome::Succeeded,
        ),
    ] {
        let id = fixture.schedule(name, false).await;
        sqlx::query(
            "UPDATE build_jobs SET max_attempts = $2, resource_retries = $3,
                 weak_retry_used = $4, race_retry_used = $5 WHERE id = $1",
        )
        .bind(id.get())
        .bind(max_attempts)
        .bind(i32::from(current.resource_retries))
        .bind(current.weak_used)
        .bind(current.race_used)
        .execute(fixture.test.db().pool())
        .await
        .expect("seed the current retry allowance");
        let lease = claim_priced(&fixture, id).await;
        assert_eq!(
            commit(
                &fixture,
                lease,
                &outcome,
                &[],
                Some(ResourceTelemetry::default()),
                Some(retry(next, "must not be recorded")),
            )
            .await
            .expect("the original outcome must still be accepted"),
            CommitStatus::Accepted,
            "{name}",
        );
        let saved = sqlx::query_as::<_, (String, String, i32, bool, bool, bool)>(
            "SELECT state, result, resource_retries, weak_retry_used, race_retry_used,
                    resource_floor IS NULL AND retry_jobs_cap IS NULL
             FROM build_jobs WHERE id = $1",
        )
        .bind(id.get())
        .fetch_one(fixture.test.db().pool())
        .await
        .expect("read settlement and unchanged budget");
        assert_eq!(
            saved,
            (
                "finished".into(),
                outcome.as_str().into(),
                i32::from(current.resource_retries),
                current.weak_used,
                current.race_used,
                true,
            ),
            "{name}",
        );
        assert_eq!(
            observed_decision(&fixture, name).await,
            grant().decision,
            "{name}"
        );
    }
    fixture.close().await;
}

#[tokio::test]
async fn stop_explanations_create_or_extend_sizing_decisions_and_are_utf8_bounded() {
    let fixture = Fixture::start().await;
    let id = fixture.schedule("unpriced-stop", false).await;
    let lease = fixture.claim_one().await.item.lease;
    let reason = format!("\0{}x", "雪".repeat(100));
    assert_eq!(
        commit(
            &fixture,
            lease,
            &BuildOutcome::Failed,
            &[],
            Some(ResourceTelemetry::default()),
            Some(FailureResolution::Stop { reason }),
        )
        .await
        .expect("record a final failure explanation"),
        CommitStatus::Accepted,
    );
    assert_eq!(fixture.state(id).await, "finished");
    assert_eq!(
        observed_decision(&fixture, "unpriced-stop").await,
        Some(SizingDecision {
            reasons: vec!["雪".repeat(FailureResolution::MAX_REASON_BYTES / 3)],
            ..SizingDecision::default()
        }),
    );

    for (name, resolution, expected) in [
        (
            "priced-stop",
            Some(FailureResolution::Stop {
                reason: "at the ceiling".into(),
            }),
            vec!["initial size", "at the ceiling"],
        ),
        ("no-resolution", None, vec!["initial size"]),
        (
            "empty-resolution",
            Some(FailureResolution::Stop {
                reason: "\0".into(),
            }),
            vec!["initial size"],
        ),
    ] {
        let id = fixture.schedule(name, false).await;
        let lease = claim_priced(&fixture, id).await;
        assert_eq!(
            commit(
                &fixture,
                lease,
                &BuildOutcome::Failed,
                &[],
                Some(ResourceTelemetry::default()),
                resolution,
            )
            .await
            .expect("accept final failure with or without an explanation"),
            CommitStatus::Accepted,
        );
        assert_eq!(
            observed_decision(&fixture, name)
                .await
                .expect("dispatch decision")
                .reasons,
            expected,
            "{name}",
        );
    }
    fixture.close().await;
}

#[tokio::test]
async fn retry_does_not_bypass_discard_handover_or_lease_expiry() {
    let fixture = Fixture::start().await;
    let id = fixture.schedule("discarded", false).await;
    let lease = claim_priced(&fixture, id).await;
    let mut tx = fixture.begin().await;
    assert_eq!(
        PgBuildJobs
            .cancel(&mut tx, &fixture.epoch, lease.job, CancelMode::Discard)
            .await
            .expect("request discard"),
        CancelOutcome::Requested {
            mode: CancelMode::Discard,
            changed: true
        },
    );
    tx.commit().await.expect("publish discard request");
    assert_refuses_stale_retry(&fixture, lease).await;

    let id = fixture.schedule("superseded-lease", false).await;
    let old = claim_priced(&fixture, id).await;
    let mut tx = fixture.begin().await;
    let latest = PgBuildJobs
        .hand_over(&mut tx, old, "new-session", LEASE)
        .await
        .expect("supersede the old session's lease")
        .lease;
    tx.commit().await.expect("publish the replacement lease");
    assert_ne!(old.lease_id, latest.lease_id);
    assert_refuses_stale_retry(&fixture, old).await;

    assert!(
        expire_build_job_lease(fixture.test.db().pool(), id)
            .await
            .expect("expire the replacement lease")
    );
    assert_refuses_stale_retry(&fixture, latest).await;
    fixture.close().await;
}

async fn assert_refuses_stale_retry(fixture: &Fixture, lease: JobLease) {
    assert!(matches!(
        commit(
            fixture,
            lease,
            &BuildOutcome::Failed,
            &[],
            Some(ResourceTelemetry::default()),
            Some(resource_retry("stale evidence")),
        )
        .await,
        Err(BuildError::Fenced),
    ));
    let saved = sqlx::query_as::<_, (String, i32, Option<i64>)>(
        "SELECT state, resource_retries, committed_lease_id FROM build_jobs WHERE id = $1",
    )
    .bind(lease.job.id.get())
    .fetch_one(fixture.test.db().pool())
    .await
    .expect("read assignment after rejection");
    assert_eq!(saved, ("dispatched".into(), 0, None));
}

#[tokio::test]
async fn badhost_keeps_its_existing_penalty_path_even_with_a_retry_resolution() {
    let fixture = Fixture::start().await;
    let id = fixture.schedule("bad-host", false).await;
    let lease = claim_priced(&fixture, id).await;
    assert_eq!(
        commit(
            &fixture,
            lease,
            &BuildOutcome::BadHost,
            &[],
            Some(ResourceTelemetry::default()),
            Some(resource_retry("not a resource failure")),
        )
        .await
        .expect("accept an explicit bad host result"),
        CommitStatus::Accepted,
    );
    assert_eq!(fixture.state(id).await, "scheduled");
    assert_eq!(
        observed_decision(&fixture, "bad-host").await,
        grant().decision
    );
    let pool = fixture.test.db().pool();
    let penalized: bool = sqlx::query_scalar(
        "SELECT (badhosts ->> 'worker')::timestamptz > clock_timestamp()
                AND resource_retries = 0 AND result IS NULL
         FROM build_jobs WHERE id = $1",
    )
    .bind(id.get())
    .fetch_one(pool)
    .await
    .expect("test whether the submitting worker is still excluded");
    assert!(penalized);
    assert!(
        fixture
            .queue
            .claim(&selector("session"), 1, LEASE, "worker")
            .await
            .expect("try penalized worker")
            .is_empty()
    );
    let other = fixture
        .queue
        .claim(&selector("other-session"), 1, LEASE, "other-worker")
        .await
        .expect("try another worker")
        .pop()
        .expect("a nonpenalized worker can claim");
    assert_eq!(other.item.lease.job.id, id);
    fixture.close().await;
}

#[tokio::test]
async fn kill_holding_the_row_lock_wins_over_failure_retry() {
    let fixture = Fixture::start().await;
    let id = fixture.schedule("kill-first", false).await;
    let lease = claim_priced(&fixture, id).await;
    let mut cancel = fixture.begin().await;
    assert_eq!(
        PgBuildJobs
            .cancel(&mut cancel, &fixture.epoch, lease.job, CancelMode::Kill)
            .await
            .expect("hold a kill request uncommitted"),
        CancelOutcome::Requested {
            mode: CancelMode::Kill,
            changed: true
        },
    );
    let mut submission = fixture.begin().await;
    let cancel_pid = backend_pid(&mut cancel).await;
    let submission_pid = backend_pid(&mut submission).await;
    let (result, ()) = timeout(DEADLINE, async {
        tokio::join!(
            PgBuildJobs.commit_result_with_telemetry(
                &mut submission,
                lease,
                &BuildOutcome::Failed,
                &[],
                Some(ResourceTelemetry::default()),
                Some(resource_retry("kill must not retry")),
            ),
            commit_after_lock_wait(&fixture, cancel, cancel_pid, submission_pid),
        )
    })
    .await
    .expect("kill must hold the row until its request is visible");
    assert_eq!(
        result.expect("accept failure logs after kill"),
        CommitStatus::Accepted,
    );
    submission.commit().await.expect("publish killed result");
    let saved = sqlx::query_as::<_, (String, String, i32)>(
        "SELECT state, result, resource_retries FROM build_jobs WHERE id = $1",
    )
    .bind(id.get())
    .fetch_one(fixture.test.db().pool())
    .await
    .expect("read final result after kill");
    assert_eq!(saved, ("finished".into(), "failed".into(), 0));
    assert_eq!(
        observed_decision(&fixture, "kill-first").await,
        grant().decision
    );
    fixture.close().await;
}

#[tokio::test]
async fn retry_holding_the_row_lock_leaves_a_scheduled_job_that_cancellation_can_remove() {
    let fixture = Fixture::start().await;
    let name = "retry-first";
    let package = name.parse().expect("valid package");
    let id = fixture.schedule(name, false).await;
    let lease = claim_priced(&fixture, id).await;
    let mut submission = fixture.begin().await;
    assert_eq!(
        PgBuildJobs
            .commit_result_with_telemetry(
                &mut submission,
                lease,
                &BuildOutcome::Failed,
                &[],
                Some(ResourceTelemetry::default()),
                Some(resource_retry("retry before cancellation")),
            )
            .await
            .expect("hold a retry uncommitted"),
        CommitStatus::Requeued,
    );
    let mut cancel = fixture.begin().await;
    let submission_pid = backend_pid(&mut submission).await;
    let cancel_pid = backend_pid(&mut cancel).await;
    let (result, ()) = timeout(DEADLINE, async {
        tokio::join!(
            PgBuildJobs.cancel_package(
                &mut cancel,
                &fixture.epoch,
                &fixture.target,
                &package,
                CancelMode::Kill,
            ),
            commit_after_lock_wait(&fixture, submission, submission_pid, cancel_pid),
        )
    })
    .await
    .expect("cancellation must wait until the retry becomes scheduled");
    let cancelled = result
        .expect("cancel package after requeue")
        .expect("requeued work remains cancellable");
    assert_eq!(cancelled.job, lease.job);
    assert_eq!(cancelled.outcome, CancelOutcome::Cancelled);
    cancel.commit().await.expect("publish cancellation");
    assert_eq!(fixture.state(id).await, "cancelled");
    fixture.assert_cancelled_event(lease.job, name).await;
    assert!(
        fixture
            .queue
            .claim(&selector("session"), 1, LEASE, "worker")
            .await
            .expect("try to claim work after cancellation")
            .is_empty()
    );
    fixture.close().await;
}

async fn commit_after_lock_wait(
    fixture: &Fixture,
    tx: PgTransaction<'_>,
    blocker_pid: i32,
    waiter_pid: i32,
) {
    let pool = fixture.test.db().pool();
    loop {
        let blocked: bool = sqlx::query_scalar("SELECT $1 = ANY(pg_blocking_pids($2))")
            .bind(blocker_pid)
            .bind(waiter_pid)
            .fetch_one(pool)
            .await
            .expect("inspect actual row-lock dependency");
        if blocked {
            break;
        }
        sleep(Duration::from_millis(10)).await;
    }
    tx.commit().await.expect("release the blocking transaction");
}

#[tokio::test]
async fn retry_context_requires_a_current_active_priced_attempt_and_ignores_expired_badhosts() {
    let fixture = Fixture::start().await;
    let id = fixture.schedule("retry-context", false).await;
    let unpriced = fixture.claim_one().await.item.lease;
    let pool = fixture.test.db().pool();
    let mut conn = pool.acquire().await.expect("connect to read retry context");
    assert!(
        PgBuildJobs
            .retry_context(&mut conn, unpriced.job)
            .await
            .expect("read unpriced context")
            .is_none()
    );
    let mut tx = fixture.begin().await;
    PgBuildJobs
        .release(&mut tx, unpriced)
        .await
        .expect("release unpriced work");
    tx.commit().await.expect("requeue for priced dispatch");
    let priced = claim_priced(&fixture, id).await;
    sqlx::query(
        "WITH editor AS (INSERT INTO users (login) VALUES ('editor') RETURNING id)
         INSERT INTO resource_policies (project_id, max_jobs, updated_by)
         SELECT repository.project_id, 6, editor.id
         FROM repositories repository CROSS JOIN editor WHERE repository.id = $1",
    )
    .bind(fixture.target.repository_id)
    .execute(pool)
    .await
    .expect("change the current policy after dispatch");
    sqlx::query(
        "INSERT INTO workers (worker_id, auth_subject, pool, host_arch, build_arches, sandbox,
                              host_labels, worker_version, protocol_revision, slots, badhost_generation)
         VALUES ('current-generation', 'worker', 'pool', 'x86_64', ARRAY['x86_64'],
                 'kvm', '{}', 'test', 2, 1, 2),
                ('stale-generation', 'worker', 'pool', 'x86_64', ARRAY['x86_64'],
                 'kvm', '{}', 'test', 2, 1, 2)",
    )
    .execute(pool)
    .await
    .expect("register workers with an advanced generation");
    sqlx::query(
        "UPDATE build_jobs SET
             badhosts = jsonb_build_object(
                 'excluded', clock_timestamp() + interval '24 hours',
                 'expired', clock_timestamp() + interval '23 hours',
                 'current-generation', clock_timestamp() + interval '15 minutes',
                 'stale-generation', clock_timestamp() + interval '15 minutes'
             ),
             badhost_generations = '{\"current-generation\":2,\"stale-generation\":1}',
             resource_grant = jsonb_set(resource_grant, '{attempt}', to_jsonb(attempt - 1)),
             max_attempts = 4, resource_retries = 1, weak_retry_used = true
         WHERE id = $1",
    )
    .bind(id.get())
    .execute(pool)
    .await
    .expect("seed badhosts and a grant from an older attempt");
    assert!(
        PgBuildJobs
            .retry_context(&mut conn, priced.job)
            .await
            .expect("read context with a stale grant")
            .is_none()
    );
    sqlx::query(
        "UPDATE build_jobs
         SET resource_grant = jsonb_set(resource_grant, '{attempt}', to_jsonb(attempt))
         WHERE id = $1",
    )
    .bind(id.get())
    .execute(pool)
    .await
    .expect("restore current attempt's grant");
    assert!(
        PgBuildJobs
            .retry_context(&mut conn, unpriced.job)
            .await
            .expect("read context for the superseded attempt")
            .is_none()
    );
    let dispatched = PgBuildJobs
        .retry_context(&mut conn, priced.job)
        .await
        .expect("read dispatched retry context")
        .expect("dispatched attempt has a current grant");
    assert_eq!(
        dispatched.grant,
        GrantRecord {
            attempt: i32::try_from(priced.job.attempt.get()).expect("valid attempt"),
            ..grant()
        },
    );
    assert_eq!(dispatched.state, RESOURCE_RETRY);
    assert_eq!(dispatched.policy.max_jobs, Some(6));
    assert_eq!(dispatched.arch, fixture.target.arch);
    assert_eq!(dispatched.max_attempts, 4);
    assert_eq!(dispatched.worker_id, "worker");
    assert_eq!(
        dispatched.badhosts,
        HashSet::from(["excluded".into(), "current-generation".into()]),
    );
    fixture.start_build(priced).await;
    assert_eq!(
        PgBuildJobs
            .retry_context(&mut conn, priced.job)
            .await
            .expect("read building retry context"),
        Some(dispatched),
    );
    assert_eq!(
        commit(
            &fixture,
            priced,
            &BuildOutcome::Failed,
            &[],
            None,
            Some(retry(
                RetryState {
                    resource_retries: 2,
                    ..RESOURCE_RETRY
                },
                "retry without observations",
            )),
        )
        .await
        .expect("settle the priced attempt"),
        CommitStatus::Requeued,
    );
    assert!(
        PgBuildJobs
            .retry_context(&mut conn, priced.job)
            .await
            .expect("read already submitted retry context")
            .is_none()
    );
    drop(conn);
    fixture.close().await;
}
