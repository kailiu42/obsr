use obsr_db::build::jobs::{CancelMode, CancelOutcome, JobAttempt};
use obsr_db::build::lock_repository_writer;
use obsr_db::build::scc::lock_targets;
use obsr_model::events::{Event, EventPayload, SccSlotOutcome, SccSlotSettledV1};
use obsr_model::types::{Attempt, LeaseId};

use super::*;

fn mismatched_leases(lease: JobLease) -> [JobLease; 2] {
    [
        JobLease {
            job: JobAttempt {
                attempt: Attempt::new(lease.job.attempt.get() + 1),
                ..lease.job
            },
            ..lease
        },
        JobLease {
            lease_id: LeaseId::new(lease.lease_id.get() + 1),
            ..lease
        },
    ]
}

async fn expire_lease(tx: &mut PgTransaction<'_>, job: JobId) -> TestResult {
    sqlx::query("UPDATE build_jobs SET lease_expires_at = clock_timestamp() WHERE id = $1")
        .bind(job.get())
        .execute(&mut **tx)
        .await?;
    Ok(())
}

async fn assert_stale_inputs(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    lease: JobLease,
    context: &str,
) {
    assert!(
        matches!(
            ledger::inputs_for_lease(tx, target, lease).await,
            Err(SccError::Stale)
        ),
        "dispatcher lookup accepted {context}: {lease:?} on {target:?}"
    );
    assert!(
        matches!(
            ledger::inputs_for_worker_download(tx, target, lease).await,
            Err(SccError::Stale)
        ),
        "worker download lookup accepted {context}: {lease:?} on {target:?}"
    );
}

#[tokio::test]
async fn package_job_visibility_reads_cancelled_jobs_without_the_writer_lock() -> TestResult {
    let fixture = Fixture::start(2, OnLimit::Held, PolicyMode::Bounded).await?;
    let ordinary = "one".parse()?;
    let non_package = "two".parse()?;
    let actual = artifact("inputs/visibility");
    let mut tx = fixture.begin().await?;
    let ordinary_job = PgBuildJobs
        .create_with_producer(
            &mut tx,
            &fixture.epoch,
            fixture.dispatch(&ordinary, 0, &actual, None).job,
            fixture.producers[0],
        )
        .await?;
    assert_eq!(
        PgBuildJobs
            .cancel(
                &mut tx,
                &fixture.epoch,
                JobAttempt {
                    id: ordinary_job,
                    attempt: Attempt::new(0),
                },
                CancelMode::Discard,
            )
            .await?,
        CancelOutcome::Cancelled
    );
    let non_package_job = PgBuildJobs
        .create_with_producer(
            &mut tx,
            &fixture.epoch,
            fixture.dispatch(&non_package, 1, &actual, None).job,
            fixture.producers[1],
        )
        .await?;
    sqlx::query(
        "UPDATE build_jobs SET kind = 'yocto_build', buildinfo = NULL, task_spec = '{}'::jsonb
         WHERE id = $1",
    )
    .bind(non_package_job.get())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    let wrong_arch = Target {
        arch: "aarch64".parse()?,
        ..fixture.target.clone()
    };
    let wrong_repository = Target {
        repository_id: i64::MAX,
        ..fixture.target.clone()
    };
    let mut writer = fixture.begin().await?;
    lock_repository_writer(&mut writer, &fixture.target).await?;
    let mut reader = fixture.pool().begin_with("BEGIN READ ONLY").await?;
    sqlx::query("SET LOCAL lock_timeout = '250ms'")
        .execute(&mut *reader)
        .await?;
    for (target, job, expected) in [
        (&fixture.target, ordinary_job, Some(false)),
        (&wrong_arch, ordinary_job, None),
        (&wrong_repository, ordinary_job, None),
        (&fixture.target, JobId::new(i64::MAX), None),
        (&fixture.target, non_package_job, None),
    ] {
        assert_eq!(
            ledger::package_job_visibility(&mut reader, target, job).await?,
            expected,
            "job {job:?} on {target:?}"
        );
    }
    reader.commit().await?;
    writer.commit().await?;
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn ordinary_worker_download_outlives_dispatch_lease() -> TestResult {
    let fixture = Fixture::start(2, OnLimit::Held, PolicyMode::Bounded).await?;
    let name = "one".parse()?;
    let actual = artifact("inputs/ordinary");
    let request = fixture.dispatch(&name, 0, &actual, None);
    let mut tx = fixture.begin().await?;
    let job = PgBuildJobs
        .create_with_producer(&mut tx, &fixture.epoch, request.job, request.producer_id)
        .await?;
    ledger::record_actual_inputs(&mut tx, job, &actual).await?;
    tx.commit().await?;
    let lease = fixture.claim_job(job).await?;

    let mut tx = fixture.begin().await?;
    assert_eq!(
        ledger::inputs_for_lease(&mut tx, &fixture.target, lease).await?,
        None
    );
    assert_eq!(
        ledger::inputs_for_worker_download(&mut tx, &fixture.target, lease).await?,
        None
    );
    let wrong_arch = Target {
        arch: "aarch64".parse()?,
        ..fixture.target.clone()
    };
    let wrong_repository = Target {
        repository_id: i64::MAX,
        ..fixture.target.clone()
    };
    let unknown_job = JobLease {
        job: JobAttempt {
            id: JobId::new(i64::MAX),
            ..lease.job
        },
        ..lease
    };
    for (target, rejected, context) in [
        (&wrong_arch, lease, "wrong architecture"),
        (&wrong_repository, lease, "wrong repository"),
        (&fixture.target, unknown_job, "unknown job"),
    ] {
        assert_stale_inputs(&mut tx, target, rejected, context).await;
    }
    for rejected in mismatched_leases(lease) {
        assert!(matches!(
            ledger::inputs_for_lease(&mut tx, &fixture.target, rejected).await,
            Err(SccError::Stale)
        ));
    }
    expire_lease(&mut tx, job).await?;
    assert!(matches!(
        ledger::inputs_for_lease(&mut tx, &fixture.target, lease).await,
        Err(SccError::Stale)
    ));
    tx.rollback().await?;

    let mut tx = fixture.begin().await?;
    PgBuildJobs
        .commit_result(&mut tx, lease, &BuildOutcome::Unchanged, &[])
        .await?;
    tx.commit().await?;

    let mut tx = fixture.begin().await?;
    assert_eq!(
        ledger::inputs_for_worker_download(&mut tx, &fixture.target, lease).await?,
        None,
        "finished ordinary job"
    );
    assert!(matches!(
        ledger::inputs_for_lease(&mut tx, &fixture.target, lease).await,
        Err(SccError::Stale)
    ));
    PgBuildJobs.mark_imported(&mut tx, lease.job).await?;
    tx.commit().await?;

    let mut tx = fixture.begin().await?;
    assert_eq!(
        ledger::inputs_for_worker_download(&mut tx, &fixture.target, lease).await?,
        None,
        "done ordinary job"
    );
    assert!(matches!(
        ledger::inputs_for_lease(&mut tx, &fixture.target, lease).await,
        Err(SccError::Stale)
    ));
    tx.commit().await?;
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn bounded_worker_download_requires_a_live_assignment_even_without_a_view() -> TestResult {
    let fixture = Fixture::start(2, OnLimit::Held, PolicyMode::Bounded).await?;
    let names = ["one".parse()?];
    let initial = fixture
        .runs("source:without-view", &[component("ring", &names)])
        .await?;
    let actual = artifact("inputs/without-view");
    let mut tx = fixture.begin().await?;
    let Dispatched::New(job, run) = ledger::dispatch(
        &mut tx,
        &fixture.epoch,
        guard(initial[0], None),
        fixture.dispatch(&names[0], 0, &actual, None),
    )
    .await?
    else {
        panic!("expected a new bounded job");
    };
    tx.commit().await?;
    let lease = fixture.claim_job(job).await?;

    let mut tx = fixture.begin().await?;
    let inputs = ledger::inputs_for_worker_download(&mut tx, &fixture.target, lease)
        .await?
        .expect("a bounded job without a view still requires exact inputs");
    assert_eq!(inputs.actual, actual);
    assert_eq!(inputs.input_view, None);
    for rejected in mismatched_leases(lease) {
        assert_stale_inputs(&mut tx, &fixture.target, rejected, "mismatched credentials").await;
    }
    expire_lease(&mut tx, job).await?;
    assert_stale_inputs(&mut tx, &fixture.target, lease, "expired lease").await;
    tx.rollback().await?;

    let mut tx = fixture.begin().await?;
    assert_eq!(
        PgBuildJobs
            .cancel(&mut tx, &fixture.epoch, lease.job, CancelMode::Discard)
            .await?,
        CancelOutcome::Requested {
            mode: CancelMode::Discard,
            changed: true,
        }
    );
    assert_stale_inputs(&mut tx, &fixture.target, lease, "cancellation request").await;
    PgBuildJobs.release(&mut tx, lease).await?;
    assert_stale_inputs(&mut tx, &fixture.target, lease, "cancelled job").await;
    // Reuse the same valid lease to exercise the independent settlement path.
    tx.rollback().await?;

    let mut tx = fixture.begin().await?;
    PgBuildJobs
        .commit_result(&mut tx, lease, &BuildOutcome::Unchanged, &[])
        .await?;
    let shard = PgBuildJobs
        .locate(&mut tx, job)
        .await?
        .expect("finished bounded job")
        .repo_shard_id;
    let key = ImportKey {
        job: lease.job,
        target: fixture.target.clone(),
        shard,
    };
    assert!(matches!(
        PgBuildJobs
            .settle_private_import(
                &mut tx,
                &key,
                lease,
                PrivateImport::Result {
                    expected: guard(run, None),
                    candidate: None,
                    files: &[],
                },
            )
            .await?,
        CompletionStatus::Accepted(_)
    ));
    tx.commit().await?;

    let mut tx = fixture.begin().await?;
    assert_stale_inputs(&mut tx, &fixture.target, lease, "settled bounded job").await;
    tx.commit().await?;
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn only_terminal_current_attempts_settle_cancelled_and_exhausted_slots() -> TestResult {
    let fixture = Fixture::start(2, OnLimit::Held, PolicyMode::Bounded).await?;
    let names = ["one".parse()?, "two".parse()?];
    let run = fixture
        .runs("source:terminal-attempts", &[component("ring", &names)])
        .await?[0];
    let actual = artifact("inputs/terminal-attempts");
    let mut tx = fixture.begin().await?;
    let Dispatched::New(cancelled, run) = ledger::dispatch(
        &mut tx,
        &fixture.epoch,
        guard(run, None),
        fixture.dispatch(&names[0], 0, &actual, None),
    )
    .await?
    else {
        panic!("expected a new bounded job");
    };
    tx.commit().await?;
    let cancelled = fixture.claim_job(cancelled).await?;

    let mut tx = fixture.begin().await?;
    let cancellation = Completion::Failed(cancelled.job);
    expire_lease(&mut tx, cancelled.job.id).await?;
    assert_eq!(
        ledger::settle(&mut tx, &fixture.target, cancellation).await?,
        CompletionStatus::Stale,
        "expiry alone must not settle the slot"
    );
    tx.rollback().await?;

    let mut tx = fixture.begin().await?;
    lock_targets(
        &mut tx,
        &fixture.epoch,
        std::slice::from_ref(&fixture.target),
    )
    .await?;
    assert_eq!(
        PgBuildJobs
            .cancel(&mut tx, &fixture.epoch, cancelled.job, CancelMode::Discard)
            .await?,
        CancelOutcome::Requested {
            mode: CancelMode::Discard,
            changed: true,
        }
    );
    assert_eq!(
        ledger::settle(&mut tx, &fixture.target, cancellation).await?,
        CompletionStatus::Stale,
        "a cancellation request does not terminate the job"
    );
    PgBuildJobs.release(&mut tx, cancelled).await?;
    let CompletionStatus::Accepted(after_cancel) =
        ledger::settle(&mut tx, &fixture.target, cancellation).await?
    else {
        panic!("expected terminal cancellation to settle");
    };
    assert_eq!(after_cancel.revision, run.revision + 1);
    assert_eq!(
        ledger::settle(&mut tx, &fixture.target, cancellation).await?,
        CompletionStatus::Duplicate
    );
    let Dispatched::New(exhausted, run) = ledger::dispatch(
        &mut tx,
        &fixture.epoch,
        guard(after_cancel, None),
        fixture.dispatch(&names[1], 1, &actual, None),
    )
    .await?
    else {
        panic!("expected a new bounded job");
    };
    sqlx::query("UPDATE build_jobs SET max_attempts = 2 WHERE id = $1")
        .bind(exhausted.get())
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;

    let previous = fixture.claim_job(exhausted).await?;
    let mut tx = fixture.begin().await?;
    PgBuildJobs.release(&mut tx, previous).await?;
    tx.commit().await?;
    let current = fixture.claim_job(exhausted).await?;
    assert_ne!(previous.job.attempt, current.job.attempt);
    let mut tx = fixture.begin().await?;
    lock_targets(
        &mut tx,
        &fixture.epoch,
        std::slice::from_ref(&fixture.target),
    )
    .await?;
    PgBuildJobs.release(&mut tx, current).await?;
    assert_eq!(
        PgBuildJobs
            .exhausted(&mut tx, &fixture.target.arch, 10)
            .await?,
        [current.job]
    );
    let failure = Completion::Failed(current.job);
    assert_eq!(
        ledger::settle(&mut tx, &fixture.target, failure).await?,
        CompletionStatus::Stale,
        "an exhausted attempt still needs terminal job state"
    );
    PgBuildJobs
        .mark_failed(
            &mut tx,
            current.job,
            FailureStage::Scheduling(&fixture.epoch),
            "attempt limit reached",
        )
        .await?;
    assert_eq!(
        ledger::settle(&mut tx, &fixture.target, Completion::Failed(previous.job)).await?,
        CompletionStatus::Stale,
        "an older attempt cannot settle a terminal job"
    );
    let CompletionStatus::Accepted(after_exhaustion) =
        ledger::settle(&mut tx, &fixture.target, failure).await?
    else {
        panic!("expected the exhausted current attempt to settle");
    };
    assert_eq!(after_exhaustion.revision, run.revision + 1);
    assert_eq!(
        ledger::settle(&mut tx, &fixture.target, failure).await?,
        CompletionStatus::Duplicate
    );
    tx.commit().await?;

    let mut conn = fixture.pool().acquire().await?;
    let slots = ledger::spent_slots(&mut conn, &fixture.target, run.generation).await?;
    let expected = [cancelled.job, current.job];
    let events: Vec<(String, i16, serde_json::Value)> = sqlx::query_as(
        "SELECT kind, version, payload FROM events
         WHERE kind IN ($1, 'build.finished', 'repo.finished') ORDER BY id",
    )
    .bind(SccSlotSettledV1::TYPE)
    .fetch_all(&mut *conn)
    .await?;
    assert_eq!(slots.len(), expected.len());
    assert_eq!(events.len(), expected.len());
    for ((slot, (kind, version, payload)), job) in slots.into_iter().zip(events).zip(expected) {
        assert_eq!(slot.job_id, job.id.get());
        assert_eq!(slot.outcome.as_deref(), Some("failed"));
        assert_eq!(
            Event::decode(&kind, u16::try_from(version)?, payload)?,
            Event::SccSlotSettledV1(SccSlotSettledV1::new(
                fixture.target.repository_id,
                fixture.target.arch.clone(),
                run.generation,
                job.id,
                job.attempt,
                SccSlotOutcome::Failed,
            )),
        );
    }
    drop(conn);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn superseded_lease_cannot_pin_private_inputs_from_an_old_snapshot() -> TestResult {
    let fixture = Fixture::start(2, OnLimit::Held, PolicyMode::Bounded).await?;
    let names = ["one".parse()?];
    let ring = component("ring", &names);
    let initial = fixture.runs("source:initial", &[ring]).await?[0];
    let manifest = artifact("manifests/private-input");
    let candidate = fixture.candidate(None, &manifest.key).await?;
    let actual = artifact("inputs/actual");
    let mut tx = fixture.begin().await?;
    let with_candidate = ledger::reconcile(
        &mut tx,
        &fixture.epoch,
        &fixture.target,
        None,
        &[initial],
        &[Component {
            candidate: Some(candidate),
            ..ring
        }],
    )
    .await?[0];
    let Dispatched::New(job, run) = ledger::dispatch(
        &mut tx,
        &fixture.epoch,
        guard(with_candidate, None),
        fixture.dispatch(&names[0], 0, &actual, Some(candidate)),
    )
    .await?
    else {
        panic!("expected a new bounded job");
    };
    tx.commit().await?;
    let lease = fixture.claim_job(job).await?;

    let pool = fixture.pool();
    let mut tx = pool
        .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
        .await?;
    let pins = [
        ledger::inputs_for_lease(&mut tx, &fixture.target, lease).await?,
        ledger::inputs_for_worker_download(&mut tx, &fixture.target, lease).await?,
    ]
    .map(|inputs| {
        let inputs = inputs.expect("live bounded job inputs");
        assert_eq!(inputs.actual, actual);
        let (revision, pin) = inputs
            .input_view
            .expect("private candidate and its reader pin");
        assert_eq!(revision, candidate);
        pin
    });
    tx.commit().await?;
    {
        let mut conn = pool.acquire().await?;
        assert_eq!(
            views::read_view(&mut conn, &fixture.target, candidate).await?,
            Some(manifest)
        );
        for pin in pins {
            assert!(views::release_pin(&mut conn, pin).await?);
        }
    }

    let mut snapshot = pool
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ")
        .await?;
    // BEGIN alone does not take a PostgreSQL snapshot.
    assert_eq!(
        ledger::read_run(&mut snapshot, &fixture.target, run.id)
            .await?
            .expect("run in old snapshot")
            .state,
        RunState::Running
    );
    let mut writer = pool
        .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
        .await?;
    let Started::New(_, _) = ledger::start(
        &mut writer,
        &fixture.epoch,
        &fixture.target,
        Start {
            events: &["source:replacement"],
            policy_revision: fixture.revision,
            stable: None,
            replaces: &[run],
            components: &[ring],
        },
    )
    .await?
    else {
        panic!("expected a replacement generation");
    };
    writer.commit().await?;

    let old_result = ledger::inputs_for_lease(&mut snapshot, &fixture.target, lease).await;
    let old_download =
        ledger::inputs_for_worker_download(&mut snapshot, &fixture.target, lease).await;
    snapshot.commit().await?;
    assert!(matches!(old_result, Err(SccError::InvalidInput)));
    assert!(matches!(old_download, Err(SccError::InvalidInput)));
    let mut fresh = pool
        .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
        .await?;
    assert_stale_inputs(&mut fresh, &fixture.target, lease, "superseded generation").await;
    fresh.commit().await?;

    let pinned: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM repo_view_pin WHERE revision = $1 AND kind = 'reader')",
    )
    .bind(candidate.0)
    .fetch_one(pool)
    .await?;
    assert!(!pinned, "the rejected read must not leave a durable pin");

    let mut tx = fixture.begin().await?;
    PgBuildJobs
        .commit_result(&mut tx, lease, &BuildOutcome::Unchanged, &[])
        .await?;
    assert_eq!(
        PgBuildJobs
            .cancel(&mut tx, &fixture.epoch, lease.job, CancelMode::Discard)
            .await?,
        CancelOutcome::Cancelled
    );
    tx.commit().await?;

    let mut reader = pool.begin_with("BEGIN READ ONLY").await?;
    assert_eq!(
        ledger::package_job_visibility(&mut reader, &fixture.target, job).await?,
        Some(true),
        "cancelled bounded job"
    );
    reader.commit().await?;

    let mut tx = fixture.begin().await?;
    let shard: i64 = sqlx::query_scalar("SELECT repo_shard_id FROM projects WHERE id = $1")
        .bind(fixture.project)
        .fetch_one(&mut *tx)
        .await?;
    let key = ImportKey {
        job: lease.job,
        target: fixture.target.clone(),
        shard,
    };
    let cutoff = time::OffsetDateTime::now_utc() + time::Duration::minutes(1);
    assert_eq!(
        ledger::retire_terminal(&mut tx, &fixture.target, cutoff).await?,
        2
    );
    assert!(
        ledger::spent_slots(&mut tx, &fixture.target, run.generation)
            .await?
            .is_empty()
    );
    assert_stale_inputs(&mut tx, &fixture.target, lease, "retired generation").await;
    assert_eq!(
        ledger::package_job_visibility(&mut tx, &fixture.target, job).await?,
        Some(true),
        "the durable job stays private without its slot"
    );
    assert_eq!(
        ledger::settle(
            &mut tx,
            &fixture.target,
            Completion::Imported {
                lease,
                expected: guard(run, None),
                candidate: None,
            },
        )
        .await?,
        CompletionStatus::Stale
    );
    assert_eq!(
        PgBuildJobs
            .settle_private_import(&mut tx, &key, lease, PrivateImport::Stale)
            .await?,
        CompletionStatus::Stale
    );
    assert_eq!(PgBuildJobs.purge_terminal(&mut tx, cutoff).await?, 1);
    assert_eq!(
        ledger::package_job_visibility(&mut tx, &fixture.target, job).await?,
        None,
        "a purged job must not be treated as public"
    );
    assert_stale_inputs(&mut tx, &fixture.target, lease, "purged job").await;
    assert_eq!(ledger::actual_inputs(&mut tx, job).await?, Some(actual));
    assert_eq!(
        ledger::collect_actual_inputs(&mut tx, &fixture.target).await?,
        1
    );
    assert_eq!(ledger::actual_inputs(&mut tx, job).await?, None);
    assert_stale_inputs(&mut tx, &fixture.target, lease, "collected actual inputs").await;
    tx.commit().await?;
    fixture.close().await;
    Ok(())
}
