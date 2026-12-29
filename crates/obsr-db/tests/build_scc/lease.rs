use obsr_db::build::jobs::{CancelMode, CancelOutcome, JobAttempt};
use obsr_model::types::{Attempt, LeaseId};

use super::*;

#[tokio::test]
async fn only_live_ordinary_package_leases_can_use_legacy_inputs() -> TestResult {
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
    let wrong_arch = Target {
        arch: "aarch64".parse()?,
        ..fixture.target.clone()
    };
    let wrong_repository = Target {
        repository_id: i64::MAX,
        ..fixture.target.clone()
    };
    let wrong_attempt = JobLease {
        job: JobAttempt {
            attempt: Attempt::new(lease.job.attempt.get() + 1),
            ..lease.job
        },
        ..lease
    };
    let wrong_lease = JobLease {
        lease_id: LeaseId::new(lease.lease_id.get() + 1),
        ..lease
    };
    let unknown_job = JobLease {
        job: JobAttempt {
            id: JobId::new(i64::MAX),
            ..lease.job
        },
        ..lease
    };
    for (target, rejected) in [
        (&wrong_arch, lease),
        (&wrong_repository, lease),
        (&fixture.target, wrong_attempt),
        (&fixture.target, wrong_lease),
        (&fixture.target, unknown_job),
    ] {
        assert!(matches!(
            ledger::inputs_for_lease(&mut tx, target, rejected).await,
            Err(SccError::Stale)
        ));
    }
    sqlx::query("UPDATE build_jobs SET lease_expires_at = clock_timestamp() WHERE id = $1")
        .bind(job.get())
        .execute(&mut *tx)
        .await?;
    assert!(matches!(
        ledger::inputs_for_lease(&mut tx, &fixture.target, lease).await,
        Err(SccError::Stale)
    ));
    tx.commit().await?;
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
    let inputs = ledger::inputs_for_lease(&mut tx, &fixture.target, lease)
        .await?
        .expect("live bounded job inputs");
    assert_eq!(inputs.actual, actual);
    let (revision, pin) = inputs
        .input_view
        .expect("private candidate and its reader pin");
    assert_eq!(revision, candidate);
    tx.commit().await?;
    {
        let mut conn = pool.acquire().await?;
        assert_eq!(
            views::read_view(&mut conn, &fixture.target, revision).await?,
            Some(manifest)
        );
        assert!(views::release_pin(&mut conn, pin).await?);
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
    snapshot.commit().await?;
    assert!(matches!(old_result, Err(SccError::InvalidInput)));
    let pinned: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM repo_view_pin WHERE revision = $1 AND kind = 'reader')",
    )
    .bind(candidate.0)
    .fetch_one(pool)
    .await?;
    assert!(!pinned, "the rejected read must not leave a durable pin");

    let mut fresh = pool
        .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
        .await?;
    assert!(matches!(
        ledger::inputs_for_lease(&mut fresh, &fixture.target, lease).await,
        Err(SccError::Stale)
    ));
    fresh.commit().await?;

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
    assert!(matches!(
        ledger::inputs_for_lease(&mut tx, &fixture.target, lease).await,
        Err(SccError::Stale)
    ));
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
    assert!(matches!(
        ledger::inputs_for_lease(&mut tx, &fixture.target, lease).await,
        Err(SccError::Stale)
    ));
    tx.commit().await?;
    fixture.close().await;
    Ok(())
}
