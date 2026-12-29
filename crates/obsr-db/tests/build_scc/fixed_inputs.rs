use obsr_db::build::jobs::{CancelMode, CancelOutcome, JobAttempt};
use obsr_model::types::{Attempt, LeaseId};
use sqlx::Acquire as _;

use super::*;

async fn assert_fixed_inputs(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    lease: JobLease,
    manifest: &ArtifactRef,
) -> TestResult {
    for result in [
        ledger::inputs_for_lease(tx, target, lease).await?,
        ledger::inputs_for_worker_download(tx, target, lease).await?,
    ] {
        let inputs = result.expect("live fixed job must use its snapshot");
        assert_eq!(&inputs.actual, manifest);
        assert_eq!(inputs.input_view, None);
    }
    Ok(())
}

async fn assert_stale(tx: &mut PgTransaction<'_>, target: &Target, lease: JobLease) {
    for result in [
        ledger::inputs_for_lease(tx, target, lease).await,
        ledger::inputs_for_worker_download(tx, target, lease).await,
    ] {
        assert!(
            matches!(result, Err(SccError::Stale)),
            "expected stale inputs for {lease:?} on {target:?}, got {result:?}"
        );
    }
}

#[tokio::test]
async fn fixed_input_creation_is_fenced_and_atomic() -> TestResult {
    let fixture = Fixture::start(2, OnLimit::Held, PolicyMode::Bounded).await?;
    let manifest = artifact("inputs/fixed-creation");
    let name = "one".parse()?;
    let request = fixture.dispatch(&name, 0, &manifest, None);
    let mut tx = fixture
        .pool()
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ")
        .await?;
    assert!(matches!(
        ledger::create_with_stable_inputs(
            &mut tx,
            &fixture.epoch,
            request.job,
            request.producer_id,
            &manifest,
        )
        .await,
        Err(SccError::InvalidInput)
    ));
    tx.rollback().await?;

    let stale_epoch = SchedulerEpoch {
        epoch: fixture.epoch.epoch + 1,
        ..fixture.epoch.clone()
    };
    let inactive_target = Target {
        repository_id: i64::MAX,
        ..fixture.target.clone()
    };
    let invalid_manifest = artifact("");
    let mut tx = fixture.begin().await?;
    assert!(matches!(
        ledger::create_with_stable_inputs(
            &mut tx,
            &stale_epoch,
            request.job,
            request.producer_id,
            &manifest,
        )
        .await,
        Err(SccError::Build(BuildError::Fenced))
    ));
    assert!(matches!(
        ledger::create_with_stable_inputs(
            &mut tx,
            &fixture.epoch,
            NewBuildJob {
                target: &inactive_target,
                ..request.job
            },
            request.producer_id,
            &manifest,
        )
        .await,
        Err(SccError::Stale)
    ));
    assert!(matches!(
        ledger::create_with_stable_inputs(
            &mut tx,
            &fixture.epoch,
            request.job,
            fixture.producers[1],
            &manifest,
        )
        .await,
        Err(SccError::Build(BuildError::InvalidInput))
    ));
    assert!(matches!(
        ledger::create_with_stable_inputs(
            &mut tx,
            &fixture.epoch,
            request.job,
            request.producer_id,
            &invalid_manifest,
        )
        .await,
        Err(SccError::InvalidInput)
    ));

    // Fail the marker write after the job, producer binding and snapshot have been inserted.
    sqlx::query(
        "ALTER TABLE build_jobs ADD CONSTRAINT reject_fixed_binding CHECK (NOT stable_inputs_bound)",
    )
    .execute(&mut *tx)
    .await?;
    let failed = ledger::create_with_stable_inputs(
        &mut tx,
        &fixture.epoch,
        request.job,
        request.producer_id,
        &manifest,
    )
    .await;
    assert!(matches!(
        failed,
        Err(SccError::Database(sqlx::Error::Database(error)))
            if error.constraint() == Some("reject_fixed_binding")
    ));
    let empty: bool = sqlx::query_scalar(
        "SELECT NOT EXISTS (SELECT FROM build_jobs)
            AND NOT EXISTS (SELECT FROM build_job_producers)
            AND NOT EXISTS (SELECT FROM scc_job_input)",
    )
    .fetch_one(&mut *tx)
    .await?;
    assert!(
        empty,
        "the caller's transaction survived without partial writes"
    );
    sqlx::query("ALTER TABLE build_jobs DROP CONSTRAINT reject_fixed_binding")
        .execute(&mut *tx)
        .await?;

    let job = ledger::create_with_stable_inputs(
        &mut tx,
        &fixture.epoch,
        request.job,
        request.producer_id,
        &manifest,
    )
    .await?;
    assert_eq!(
        ledger::actual_inputs(&mut tx, job).await?.as_ref(),
        Some(&manifest)
    );
    tx.rollback().await?;
    let mut conn = fixture.pool().acquire().await?;
    assert!(PgBuildJobs.locate(&mut conn, job).await?.is_none());
    assert_eq!(ledger::actual_inputs(&mut conn, job).await?, None);
    drop(conn);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn fixed_inputs_keep_the_old_snapshot_after_another_writer_advances_stable() -> TestResult {
    let fixture = Fixture::start(2, OnLimit::Held, PolicyMode::Bounded).await?;
    let target = &fixture.target;
    let old_manifest = artifact("manifests/fixed-old");
    let new_manifest = artifact("manifests/fixed-new");
    let mut scheduler = fixture.pool().acquire().await?;
    let old = views::create_view(
        &mut scheduler,
        target,
        ViewKind::Ordinary,
        None,
        &old_manifest,
    )
    .await?;
    let mut tx = scheduler.begin().await?;
    views::publish_ordinary(&mut tx, &fixture.epoch, target, None, old).await?;
    let name = "one".parse()?;
    let request = fixture.dispatch(&name, 0, &old_manifest, None);
    let job = ledger::create_with_stable_inputs(
        &mut tx,
        &fixture.epoch,
        request.job,
        request.producer_id,
        &old_manifest,
    )
    .await?;
    tx.commit().await?;
    let lease = fixture.claim_job(job).await?;

    let mut publisher = fixture.pool().acquire().await?;
    let newer = views::create_view(
        &mut publisher,
        target,
        ViewKind::Ordinary,
        Some(old),
        &new_manifest,
    )
    .await?;
    let mut tx = publisher.begin().await?;
    views::publish_ordinary_with_writer(&mut tx, target, Some(old), newer).await?;
    tx.commit().await?;

    let mut tx = scheduler.begin().await?;
    let stable = views::pin_stable(&mut tx, target, views::PinKind::Reader)
        .await?
        .expect("new stable view");
    assert_eq!(stable.revision, newer);
    assert_ne!(stable.revision, old);
    assert_eq!(
        views::read_view(&mut tx, target, stable.revision).await?,
        Some(new_manifest)
    );
    assert_fixed_inputs(&mut tx, target, lease, &old_manifest).await?;
    views::release_pin(&mut tx, stable.id).await?;
    tx.commit().await?;
    drop(publisher);
    drop(scheduler);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn fixed_inputs_are_current_lease_only_and_collectible_after_job_purge() -> TestResult {
    let fixture = Fixture::start(2, OnLimit::Held, PolicyMode::Bounded).await?;
    let target = &fixture.target;
    let manifest = artifact("inputs/fixed-lifecycle");
    let name = "one".parse()?;
    let request = fixture.dispatch(&name, 0, &manifest, None);
    let mut tx = fixture.begin().await?;
    let job = ledger::create_with_stable_inputs(
        &mut tx,
        &fixture.epoch,
        request.job,
        request.producer_id,
        &manifest,
    )
    .await?;
    assert!(matches!(
        ledger::record_actual_inputs(&mut tx, job, &artifact("inputs/replacement")).await,
        Err(SccError::Conflict)
    ));
    assert_eq!(
        ledger::package_job_visibility(&mut tx, target, job).await?,
        Some(false)
    );
    tx.commit().await?;
    let first = fixture.claim_job(job).await?;

    let mut tx = fixture.begin().await?;
    assert_fixed_inputs(&mut tx, target, first, &manifest).await?;
    let wrong_arch = Target {
        arch: "aarch64".parse()?,
        ..target.clone()
    };
    let wrong_repo = Target {
        repository_id: i64::MAX,
        ..target.clone()
    };
    assert_stale(&mut tx, &wrong_arch, first).await;
    assert_stale(&mut tx, &wrong_repo, first).await;
    for wrong in [
        JobLease {
            lease_id: LeaseId::new(first.lease_id.get() + 1),
            ..first
        },
        JobLease {
            job: JobAttempt {
                attempt: Attempt::new(first.job.attempt.get() + 1),
                ..first.job
            },
            ..first
        },
    ] {
        assert_stale(&mut tx, target, wrong).await;
    }
    sqlx::query("UPDATE build_jobs SET lease_expires_at = clock_timestamp() WHERE id = $1")
        .bind(job.get())
        .execute(&mut *tx)
        .await?;
    assert_stale(&mut tx, target, first).await;
    tx.rollback().await?;

    let mut tx = fixture.begin().await?;
    assert_eq!(
        PgBuildJobs
            .cancel(&mut tx, &fixture.epoch, first.job, CancelMode::Discard)
            .await?,
        CancelOutcome::Requested {
            mode: CancelMode::Discard,
            changed: true,
        }
    );
    assert_stale(&mut tx, target, first).await;
    PgBuildJobs.release(&mut tx, first).await?;
    assert_stale(&mut tx, target, first).await;
    tx.rollback().await?;

    let mut tx = fixture.begin().await?;
    PgBuildJobs.release(&mut tx, first).await?;
    assert_stale(&mut tx, target, first).await;
    tx.commit().await?;

    let cancelled_name = "two".parse()?;
    let cancelled_manifest = artifact("inputs/fixed-cancelled");
    let request = fixture.dispatch(&cancelled_name, 1, &cancelled_manifest, None);
    let mut tx = fixture.begin().await?;
    let cancelled = ledger::create_with_stable_inputs(
        &mut tx,
        &fixture.epoch,
        request.job,
        request.producer_id,
        &cancelled_manifest,
    )
    .await?;
    assert_eq!(
        PgBuildJobs
            .cancel(
                &mut tx,
                &fixture.epoch,
                JobAttempt {
                    id: cancelled,
                    attempt: Attempt::new(0),
                },
                CancelMode::Discard,
            )
            .await?,
        CancelOutcome::Cancelled
    );
    assert_eq!(ledger::collect_actual_inputs(&mut tx, target).await?, 0);
    let cutoff = time::OffsetDateTime::now_utc() + time::Duration::minutes(1);
    assert_eq!(PgBuildJobs.purge_terminal(&mut tx, cutoff).await?, 1);
    assert_eq!(ledger::collect_actual_inputs(&mut tx, target).await?, 1);
    assert_eq!(ledger::actual_inputs(&mut tx, cancelled).await?, None);
    tx.commit().await?;

    let current = fixture.claim_job(job).await?;
    assert!(current.job.attempt.get() > first.job.attempt.get());
    let mut tx = fixture.begin().await?;
    assert_stale(&mut tx, target, first).await;
    assert_fixed_inputs(&mut tx, target, current, &manifest).await?;
    assert_eq!(ledger::collect_actual_inputs(&mut tx, target).await?, 0);
    PgBuildJobs
        .commit_result(&mut tx, current, &BuildOutcome::Unchanged, &[])
        .await?;
    assert_stale(&mut tx, target, current).await;
    PgBuildJobs.mark_imported(&mut tx, current.job).await?;
    assert_stale(&mut tx, target, current).await;
    assert_eq!(ledger::actual_inputs(&mut tx, job).await?, Some(manifest));
    tx.commit().await?;
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn a_legacy_snapshot_does_not_make_the_download_lease_strict() -> TestResult {
    let fixture = Fixture::start(2, OnLimit::Held, PolicyMode::Bounded).await?;
    let manifest = artifact("inputs/legacy");
    let name = "one".parse()?;
    let request = fixture.dispatch(&name, 0, &manifest, None);
    let mut tx = fixture.begin().await?;
    let job = PgBuildJobs
        .create_with_producer(&mut tx, &fixture.epoch, request.job, request.producer_id)
        .await?;
    ledger::record_actual_inputs(&mut tx, job, &manifest).await?;
    let unrepresentable = JobLease {
        job: JobAttempt {
            id: job,
            attempt: Attempt::new(u32::MAX),
        },
        lease_id: LeaseId::new(u64::MAX),
    };
    assert_eq!(
        ledger::inputs_for_worker_download(&mut tx, &fixture.target, unrepresentable).await?,
        None
    );
    assert!(matches!(
        ledger::inputs_for_lease(&mut tx, &fixture.target, unrepresentable).await,
        Err(SccError::InvalidInput)
    ));
    tx.rollback().await?;
    fixture.close().await;
    Ok(())
}
