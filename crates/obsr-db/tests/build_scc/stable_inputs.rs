use std::num::NonZeroU32;

use obsr_db::build::{
    jobs::{ImportOwnership, JobAttempt},
    scc::{
        ledger::{EffectiveInputOutcome, EffectiveInputs},
        roots::{self, RootKind},
    },
};
use time::OffsetDateTime;
use tokio::time::timeout;

use super::*;

async fn finish(
    fixture: &Fixture,
    member: &MultibuildName,
    actual: &ArtifactRef,
    fixed: bool,
    outcome: BuildOutcome,
) -> TestResult<JobAttempt> {
    let request = fixture.dispatch(member, 0, actual, None);
    let mut tx = fixture.begin().await?;
    let id = if fixed {
        ledger::create_with_stable_inputs(
            &mut tx,
            &fixture.epoch,
            request.job,
            request.producer_id,
            actual,
        )
        .await?
    } else {
        let id = PgBuildJobs
            .create_with_producer(&mut tx, &fixture.epoch, request.job, request.producer_id)
            .await?;
        // Legacy accounting could record an actual input without fixing the
        // worker's read path to that input.
        ledger::record_actual_inputs(&mut tx, id, actual).await?;
        id
    };
    tx.commit().await?;

    let lease = fixture.claim_job(id).await?;
    let mut tx = fixture.begin().await?;
    PgBuildJobs
        .commit_result(&mut tx, lease, &outcome, &[])
        .await?;
    tx.commit().await?;
    Ok(lease.job)
}

async fn import(fixture: &Fixture, job: JobAttempt) -> TestResult {
    let mut tx = fixture.begin().await?;
    PgBuildJobs
        .mark_imported_with_files(&mut tx, job, &[])
        .await?;
    tx.commit().await?;
    Ok(())
}

async fn lookup(fixture: &Fixture, member: &MultibuildName) -> TestResult<Option<EffectiveInputs>> {
    let mut tx = fixture.begin().await?;
    let found = ledger::latest_effective_inputs(&mut tx, &fixture.target, member).await?;
    tx.commit().await?;
    Ok(found)
}

async fn wait_for_blocker(tx: &mut PgTransaction<'_>, blocker: i32, blocked: i32) -> TestResult {
    timeout(Duration::from_secs(5), async {
        while !sqlx::query_scalar::<_, bool>("SELECT $1 = ANY(pg_blocking_pids($2))")
            .bind(blocker)
            .bind(blocked)
            .fetch_one(&mut **tx)
            .await?
        {
            tokio::task::yield_now().await;
        }
        Ok::<_, sqlx::Error>(())
    })
    .await??;
    Ok(())
}

async fn pid(tx: &mut PgTransaction<'_>) -> TestResult<i32> {
    Ok(sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut **tx)
        .await?)
}

#[tokio::test]
async fn only_effective_imports_replace_the_baseline_of_the_exact_flavor() -> TestResult {
    let fixture = Fixture::start(1, OnLimit::Held, PolicyMode::Observe).await?;
    let debug = "one:debug".parse()?;
    let release = "one:release".parse()?;
    let first = artifact("inputs/first");
    let success = finish(&fixture, &debug, &first, true, BuildOutcome::Succeeded).await?;
    assert_eq!(lookup(&fixture, &debug).await?, None);
    import(&fixture, success).await?;
    let initial = lookup(&fixture, &debug).await?.expect("imported success");
    assert_eq!(initial.job, success);
    assert_eq!(initial.outcome, EffectiveInputOutcome::Succeeded);
    assert_eq!(initial.actual.as_ref(), Some(&first));

    let unrelated = artifact("inputs/release");
    let other = finish(
        &fixture,
        &release,
        &unrelated,
        true,
        BuildOutcome::Succeeded,
    )
    .await?;
    import(&fixture, other).await?;
    let failed = finish(&fixture, &debug, &first, true, BuildOutcome::Failed).await?;
    import(&fixture, failed).await?;
    assert_eq!(lookup(&fixture, &debug).await?, Some(initial));

    let next = artifact("inputs/unchanged");
    let unchanged = finish(&fixture, &debug, &next, true, BuildOutcome::Unchanged).await?;
    import(&fixture, unchanged).await?;
    let effective = lookup(&fixture, &debug).await?.expect("imported unchanged");
    assert_eq!(effective.job, unchanged);
    assert_eq!(effective.outcome, EffectiveInputOutcome::Unchanged);
    assert_eq!(effective.actual, Some(next));

    let legacy = artifact("inputs/legacy");
    let legacy_success = finish(&fixture, &debug, &legacy, false, BuildOutcome::Succeeded).await?;
    import(&fixture, legacy_success).await?;
    let effective = lookup(&fixture, &debug)
        .await?
        .expect("imported legacy success");
    assert_eq!(effective.job, legacy_success);
    assert_eq!(effective.outcome, EffectiveInputOutcome::Succeeded);
    assert_eq!(effective.actual, None);
    let effective = lookup(&fixture, &release).await?.expect("other flavor");
    assert_eq!(effective.job, other);
    assert_eq!(effective.actual, Some(unrelated));
    assert_eq!(lookup(&fixture, &"one".parse()?).await?, None);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn a_private_unchanged_import_does_not_replace_the_ordinary_baseline() -> TestResult {
    let fixture = Fixture::start(2, OnLimit::Held, PolicyMode::Bounded).await?;
    let members = ["one".parse()?];
    let member = &members[0];
    let ordinary = artifact("inputs/ordinary");
    let first = finish(&fixture, member, &ordinary, true, BuildOutcome::Succeeded).await?;
    import(&fixture, first).await?;
    let before = lookup(&fixture, member).await?.expect("ordinary baseline");

    let run = fixture
        .runs("stable-inputs", &[component("ring", &members)])
        .await?[0];
    let private = artifact("inputs/private");
    let mut tx = fixture.begin().await?;
    let Dispatched::New(job, _) = ledger::dispatch(
        &mut tx,
        &fixture.epoch,
        guard(run, None),
        fixture.dispatch(member, 0, &private, None),
    )
    .await?
    else {
        panic!("expected a private job");
    };
    tx.commit().await?;
    let lease = fixture.claim_job(job).await?;
    let mut tx = fixture.begin().await?;
    PgBuildJobs
        .commit_result(&mut tx, lease, &BuildOutcome::Unchanged, &[])
        .await?;
    tx.commit().await?;

    let shard = sqlx::query_scalar("SELECT repo_shard_id FROM projects WHERE id = $1")
        .bind(fixture.project)
        .fetch_one(fixture.pool())
        .await?;
    let mut tx = fixture.begin().await?;
    let keys = PgBuildJobs
        .discover_imports(&mut tx, shard, None, 1)
        .await?;
    let [key] = keys.as_slice() else {
        panic!("expected one private import");
    };
    let claimed = PgBuildJobs
        .claim_import(&mut tx, key)
        .await?
        .expect("claim the private import");
    let ImportOwnership::Bounded {
        guard: expected, ..
    } = claimed.ownership
    else {
        panic!("expected bounded import ownership");
    };
    let status = PgBuildJobs
        .settle_private_import(
            &mut tx,
            key,
            lease,
            PrivateImport::Result {
                expected,
                candidate: None,
                files: &[],
            },
        )
        .await?;
    assert!(matches!(status, CompletionStatus::Accepted(_)));
    tx.commit().await?;
    assert_eq!(lookup(&fixture, member).await?, Some(before));
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn imports_order_by_finish_time_then_job_not_by_import_order() -> TestResult {
    let fixture = Fixture::start(1, OnLimit::Held, PolicyMode::Observe).await?;
    let member = "one".parse()?;
    let first_actual = artifact("inputs/first");
    let older_actual = artifact("inputs/older");
    let winner_actual = artifact("inputs/winner");
    let first = finish(
        &fixture,
        &member,
        &first_actual,
        true,
        BuildOutcome::Succeeded,
    )
    .await?;
    let older = finish(
        &fixture,
        &member,
        &older_actual,
        true,
        BuildOutcome::Succeeded,
    )
    .await?;
    let winner = finish(
        &fixture,
        &member,
        &winner_actual,
        true,
        BuildOutcome::Unchanged,
    )
    .await?;
    let newer_at = OffsetDateTime::from_unix_timestamp(1_800_000_000)?;
    let older_at = newer_at - time::Duration::seconds(1);
    for (job, timestamp) in [(first, newer_at), (older, older_at), (winner, newer_at)] {
        sqlx::query("UPDATE build_jobs SET finished_at = $2 WHERE id = $1")
            .bind(job.id.get())
            .bind(timestamp)
            .execute(fixture.pool())
            .await?;
    }

    import(&fixture, first).await?;
    import(&fixture, older).await?;
    assert_eq!(
        lookup(&fixture, &member).await?.expect("first import").job,
        first
    );
    import(&fixture, winner).await?;
    let effective = lookup(&fixture, &member).await?.expect("tie winner");
    assert_eq!(effective.job, winner);
    assert_eq!(effective.finished_at, newer_at);
    assert_eq!(effective.actual, Some(winner_actual));
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn a_reader_can_pin_the_baseline_before_replacement_and_collection() -> TestResult {
    let fixture = Fixture::start(1, OnLimit::Held, PolicyMode::Observe).await?;
    let member = "one".parse()?;
    let actual = artifact("inputs/original");
    let first = finish(&fixture, &member, &actual, true, BuildOutcome::Succeeded).await?;
    import(&fixture, first).await?;
    let replacement = finish(
        &fixture,
        &member,
        &artifact("inputs/replacement"),
        true,
        BuildOutcome::Unchanged,
    )
    .await?;
    let mut cleanup = fixture.begin().await?;
    assert_eq!(
        PgBuildJobs
            .purge_terminal(
                &mut cleanup,
                OffsetDateTime::now_utc() + time::Duration::days(1),
            )
            .await?,
        1
    );
    assert_eq!(
        ledger::collect_actual_inputs(&mut cleanup, &fixture.target).await?,
        0
    );
    cleanup.commit().await?;

    let mut reader = fixture.begin().await?;
    let baseline = ledger::latest_effective_inputs(&mut reader, &fixture.target, &member)
        .await?
        .expect("baseline survives purging the original job");
    assert_eq!(baseline.job, first);
    let read_ref = baseline
        .actual
        .as_ref()
        .expect("original snapshot is retained");
    assert_eq!(read_ref, &actual);
    let mut writer = fixture.begin().await?;
    let reader_pid = pid(&mut reader).await?;
    let writer_pid = pid(&mut writer).await?;
    let (pin, imported) = tokio::join!(
        async {
            wait_for_blocker(&mut reader, reader_pid, writer_pid).await?;
            let pin = roots::pin_reader(&mut reader, read_ref).await?;
            reader.commit().await?;
            Ok::<_, Box<dyn std::error::Error>>(pin)
        },
        PgBuildJobs.mark_imported(&mut writer, replacement),
    );
    let pin = pin?;
    imported?;
    writer.commit().await?;

    let mut cleanup = fixture.begin().await?;
    assert_eq!(
        ledger::collect_actual_inputs(&mut cleanup, &fixture.target).await?,
        1
    );
    assert_eq!(ledger::actual_inputs(&mut cleanup, first.id).await?, None);
    cleanup.commit().await?;
    {
        let mut scan = roots::begin_scan(fixture.pool()).await?.expect("root scan");
        loop {
            let page = scan.next_page(NonZeroU32::MIN).await?;
            assert!(
                !page.is_empty(),
                "the reader pin must root the original snapshot"
            );
            if page
                .iter()
                .any(|root| root.kind == RootKind::Reader && root.artifact == actual)
            {
                break;
            }
        }
    }
    assert!(roots::release_reader(fixture.pool(), pin).await?);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn architecture_removal_discards_the_baseline_and_does_not_break_settlement() -> TestResult {
    let fixture = Fixture::start(1, OnLimit::Held, PolicyMode::Observe).await?;
    let member = "one".parse()?;
    let actual = artifact("inputs/removed-target");
    let first = finish(&fixture, &member, &actual, true, BuildOutcome::Succeeded).await?;
    import(&fixture, first).await?;
    let later = finish(&fixture, &member, &actual, true, BuildOutcome::Unchanged).await?;

    let mut remove = fixture.begin().await?;
    sqlx::query("DELETE FROM repository_architectures WHERE repository_id = $1 AND arch = $2")
        .bind(fixture.target.repository_id)
        .bind(fixture.target.arch.as_str())
        .execute(&mut *remove)
        .await?;
    let mut writer = fixture.begin().await?;
    let remover_pid = pid(&mut remove).await?;
    let writer_pid = pid(&mut writer).await?;
    let (removed, imported) = tokio::join!(
        async {
            wait_for_blocker(&mut remove, remover_pid, writer_pid).await?;
            remove.commit().await?;
            Ok::<_, Box<dyn std::error::Error>>(())
        },
        PgBuildJobs.mark_imported(&mut writer, later),
    );
    removed?;
    imported?;
    writer.commit().await?;
    assert_eq!(lookup(&fixture, &member).await?, None);
    let state: String = sqlx::query_scalar("SELECT state FROM build_jobs WHERE id = $1")
        .bind(later.id.get())
        .fetch_one(fixture.pool())
        .await?;
    assert_eq!(state, "done");
    fixture.close().await;
    Ok(())
}
