use std::num::NonZeroU32;

use obsr_db::build::binaries::{BinaryFile, BinaryKind, BinaryOrigin};
use obsr_db::build::jobs::{ImportKey, ImportOwnership, PrivateImport, ResultFile};
use obsr_db::build::scc::lock_targets;
use obsr_db::events::EventConsumer;
use obsr_model::events::{Event, EventPayload, SccSlotOutcome, SccSlotSettledV1};
use sqlx::PgConnection;
use time::OffsetDateTime;
use tokio::time::{sleep, timeout};

use super::*;

const DEADLINE: Duration = Duration::from_secs(5);

async fn dispatch(
    fixture: &Fixture,
    member: &MultibuildName,
    run: RunVersion,
) -> TestResult<(JobId, RunVersion)> {
    let mut tx = fixture.begin().await?;
    let Dispatched::New(job, run) = ledger::dispatch(
        &mut tx,
        &fixture.epoch,
        guard(run, None),
        fixture.dispatch(member, 0, &artifact("inputs/actual"), None),
    )
    .await?
    else {
        panic!("expected a new bounded job");
    };
    tx.commit().await?;
    Ok((job, run))
}

async fn commit(
    fixture: &Fixture,
    lease: JobLease,
    outcome: &BuildOutcome,
    manifest: &[ResultFile],
) -> TestResult {
    let mut tx = fixture.begin().await?;
    PgBuildJobs
        .commit_result(&mut tx, lease, outcome, manifest)
        .await?;
    tx.commit().await?;
    Ok(())
}

async fn shard(fixture: &Fixture) -> TestResult<i64> {
    Ok(
        sqlx::query_scalar("SELECT repo_shard_id FROM projects WHERE id = $1")
            .bind(fixture.project)
            .fetch_one(fixture.pool())
            .await?,
    )
}

async fn assert_job(
    fixture: &Fixture,
    job: JobId,
    expected: (&str, Option<&str>, Option<&str>, Option<&str>),
) -> TestResult {
    let (state, result, reason, history): (String, Option<String>, Option<String>, Option<String>) =
        sqlx::query_as(
            "SELECT state, result, failure_reason,
                (SELECT h.code FROM build_job_history h WHERE h.job_id = j.id AND h.attempt = j.attempt)
             FROM build_jobs j WHERE id = $1",
        )
        .bind(job.get())
        .fetch_one(fixture.pool())
        .await?;
    assert_eq!(
        (
            state.as_str(),
            result.as_deref(),
            reason.as_deref(),
            history.as_deref()
        ),
        expected,
        "job {job:?}"
    );
    Ok(())
}

async fn event_count(fixture: &Fixture) -> TestResult<i64> {
    Ok(sqlx::query_scalar("SELECT count(*) FROM events")
        .fetch_one(fixture.pool())
        .await?)
}

async fn assert_no_publication(fixture: &Fixture, expected_events: i64) -> TestResult {
    let published: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM repo_stable_view)
             OR EXISTS (SELECT FROM binaries)
             OR EXISTS (SELECT FROM binary_full_entries)
             OR EXISTS (SELECT FROM prpa_full_state)
             OR EXISTS (SELECT FROM binary_provenance)
             OR EXISTS (SELECT FROM events WHERE kind IN ('build.finished', 'repo.finished'))",
    )
    .fetch_one(fixture.pool())
    .await?;
    assert!(!published, "private import touched the ordinary repository");
    assert_eq!(event_count(fixture).await?, expected_events);
    Ok(())
}

#[tokio::test]
async fn private_imports_are_atomic_and_do_not_publish_after_epoch_rollover() -> TestResult {
    let fixture = Fixture::start(2, OnLimit::Held, PolicyMode::Bounded).await?;
    let names = [
        "one:success".parse()?,
        "one:unchanged".parse()?,
        "one:failed".parse()?,
        "one:invalid".parse()?,
    ];
    let initial = fixture
        .runs("source:imports", &[component("ring", &names)])
        .await?[0];
    let mut run = initial;
    let manifest = [ResultFile {
        name: "result.rpm".into(),
        size: 42,
        sha256: "ab".repeat(32).parse()?,
        md5: fixture.meta.clone(),
    }];
    let cases = [
        (BuildOutcome::Succeeded, None),
        (BuildOutcome::Unchanged, None),
        (BuildOutcome::Failed, None),
        (
            BuildOutcome::Succeeded,
            Some("invalid private result manifest"),
        ),
    ];
    let mut leases = Vec::new();
    for (name, (outcome, _)) in names.iter().zip(&cases) {
        let (job, next) = dispatch(&fixture, name, run).await?;
        run = next;
        let lease = fixture.claim_job(job).await?;
        commit(&fixture, lease, outcome, &manifest).await?;
        leases.push(lease);
    }
    let shard = shard(&fixture).await?;
    let keys = {
        let mut conn = fixture.pool().acquire().await?;
        PgBuildJobs
            .discover_imports(&mut conn, shard, None, 4)
            .await?
    };
    assert_eq!(keys.len(), leases.len());
    let files = [BinaryFile {
        filename: manifest[0].name.parse()?,
        kind: BinaryKind::Other,
        sha256: manifest[0].sha256.clone(),
        size: manifest[0].size,
        mtime: OffsetDateTime::UNIX_EPOCH,
        origin: BinaryOrigin::Job {
            id: leases[0].job.id,
            attempt: leases[0].job.attempt,
        },
    }];
    let candidate = fixture.candidate(None, "manifests/private").await?;
    let events_before = event_count(&fixture).await?;

    let mut tx = fixture.begin().await?;
    assert!(matches!(
        PgBuildJobs
            .settle_private_import(&mut tx, &keys[0], leases[0], PrivateImport::Stale)
            .await,
        Err(SccError::InvalidInput)
    ));
    for (index, candidate, files) in [
        (0, None, &[][..]),
        (1, Some(candidate), &files[..]),
        (1, None, &files[..]),
        (2, Some(candidate), &[][..]),
    ] {
        assert!(matches!(
            PgBuildJobs
                .settle_private_import(
                    &mut tx,
                    &keys[index],
                    leases[index],
                    PrivateImport::Result {
                        expected: guard(run, None),
                        candidate,
                        files,
                    },
                )
                .await,
            Err(SccError::InvalidInput)
        ));
    }
    let result = PrivateImport::Result {
        expected: guard(run, None),
        candidate: Some(candidate),
        files: &files,
    };
    assert!(matches!(
        PgBuildJobs
            .settle_private_import(
                &mut tx,
                &keys[0],
                leases[0],
                PrivateImport::Result {
                    expected: guard(initial, None),
                    candidate: Some(candidate),
                    files: &files,
                },
            )
            .await,
        Err(SccError::Conflict)
    ));
    // Receipt validation runs after the slot and outbox writes. A rejected
    // receipt must roll back the settlement savepoint, not leave a wake-up.
    assert!(matches!(
        PgBuildJobs
            .settle_private_import(
                &mut tx,
                &keys[0],
                leases[0],
                PrivateImport::Result {
                    expected: guard(run, None),
                    candidate: Some(candidate),
                    files: &[],
                },
            )
            .await,
        Err(SccError::InvalidInput)
    ));
    let after_rejected_receipt: i64 = sqlx::query_scalar("SELECT count(*) FROM events")
        .fetch_one(&mut *tx)
        .await?;
    assert_eq!(after_rejected_receipt, events_before);
    assert!(matches!(
        PgBuildJobs
            .settle_private_import(&mut tx, &keys[0], leases[0], result)
            .await?,
        CompletionStatus::Accepted(_)
    ));
    assert_eq!(event_count(&fixture).await?, events_before);
    tx.rollback().await?;
    assert_job(
        &fixture,
        keys[0].job.id,
        ("finished", Some("succeeded"), None, None),
    )
    .await?;
    {
        let mut conn = fixture.pool().acquire().await?;
        let stored = ledger::read_run(&mut conn, &fixture.target, run.id)
            .await?
            .expect("bounded run");
        assert_eq!(stored.version, run);
        assert_eq!(stored.candidate_view, None);
        assert!(
            ledger::spent_slots(&mut conn, &fixture.target, run.generation)
                .await?
                .iter()
                .all(|slot| slot.outcome.is_none())
        );
    }
    assert_no_publication(&fixture, events_before).await?;

    // This is a committed worker lease, not an authorization from the new scheduler epoch.
    let bumped = sqlx::query("UPDATE leader_epochs SET epoch = epoch + 1 WHERE name = $1")
        .bind(ELECTION)
        .execute(fixture.pool())
        .await?;
    assert_eq!(bumped.rows_affected(), 1);
    let mut tx = fixture.begin().await?;
    assert!(matches!(
        ledger::advance(&mut tx, &fixture.epoch, &fixture.target, guard(run, None)).await,
        Err(SccError::Build(BuildError::Fenced))
    ));
    tx.rollback().await?;

    for (index, ((key, lease), (outcome, invalid_reason))) in
        keys.iter().zip(leases).zip(cases).enumerate()
    {
        let mut tx = fixture.begin().await?;
        let claimed = PgBuildJobs
            .claim_import(&mut tx, key)
            .await?
            .expect("claim committed result");
        assert_eq!(claimed.lease, lease);
        assert_eq!(claimed.import.outcome, outcome);
        assert_eq!(claimed.import.manifest, manifest);
        let ImportOwnership::Bounded {
            guard: expected,
            candidate: current,
        } = claimed.ownership
        else {
            panic!("expected bounded ownership");
        };
        assert_eq!(expected.run, run);
        assert_eq!(expected.stable, None);
        assert_eq!(current, (index != 0).then_some(candidate));
        let result = if let Some(reason) = invalid_reason {
            PrivateImport::Invalid { expected, reason }
        } else {
            PrivateImport::Result {
                expected,
                candidate: (outcome == BuildOutcome::Succeeded).then_some(candidate),
                files: if outcome == BuildOutcome::Succeeded {
                    &files
                } else {
                    &[]
                },
            }
        };
        let CompletionStatus::Accepted(next) = PgBuildJobs
            .settle_private_import(&mut tx, key, lease, result)
            .await?
        else {
            panic!("expected to settle {outcome:?}");
        };
        tx.commit().await?;
        assert_eq!(next.revision, run.revision + 1);
        run = next;

        let mut retry = fixture.begin().await?;
        assert_eq!(
            PgBuildJobs
                .settle_private_import(&mut retry, key, lease, result)
                .await?,
            CompletionStatus::Duplicate
        );
        retry.commit().await?;
        let expected_job = match result {
            PrivateImport::Invalid { reason, .. } => ("failed", None, Some(reason), Some("failed")),
            _ => ("done", Some(outcome.as_str()), None, Some(outcome.as_str())),
        };
        assert_job(&fixture, key.job.id, expected_job).await?;
    }

    let mut conn = fixture.pool().acquire().await?;
    assert!(
        PgBuildJobs
            .discover_imports(&mut conn, shard, None, 4)
            .await?
            .is_empty()
    );
    let stored = ledger::read_run(&mut conn, &fixture.target, run.id)
        .await?
        .expect("bounded run");
    assert_eq!(stored.version, run);
    assert_eq!(stored.candidate_view, Some(candidate));
    let slots = ledger::spent_slots(&mut conn, &fixture.target, run.generation).await?;
    let outcomes = [
        SccSlotOutcome::Succeeded,
        SccSlotOutcome::Succeeded,
        SccSlotOutcome::Failed,
        SccSlotOutcome::Failed,
    ];
    for (name, expected) in names.iter().zip(outcomes) {
        let slot = slots
            .iter()
            .find(|slot| slot.member == name.as_str())
            .expect("spent slot");
        assert_eq!(
            slot.outcome.as_deref(),
            Some(expected.as_str()),
            "member {name}"
        );
    }
    drop(conn);
    assert_no_publication(&fixture, events_before + i64::try_from(outcomes.len())?).await?;

    let consumer = EventConsumer::register(
        fixture.pool(),
        "bounded-imports",
        Some(&[SccSlotSettledV1::TYPE.to_owned()]),
    )
    .await?;
    let limit = NonZeroU32::new(10).expect("nonzero batch size");
    let batch = timeout(DEADLINE, async {
        loop {
            let batch = consumer.begin(limit).await?;
            if batch.events().len() >= keys.len() {
                break Ok::<_, sqlx::Error>(batch);
            }
            // Other test databases on the same server can hold back xmin.
            batch.rollback().await?;
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await??;
    let delivered = batch.events().to_vec();
    assert_eq!(delivered.len(), keys.len());
    for ((event, key), outcome) in delivered.iter().zip(keys).zip(outcomes) {
        assert_eq!(
            Event::decode(
                &event.kind,
                u16::try_from(event.version)?,
                event.payload.clone()
            )?,
            Event::SccSlotSettledV1(SccSlotSettledV1::new(
                fixture.target.repository_id,
                fixture.target.arch.clone(),
                run.generation,
                key.job.id,
                key.job.attempt,
                outcome,
            )),
        );
    }
    batch.rollback().await?;
    let replay = consumer.begin(limit).await?;
    assert_eq!(replay.events(), delivered);
    replay.commit().await?;
    let acknowledged = consumer.begin(limit).await?;
    assert!(acknowledged.events().is_empty());
    acknowledged.commit().await?;
    fixture.close().await;
    Ok(())
}

async fn late_audit_count(fixture: &Fixture, lease: JobLease) -> TestResult<i64> {
    Ok(sqlx::query_scalar(
        "SELECT count(*) FROM scc_late_completion WHERE job_id = $1 AND attempt = $2 AND lease_id = $3",
    )
    .bind(lease.job.id.get())
    .bind(i32::try_from(lease.job.attempt.get())?)
    .bind(i64::try_from(lease.lease_id.get())?)
    .fetch_one(fixture.pool())
    .await?)
}

#[tokio::test]
async fn only_the_exact_committed_attempt_can_retire_a_stale_import() -> TestResult {
    let fixture = Fixture::start(2, OnLimit::Held, PolicyMode::Bounded).await?;
    let names = ["one".parse()?];
    let ring = [component("ring", &names)];
    let run = fixture.runs("source:before", &ring).await?[0];
    let (job, run) = dispatch(&fixture, &names[0], run).await?;
    let previous = fixture.claim_job(job).await?;
    let mut tx = fixture.begin().await?;
    PgBuildJobs.release(&mut tx, previous).await?;
    tx.commit().await?;
    let old_lease = fixture.claim_job(job).await?;
    let mut tx = fixture.begin().await?;
    let lease = PgBuildJobs
        .hand_over(
            &mut tx,
            old_lease,
            "replacement-session",
            Duration::from_secs(30),
        )
        .await?
        .lease;
    tx.commit().await?;
    commit(&fixture, lease, &BuildOutcome::Unchanged, &[]).await?;
    let shard = shard(&fixture).await?;
    let key = ImportKey {
        job: lease.job,
        target: fixture.target.clone(),
        shard,
    };
    let metadata = PrivateImport::Result {
        expected: guard(run, None),
        candidate: Some(fixture.candidate(None, "manifests/late-unchanged").await?),
        files: &[],
    };

    let mut tx = fixture.begin().await?;
    let Started::New(_, replacement) = ledger::start(
        &mut tx,
        &fixture.epoch,
        &fixture.target,
        Start {
            events: &["source:replaced"],
            policy_revision: fixture.revision,
            stable: None,
            replaces: &[run],
            components: &ring,
        },
    )
    .await?
    else {
        panic!("expected a superseding generation");
    };
    tx.commit().await?;
    let events_before = event_count(&fixture).await?;

    let mut tx = fixture.begin().await?;
    for (wrong, wrong_lease) in [
        (
            ImportKey {
                job: previous.job,
                ..key.clone()
            },
            previous,
        ),
        (
            ImportKey {
                shard: shard + 1,
                ..key.clone()
            },
            lease,
        ),
        (
            ImportKey {
                target: Target {
                    repository_id: fixture.target.repository_id + 1,
                    arch: fixture.target.arch.clone(),
                },
                ..key.clone()
            },
            lease,
        ),
    ] {
        assert!(PgBuildJobs.claim_import(&mut tx, &wrong).await?.is_none());
        assert_eq!(
            PgBuildJobs
                .settle_private_import(&mut tx, &wrong, wrong_lease, metadata)
                .await?,
            CompletionStatus::Stale
        );
    }
    assert_eq!(
        PgBuildJobs
            .settle_private_import(&mut tx, &key, old_lease, metadata)
            .await?,
        CompletionStatus::Stale
    );
    tx.commit().await?;
    assert_job(&fixture, job, ("finished", Some("unchanged"), None, None)).await?;
    assert_eq!(
        late_audit_count(&fixture, lease).await?,
        0,
        "misrouted claims must not audit the committed lease"
    );

    let mut tx = fixture.begin().await?;
    let claimed = PgBuildJobs
        .claim_import(&mut tx, &key)
        .await?
        .expect("claim stale result");
    assert_eq!(claimed.lease, lease);
    assert!(matches!(
        claimed.ownership,
        ImportOwnership::Stale { generation } if generation == run.generation
    ));
    for _ in 0..2 {
        assert_eq!(
            PgBuildJobs
                .settle_private_import(&mut tx, &key, lease, metadata)
                .await?,
            CompletionStatus::Stale
        );
    }
    assert!(PgBuildJobs.claim_import(&mut tx, &key).await?.is_none());
    let slots = ledger::spent_slots(&mut tx, &fixture.target, run.generation).await?;
    assert_eq!(slots[0].outcome, None);
    let stored = ledger::read_run(&mut tx, &fixture.target, replacement[0].id)
        .await?
        .expect("replacement run");
    assert_eq!(stored.version, replacement[0]);
    assert_eq!(stored.candidate_view, None);
    tx.commit().await?;
    assert_job(&fixture, job, ("cancelled", None, None, None)).await?;
    assert_eq!(late_audit_count(&fixture, lease).await?, 1);
    assert_no_publication(&fixture, events_before).await?;
    fixture.close().await;
    Ok(())
}

async fn pid(connection: &mut PgConnection) -> TestResult<i32> {
    Ok(sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(connection)
        .await?)
}

#[tokio::test]
async fn discovery_does_not_lock_and_a_waiting_claim_rechecks_the_finished_row() -> TestResult {
    let fixture = Fixture::start(2, OnLimit::Held, PolicyMode::Bounded).await?;
    let names = ["one".parse()?, "two".parse()?];
    let run = fixture
        .runs("source:lock", &[component("ring", &names[..1])])
        .await?[0];
    let (job, run) = dispatch(&fixture, &names[0], run).await?;
    let lease = fixture.finish_job(job).await?;
    let candidate = fixture.candidate(None, "manifests/locked").await?;
    let shard = shard(&fixture).await?;
    let events_before = event_count(&fixture).await?;

    let mut tx = fixture.begin().await?;
    let ordinary = PgBuildJobs
        .create_with_producer(
            &mut tx,
            &fixture.epoch,
            fixture
                .dispatch(&names[1], 1, &artifact("inputs/ordinary"), None)
                .job,
            fixture.producers[1],
        )
        .await?;
    tx.commit().await?;
    let ordinary_lease = fixture.claim_job(ordinary).await?;
    commit(&fixture, ordinary_lease, &BuildOutcome::Succeeded, &[]).await?;
    let mut scheduler = fixture.begin().await?;
    lock_targets(
        &mut scheduler,
        &fixture.epoch,
        std::slice::from_ref(&fixture.target),
    )
    .await?;
    sqlx::query("SELECT id FROM build_jobs WHERE id = $1 FOR UPDATE")
        .bind(job.get())
        .fetch_one(&mut *scheduler)
        .await?;
    let scheduler_pid = pid(&mut scheduler).await?;

    let (key, ordinary_key) = timeout(DEADLINE, async {
        let mut reader = fixture.pool().begin_with("BEGIN READ ONLY").await?;
        let [key]: [_; 1] = PgBuildJobs
            .discover_imports(&mut reader, shard, None, 1)
            .await?
            .try_into()
            .expect("the row lock must not hide the first key");
        assert_eq!(key.job, lease.job);
        assert_eq!(key.target, fixture.target);
        assert_eq!(key.shard, shard);
        let [ordinary_key]: [_; 1] = PgBuildJobs
            .discover_imports(&mut reader, shard, Some(job), 1)
            .await?
            .try_into()
            .expect("next page has the ordinary import");
        assert_eq!(ordinary_key.job, ordinary_lease.job);
        assert!(
            PgBuildJobs
                .discover_imports(&mut reader, shard + 1, None, 2)
                .await?
                .is_empty()
        );
        reader.commit().await?;
        Ok::<_, Box<dyn Error>>((key, ordinary_key))
    })
    .await
    .expect("discovery must not wait for the scheduler")?;

    let mut waiting = fixture.begin().await?;
    let waiting_pid = pid(&mut waiting).await?;
    let result = PrivateImport::Result {
        expected: guard(run, None),
        candidate: Some(candidate),
        files: &[],
    };
    let (competing, ()) = timeout(DEADLINE, async {
        tokio::try_join!(
            async {
                let competing = PgBuildJobs.claim_import(&mut waiting, &key).await?;
                assert_eq!(
                    PgBuildJobs
                        .settle_private_import(&mut waiting, &key, lease, result)
                        .await?,
                    CompletionStatus::Duplicate
                );
                waiting.commit().await?;
                Ok::<_, Box<dyn Error>>(competing)
            },
            async {
                // Both locks are held; the blocked lock type proves the claimant took neither
                // the job lock nor a conflicting row lock ahead of the target writer lock.
                loop {
                    let blocked_on: Option<String> = sqlx::query_scalar(
                        "SELECT locktype FROM pg_locks
                         WHERE pid = $2 AND NOT granted AND $1 = ANY(pg_blocking_pids($2))",
                    )
                    .bind(scheduler_pid)
                    .bind(waiting_pid)
                    .fetch_optional(fixture.pool())
                    .await?;
                    if let Some(lock_type) = blocked_on {
                        assert_eq!(
                            lock_type, "advisory",
                            "claim must acquire the writer lock first"
                        );
                        break;
                    }
                    tokio::task::yield_now().await;
                }
                let claimed = PgBuildJobs
                    .claim_import(&mut scheduler, &key)
                    .await?
                    .expect("reentrant claim by the writer");
                assert_eq!(claimed.lease, lease);
                assert!(matches!(
                    PgBuildJobs
                        .settle_private_import(&mut scheduler, &key, lease, result)
                        .await?,
                    CompletionStatus::Accepted(_)
                ));
                scheduler.commit().await?;
                Ok(())
            },
        )
    })
    .await
    .expect("competing claim must wait for the writer and resume after settlement")?;
    assert!(
        competing.is_none(),
        "the waiting importer must not claim a settled row"
    );

    let mut tx = fixture.begin().await?;
    let claimed = PgBuildJobs
        .claim_import(&mut tx, &ordinary_key)
        .await?
        .expect("ordinary claim");
    assert_eq!(claimed.lease, ordinary_lease);
    assert!(matches!(claimed.ownership, ImportOwnership::Ordinary));
    assert_eq!(
        PgBuildJobs
            .settle_private_import(&mut tx, &ordinary_key, ordinary_lease, result)
            .await?,
        CompletionStatus::Untracked
    );
    tx.commit().await?;
    assert_no_publication(&fixture, events_before + 1).await?;
    fixture.close().await;
    Ok(())
}
