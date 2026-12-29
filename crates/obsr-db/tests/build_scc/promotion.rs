use obsr_db::build::binaries::{
    BinaryFile, BinaryKind, BinaryOrigin, BinaryRepository, PgBinaries,
};
use obsr_db::build::jobs::{JobAttempt, ResultFile};
use obsr_db::build::provenance::{BinaryEvidence, PgBinaryProvenance, ProvenanceMatch};
use obsr_db::build::scc::{lock_targets, promotion::PromotionInstall};
use obsr_db::events::NewEvent;
use obsr_db::sign::{PgSignTaskQueue, SignOutcome, SignedFile, SignedFormat, SignedOutputs};
use obsr_model::types::Attempt;
use sqlx::PgConnection;
use time::OffsetDateTime;

use super::*;

const PACKAGE: &str = "one-1-1-any.pkg.tar.zst";
const SIGNATURE: &str = "one-1-1-any.pkg.tar.zst.sig";
type Finished = (ImportKey, JobLease, RunVersion);

async fn finish(
    fixture: &Fixture,
    run: RunVersion,
    member: &MultibuildName,
    input_view: Option<ViewRevision>,
    outcome: BuildOutcome,
    manifest: &[ResultFile],
    sign: bool,
) -> TestResult<Finished> {
    let mut tx = fixture.begin().await?;
    let input = artifact("inputs/promotion");
    let mut dispatch = fixture.dispatch(member, 0, &input, input_view);
    dispatch.job.sign = sign;
    let Dispatched::New(job, run) =
        ledger::dispatch(&mut tx, &fixture.epoch, guard(run, None), dispatch).await?
    else {
        panic!("promotion fixture must dispatch a new wave");
    };
    tx.commit().await?;

    let lease = fixture.claim_job(job).await?;
    let mut tx = fixture.begin().await?;
    PgBuildJobs
        .commit_result(&mut tx, lease, &outcome, manifest)
        .await?;
    let shard = sqlx::query_scalar("SELECT repo_shard_id FROM build_jobs WHERE id = $1")
        .bind(job.get())
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    let key = ImportKey {
        job: lease.job,
        target: fixture.target.clone(),
        shard,
    };
    Ok((key, lease, run))
}

async fn settle(
    fixture: &Fixture,
    (key, lease, run): &Finished,
    candidate: Option<ViewRevision>,
    files: &[BinaryFile],
) -> TestResult<RunVersion> {
    let mut tx = fixture.begin().await?;
    let status = PgBuildJobs
        .settle_private_import(
            &mut tx,
            key,
            *lease,
            PrivateImport::Result {
                expected: guard(*run, None),
                candidate,
                files,
            },
        )
        .await?;
    let CompletionStatus::Accepted(run) = status else {
        panic!("expected private settlement, got {status:?}");
    };
    tx.commit().await?;
    Ok(run)
}

fn file(job: JobAttempt, name: &str, byte: &str) -> TestResult<BinaryFile> {
    Ok(BinaryFile {
        filename: name.parse()?,
        kind: BinaryKind::Other,
        sha256: byte.repeat(32).parse()?,
        size: 42,
        mtime: OffsetDateTime::UNIX_EPOCH,
        origin: BinaryOrigin::Job {
            id: job.id,
            attempt: job.attempt,
        },
    })
}

async fn signed(
    fixture: &Fixture,
    run: RunVersion,
    member: &MultibuildName,
) -> TestResult<(Finished, [BinaryFile; 3])> {
    let result = |name: &str, byte: &str| -> TestResult<ResultFile> {
        Ok(ResultFile {
            name: name.into(),
            size: 42,
            sha256: byte.repeat(32).parse()?,
            md5: fixture.meta.clone(),
        })
    };
    let worker = result(PACKAGE, "ab")?;
    let manifest = [
        worker.clone(),
        result("report.txt", "cd")?,
        result("logfile", "ef")?,
    ];
    let finished = finish(
        fixture,
        run,
        member,
        None,
        BuildOutcome::Succeeded,
        &manifest,
        true,
    )
    .await?;
    let job = finished.1.job;
    let files = [
        file(job, PACKAGE, "ab")?,
        file(job, SIGNATURE, "ef")?,
        file(job, "report.txt", "cd")?,
    ];
    let signer = PgSignTaskQueue::new(fixture.db.db());
    let [winner]: [_; 1] = signer
        .claim(&finished.0.shard, 1, Duration::from_secs(30), "scc-signer")
        .await?
        .try_into()
        .expect("one Arch signing task");
    let outputs = SignedOutputs {
        version: 1,
        format: SignedFormat::Arch,
        sign_attempt: winner.attempt.number(),
        files: vec![SignedFile {
            source_name: worker.name,
            source_sha256: worker.sha256,
            name: SIGNATURE.into(),
            size: files[1].size,
            sha256: files[1].sha256.clone(),
        }],
    };
    signer
        .complete(
            &winner,
            SignOutcome::SucceededWithOutputs {
                key_fingerprint: "0123456789abcdef0123456789abcdef01234567",
                outputs: &outputs,
            },
        )
        .await?;
    Ok((finished, files))
}

async fn install(
    fixture: &Fixture,
    tx: &mut PgTransaction<'_>,
    member: &MultibuildName,
    files: &[BinaryFile],
) -> TestResult<Vec<i64>> {
    lock_targets(tx, &fixture.epoch, std::slice::from_ref(&fixture.target)).await?;
    PgBinaries
        .replace_package_results(tx, &fixture.target, &member.as_str().parse()?, files, None)
        .await?;
    Ok(sqlx::query_scalar(
        "SELECT id FROM binaries WHERE repository_id = $1 AND arch = $2 AND package_name = $3
         ORDER BY filename",
    )
    .bind(fixture.target.repository_id)
    .bind(fixture.target.arch.as_str())
    .bind(member.as_str())
    .fetch_all(&mut **tx)
    .await?)
}

async fn verify(
    connection: &mut PgConnection,
    fixture: &Fixture,
    install: PromotionInstall<'_>,
    ids: &[i64],
    files: &[BinaryFile],
) -> TestResult<Vec<ProvenanceMatch>> {
    assert_eq!(ids.len(), files.len());
    let evidence: Vec<_> = ids
        .iter()
        .zip(files)
        .map(|(&id, file)| BinaryEvidence {
            binary_id: id,
            target: &fixture.target,
            producer: install.member,
            sha256: &file.sha256,
            size: file.size,
            job: Some(install.job),
        })
        .collect();
    Ok(PgBinaryProvenance.verify(connection, &evidence).await?)
}

async fn seed_proof(tx: &mut PgTransaction<'_>, id: i64, owner: i64) -> TestResult {
    sqlx::query(
        "INSERT INTO binary_provenance
            (binary_id, repository_id, arch, producer, package_id, job_id, job_attempt, sha256, size)
         SELECT id, repository_id, arch, package_name, $2, job_id, job_attempt, sha256, size
         FROM binaries WHERE id = $1",
    )
    .bind(id)
    .bind(owner)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn stable(
    connection: &mut PgConnection,
    target: &Target,
) -> TestResult<Option<ViewRevision>> {
    Ok(sqlx::query_scalar(
        "SELECT revision FROM repo_stable_view WHERE repository_id = $1 AND arch = $2",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .fetch_optional(connection)
    .await?
    .map(ViewRevision))
}

#[tokio::test]
async fn signed_receipt_survives_unchanged_wave_source_recreation_and_exact_rebase() -> TestResult {
    let fixture = Fixture::start(2, OnLimit::Held, PolicyMode::Bounded).await?;
    let members = ["one:flavor".parse()?];
    let member = &members[0];
    let ring = component("ring", &members);
    let run = fixture.runs("source:signed", &[ring]).await?[0];
    let (finished, files) = signed(&fixture, run, member).await?;
    let candidate = fixture.candidate(None, "manifests/signed").await?;

    assert!(matches!(
        settle(&fixture, &finished, Some(candidate), &files[..1]).await,
        Err(err) if matches!(err.downcast_ref::<SccError>(), Some(SccError::InvalidInput))
    ));
    let run = settle(&fixture, &finished, Some(candidate), &files).await?;
    let mut tx = fixture.begin().await?;
    let run = ledger::advance(&mut tx, &fixture.epoch, &fixture.target, guard(run, None)).await?;
    tx.commit().await?;
    let unchanged = finish(
        &fixture,
        run,
        member,
        Some(candidate),
        BuildOutcome::Unchanged,
        &[],
        false,
    )
    .await?;
    let mut tx = fixture.begin().await?;
    let metadata = artifact("manifests/unchanged-meta-and-log");
    let current = views::create_view(
        &mut tx,
        &fixture.target,
        ViewKind::Candidate,
        None,
        &metadata,
    )
    .await?;
    let result = PrivateImport::Result {
        expected: guard(unchanged.2, None),
        candidate: Some(current),
        files: &[],
    };
    let CompletionStatus::Accepted(run) = PgBuildJobs
        .settle_private_import(&mut tx, &unchanged.0, unchanged.1, result)
        .await?
    else {
        panic!("expected a metadata-only settlement");
    };
    tx.commit().await?;

    let mut tx = fixture.begin().await?;
    assert_eq!(
        PgBuildJobs
            .settle_private_import(&mut tx, &unchanged.0, unchanged.1, result)
            .await?,
        CompletionStatus::Duplicate
    );
    let stored = ledger::read_run(&mut tx, &fixture.target, run.id)
        .await?
        .expect("bounded run");
    assert_eq!(stored.version, run);
    assert_eq!(stored.candidate_view, Some(current));
    assert_eq!(
        views::read_view(&mut tx, &fixture.target, current).await?,
        Some(metadata)
    );
    let history: Vec<String> =
        sqlx::query_scalar("SELECT code FROM build_job_history WHERE job_id = $1")
            .bind(unchanged.1.job.id.get())
            .fetch_all(&mut *tx)
            .await?;
    assert_eq!(history, ["unchanged"]);
    tx.commit().await?;
    let job = finished.1.job;

    let mut tx = fixture.begin().await?;
    lock_targets(
        &mut tx,
        &fixture.epoch,
        std::slice::from_ref(&fixture.target),
    )
    .await?;
    sqlx::query("DELETE FROM build_jobs WHERE id = ANY($1)")
        .bind(&[job.id.get(), unchanged.1.job.id.get()][..])
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM packages WHERE id = $1")
        .bind(fixture.producers[0])
        .execute(&mut *tx)
        .await?;
    let replacement: i64 = sqlx::query_scalar(
        "INSERT INTO packages (project_id, name) VALUES ($1, 'one') RETURNING id",
    )
    .bind(fixture.project)
    .fetch_one(&mut *tx)
    .await?;
    assert_ne!(replacement, fixture.producers[0]);
    let base = views::create_view(
        &mut tx,
        &fixture.target,
        ViewKind::Ordinary,
        None,
        &artifact("manifests/winner"),
    )
    .await?;
    views::publish_ordinary(&mut tx, &fixture.epoch, &fixture.target, None, base).await?;
    tx.commit().await?;

    let request = PromotionInstall { member, job };
    let mut tx = fixture.begin().await?;
    assert!(matches!(
        ledger::promote(
            &mut tx,
            &fixture.epoch,
            &fixture.target,
            guard(run, None),
            current,
            &[request],
            None,
        )
        .await,
        Err(SccError::Conflict)
    ));
    tx.rollback().await?;
    let merged = fixture
        .candidate(Some(base), "manifests/rebased-signed")
        .await?;
    let mut tx = fixture.begin().await?;
    let rebased = ledger::reconcile(
        &mut tx,
        &fixture.epoch,
        &fixture.target,
        Some(base),
        &[run],
        &[Component {
            candidate: Some(merged),
            ..ring
        }],
    )
    .await?[0];
    tx.commit().await?;

    let expected = guard(rebased, Some(base));
    let payload = json!({"case": "signed receipt"});
    let event = NewEvent {
        kind: "repository.finished",
        version: 1,
        payload: &payload,
    };
    let invalid_event = NewEvent {
        version: 0,
        ..event
    };
    let wrong_attempt = PromotionInstall {
        job: JobAttempt {
            attempt: Attempt::new(job.attempt.get() + 1),
            ..job
        },
        ..request
    };
    let later_unchanged = PromotionInstall {
        job: unchanged.1.job,
        ..request
    };
    let outsider = "two".parse()?;
    let wrong_member = PromotionInstall {
        member: &outsider,
        ..request
    };
    for requests in [
        &[][..],
        &[request, request],
        &[wrong_attempt],
        &[later_unchanged],
        &[wrong_member],
    ] {
        let mut tx = fixture.begin().await?;
        assert!(matches!(
            ledger::promote(
                &mut tx,
                &fixture.epoch,
                &fixture.target,
                expected,
                merged,
                requests,
                Some(event),
            )
            .await,
            Err(SccError::InvalidInput)
        ));
        tx.rollback().await?;
    }
    let mut altered = files.clone();
    altered[2].size += 1;
    let mut extra = files.to_vec();
    extra.push(file(job, "unreceipted.txt", "aa")?);
    for index in [&files[..1], &altered, &extra] {
        let mut tx = fixture.begin().await?;
        let _ = install(&fixture, &mut tx, member, index).await?;
        assert!(matches!(
            ledger::promote(
                &mut tx,
                &fixture.epoch,
                &fixture.target,
                expected,
                merged,
                &[request],
                Some(event),
            )
            .await,
            Err(SccError::Build(BuildError::Conflict))
        ));
        tx.rollback().await?;
    }

    let mut tx = fixture.begin().await?;
    let ids = install(&fixture, &mut tx, member, &files).await?;
    assert_eq!(
        verify(&mut tx, &fixture, request, &ids, &files).await?,
        [ProvenanceMatch::Missing; 3]
    );
    seed_proof(&mut tx, ids[0], replacement).await?;
    assert!(matches!(
        ledger::promote(
            &mut tx,
            &fixture.epoch,
            &fixture.target,
            expected,
            merged,
            &[request],
            Some(event),
        )
        .await,
        Err(SccError::Build(BuildError::Conflict))
    ));
    tx.rollback().await?;

    let mut tx = fixture.begin().await?;
    let ids = install(&fixture, &mut tx, member, &files).await?;
    assert!(matches!(
        ledger::promote(
            &mut tx,
            &fixture.epoch,
            &fixture.target,
            expected,
            merged,
            &[request],
            Some(invalid_event),
        )
        .await,
        Err(SccError::Database(_))
    ));
    tx.rollback().await?;

    let mut reader = fixture.pool().acquire().await?;
    assert_eq!(stable(&mut reader, &fixture.target).await?, Some(base));
    assert_eq!(
        verify(&mut reader, &fixture, request, &ids, &files).await?,
        [ProvenanceMatch::Missing; 3]
    );
    let visible: bool = sqlx::query_scalar("SELECT EXISTS (SELECT FROM binaries)")
        .fetch_one(&mut *reader)
        .await?;
    assert!(!visible);
    let mut tx = fixture.begin().await?;
    let ids = install(&fixture, &mut tx, member, &files).await?;
    seed_proof(&mut tx, ids[0], fixture.producers[0]).await?;
    ledger::promote(
        &mut tx,
        &fixture.epoch,
        &fixture.target,
        expected,
        merged,
        &[request],
        Some(event),
    )
    .await?;
    assert_eq!(
        verify(&mut reader, &fixture, request, &ids, &files).await?,
        [ProvenanceMatch::Missing; 3]
    );
    tx.commit().await?;
    assert_eq!(
        verify(&mut reader, &fixture, request, &ids, &files).await?,
        [ProvenanceMatch::Verified {
            package_id: fixture.producers[0],
            job
        }; 3],
    );
    assert_eq!(stable(&mut reader, &fixture.target).await?, Some(merged));

    let mut tx = fixture.begin().await?;
    assert!(matches!(
        ledger::promote(
            &mut tx,
            &fixture.epoch,
            &fixture.target,
            expected,
            merged,
            &[request],
            Some(event),
        )
        .await,
        Err(SccError::Stale)
    ));
    tx.commit().await?;
    let counts: (i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM events WHERE kind = $1 AND payload = $2),
                (SELECT count(*) FROM build_job_history WHERE job_id = $3),
                (SELECT count(*) FROM binary_provenance)",
    )
    .bind(event.kind)
    .bind(event.payload)
    .bind(job.id.get())
    .fetch_one(&mut *reader)
    .await?;
    assert_eq!(counts, (1, 1, 3));
    drop(reader);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn unchanged_bootstrap_promotes_metadata_without_an_artifact_receipt() -> TestResult {
    let fixture = Fixture::start(1, OnLimit::Held, PolicyMode::Bounded).await?;
    let members = ["one".parse()?];
    let initial = fixture
        .runs("source:legacy-bootstrap", &[component("ring", &members)])
        .await?[0];
    let (key, lease, run) = finish(
        &fixture,
        initial,
        &members[0],
        None,
        BuildOutcome::Unchanged,
        &[],
        false,
    )
    .await?;
    let candidate = fixture.candidate(None, "manifests/bootstrap-meta").await?;
    let mut tx = fixture.begin().await?;
    for expected in [guard(initial, None), guard(run, Some(candidate))] {
        assert!(matches!(
            PgBuildJobs
                .settle_private_import(
                    &mut tx,
                    &key,
                    lease,
                    PrivateImport::Result {
                        expected,
                        candidate: Some(candidate),
                        files: &[],
                    },
                )
                .await,
            Err(SccError::Conflict)
        ));
    }
    let stored = ledger::read_run(&mut tx, &fixture.target, run.id)
        .await?
        .expect("bounded run");
    assert_eq!(stored.version, run);
    assert_eq!(stored.candidate_view, None);
    tx.commit().await?;

    let run = settle(&fixture, &(key, lease, run), Some(candidate), &[]).await?;
    let mut tx = fixture.begin().await?;
    ledger::promote(
        &mut tx,
        &fixture.epoch,
        &fixture.target,
        guard(run, None),
        candidate,
        &[],
        None,
    )
    .await?;
    tx.commit().await?;
    let mut reader = fixture.pool().acquire().await?;
    assert_eq!(stable(&mut reader, &fixture.target).await?, Some(candidate));
    drop(reader);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn regroup_cannot_claim_old_receipt_even_for_a_fileless_replacement() -> TestResult {
    let fixture = Fixture::start(2, OnLimit::Held, PolicyMode::Bounded).await?;
    let members = ["one".parse()?];
    let run = fixture
        .runs("source:empty", &[component("old-ring", &members)])
        .await?[0];
    let finished = finish(
        &fixture,
        run,
        &members[0],
        None,
        BuildOutcome::Succeeded,
        &[],
        false,
    )
    .await?;
    let first = fixture
        .candidate(None, "manifests/empty-replacement")
        .await?;
    let run = settle(&fixture, &finished, Some(first), &[]).await?;
    let request = PromotionInstall {
        member: &members[0],
        job: finished.1.job,
    };
    let mut tx = fixture.begin().await?;
    assert!(matches!(
        ledger::promote(
            &mut tx,
            &fixture.epoch,
            &fixture.target,
            guard(run, None),
            first,
            &[],
            None,
        )
        .await,
        Err(SccError::InvalidInput)
    ));
    let candidate = fixture.candidate(None, "manifests/regrouping").await?;
    let regrouped = ledger::reconcile(
        &mut tx,
        &fixture.epoch,
        &fixture.target,
        None,
        &[run],
        &[Component {
            candidate: Some(candidate),
            ..component("other-ring", &members)
        }],
    )
    .await?[0];
    assert!(matches!(
        ledger::promote(
            &mut tx,
            &fixture.epoch,
            &fixture.target,
            guard(regrouped, None),
            candidate,
            &[request],
            None,
        )
        .await,
        Err(SccError::InvalidInput)
    ));
    tx.rollback().await?;

    let candidate = fixture.candidate(None, "manifests/next-generation").await?;
    let mut tx = fixture.begin().await?;
    let Started::New(_, runs) = ledger::start(
        &mut tx,
        &fixture.epoch,
        &fixture.target,
        Start {
            events: &["source:new-generation"],
            policy_revision: fixture.revision,
            stable: None,
            replaces: &[run],
            components: &[component("old-ring", &members)],
        },
    )
    .await?
    else {
        panic!("expected a new generation");
    };
    let new_run = ledger::reconcile(
        &mut tx,
        &fixture.epoch,
        &fixture.target,
        None,
        &runs,
        &[Component {
            candidate: Some(candidate),
            ..component("old-ring", &members)
        }],
    )
    .await?[0];
    assert!(matches!(
        ledger::promote(
            &mut tx,
            &fixture.epoch,
            &fixture.target,
            guard(new_run, None),
            candidate,
            &[request],
            None,
        )
        .await,
        Err(SccError::InvalidInput)
    ));
    tx.rollback().await?;

    let mut tx = fixture.begin().await?;
    assert!(
        install(&fixture, &mut tx, &members[0], &[])
            .await?
            .is_empty()
    );
    ledger::promote(
        &mut tx,
        &fixture.epoch,
        &fixture.target,
        guard(run, None),
        first,
        &[request],
        None,
    )
    .await?;
    tx.commit().await?;
    let mut reader = fixture.pool().acquire().await?;
    assert_eq!(stable(&mut reader, &fixture.target).await?, Some(first));
    drop(reader);
    fixture.close().await;
    Ok(())
}
