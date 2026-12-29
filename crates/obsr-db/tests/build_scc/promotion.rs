use obsr_db::build::binaries::{
    BinaryFile, BinaryKind, BinaryOrigin, BinaryRepository, PgBinaries,
};
use obsr_db::build::jobs::{JobAttempt, ResultFile};
use obsr_db::build::provenance::{BinaryEvidence, PgBinaryProvenance, ProvenanceMatch};
use obsr_db::build::scc::{lock_targets, promotion::PromotionInstall};
use obsr_db::events::NewEvent;
use obsr_db::sign::{PgSignTaskQueue, SignOutcome, SignedFile, SignedFormat, SignedOutputs};
use obsr_model::scc::Generation;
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
    input_view: Option<ViewRevision>,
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
        input_view,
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

async fn seed_old_promotion_slot(
    tx: &mut PgTransaction<'_>,
    run: i64,
    result: &str,
    input_view: Option<ViewRevision>,
    manifest: &[ResultFile],
) -> TestResult<JobAttempt> {
    let id = sqlx::query_scalar(
        "WITH member AS (
             SELECT m.*, p.repo_shard_id
             FROM scc_member m JOIN repositories r ON r.id = m.repository_id
             JOIN projects p ON p.id = r.project_id WHERE m.run_id = $1
         ), job AS (
             INSERT INTO build_jobs
                 (repository_id, arch, package_name, repo_shard_id, job_name, srcmd5,
                  versrel, bcnt, buildinfo, epoch, scc_generation, state, result, attempt,
                  manifest, manifest_digest, committed_lease_id, committed_at, finished_at)
             SELECT repository_id, arch, member, repo_shard_id, member, repeat('0',32),
                 '1-1', 1, '<buildinfo/>', 1, generation, 'done', $2, 1,
                 $3::jsonb, sha256(convert_to(jsonb_build_array($2::text, $3::jsonb)::text, 'UTF8')),
                 nextval('build_job_lease_seq'), now(), now()
             FROM member RETURNING id, repository_id, arch, package_name, scc_generation
         ), input AS (
             INSERT INTO scc_job_input (job_id, repository_id, arch, member, actual_ref)
             SELECT id, repository_id, arch, package_name, $4 FROM job RETURNING job_id
         )
         INSERT INTO scc_slot
             (repository_id, arch, generation, member, wave, job_id, input_view,
              outcome, promotion_no_files)
         SELECT repository_id, arch, scc_generation, package_name,
             CASE WHEN $5::bigint IS NULL THEN 1 ELSE 2 END, id, $5,
             'succeeded', jsonb_array_length($3::jsonb) = 0
         FROM job JOIN input ON input.job_id = job.id RETURNING scc_slot.job_id",
    )
    .bind(run)
    .bind(result)
    .bind(sqlx::types::Json(manifest))
    .bind(sqlx::types::Json(artifact("inputs/legacy-promotion")))
    .bind(input_view.map(|view| view.0))
    .fetch_one(&mut **tx)
    .await?;
    Ok(JobAttempt {
        id: JobId::new(id),
        attempt: Attempt::new(1),
    })
}

#[tokio::test]
async fn promotion_upgrade_requires_evidence_for_old_fileless_slots() -> TestResult {
    static MIGRATOR: Migrator = sqlx::migrate!("./migrations");
    let db = TestDb::empty().await;
    let pool = db.db().pool();
    MIGRATOR.run_to(20261229000600, pool).await?;
    let (target, project) = seed(pool).await?;
    let leader = LeaderElector::new(db.db())
        .acquire(ELECTION, "scc-promotion-upgrade-test")
        .await?
        .expect("own scheduler election");
    let epoch = SchedulerEpoch {
        arch: target.arch.clone(),
        epoch: leader.epoch(),
    };
    let mut tx = pool.begin().await?;
    let policy = write_policy(
        &mut tx,
        project,
        PolicyRevision(0),
        PolicyOptions {
            mode: Some(PolicyMode::Bounded),
            max_waves: Some(WaveLimit::try_from(2)?),
            ..PolicyOptions::default()
        },
        &"scheduler-test".parse()?,
    )
    .await?;
    // Current ledger::start requires the freeze table, so persist the old ledger directly.
    let generation = Generation(
        sqlx::query_scalar(
            "INSERT INTO scc_generation
                 (repository_id, arch, policy_revision, effective_policy_revision, policy, wave_limit)
             VALUES ($1, $2, $3, $4, $5, 2) RETURNING id",
        )
        .bind(target.repository_id)
        .bind(target.arch.as_str())
        .bind(policy.revision.0)
        .bind(policy.effective_revision.0)
        .bind(sqlx::types::Json(&policy.effective))
        .fetch_one(&mut *tx)
        .await?,
    );
    let manifest = [ResultFile {
        name: "report.txt".into(),
        size: 42,
        sha256: "ab".repeat(32).parse()?,
        md5: meta_md5(META),
    }];
    let mut cases = Vec::with_capacity(3);
    for (name, result, purge) in [
        ("empty", "succeeded", false),
        ("purged", "unchanged", true),
        ("unchanged", "unchanged", false),
    ] {
        let previous = if result == "unchanged" {
            Some(
                views::create_view(
                    &mut tx,
                    &target,
                    ViewKind::Candidate,
                    None,
                    &artifact("manifests/legacy-original"),
                )
                .await?,
            )
        } else {
            None
        };
        let candidate =
            views::create_view(&mut tx, &target, ViewKind::Candidate, None, &artifact(name))
                .await?;
        let wave = if previous.is_some() { 2_i16 } else { 1_i16 };
        let revision = i64::from(wave) * 3 - 1;
        let id = sqlx::query_scalar(
            "WITH run AS (
                 INSERT INTO scc_run
                     (repository_id, arch, generation, component, graph_hash, wave,
                      revision, candidate_view)
                 VALUES ($1, $2, $3, $4, $4, $5, $6, $7) RETURNING id
             ), member AS (
                 INSERT INTO scc_member (repository_id, arch, generation, run_id, member)
                 SELECT $1, $2, $3, id, $4 FROM run
             ), owner AS (
                 INSERT INTO scc_candidate_owner (repository_id, arch, generation, run_id, revision)
                 SELECT $1, $2, $3, id, v.revision
                 FROM run CROSS JOIN (VALUES ($7::bigint), ($8::bigint)) AS v(revision)
                 WHERE v.revision IS NOT NULL
             )
             SELECT id FROM run",
        )
        .bind(target.repository_id)
        .bind(target.arch.as_str())
        .bind(generation.0)
        .bind(name)
        .bind(wave)
        .bind(revision)
        .bind(candidate.0)
        .bind(previous.map(|view| view.0))
        .fetch_one(&mut *tx)
        .await?;
        let original = if let Some(previous) = previous {
            let job = seed_old_promotion_slot(&mut tx, id, "succeeded", None, &manifest).await?;
            let package_id: i64 = sqlx::query_scalar(
                "WITH package AS (
                     INSERT INTO packages (project_id, name) VALUES ($1, $2) RETURNING id
                 ), binding AS (
                     INSERT INTO build_job_producers (job_id, package_id)
                     SELECT $3, id FROM package RETURNING package_id
                 ), receipt AS (
                     INSERT INTO scc_private_receipt
                         (job_id, repository_id, arch, generation, member, attempt, package_id,
                          origin_run_id, authorized_run_id, candidate_revision)
                     SELECT s.job_id, s.repository_id, s.arch, s.generation, s.member, j.attempt,
                         b.package_id, $4, $4, $5
                     FROM scc_slot s JOIN build_jobs j ON j.id = s.job_id CROSS JOIN binding b
                     WHERE s.job_id = $3 RETURNING job_id
                 ), output AS (
                     INSERT INTO scc_private_receipt_file (job_id, filename, sha256, size)
                     SELECT job_id, $6, $7, $8 FROM receipt
                 )
                 SELECT id FROM package",
            )
            .bind(project)
            .bind(name)
            .bind(job.id.get())
            .bind(id)
            .bind(previous.0)
            .bind(&manifest[0].name)
            .bind(manifest[0].sha256.as_str())
            .bind(i64::try_from(manifest[0].size)?)
            .fetch_one(&mut *tx)
            .await?;
            Some((job, package_id))
        } else {
            None
        };
        let latest = seed_old_promotion_slot(&mut tx, id, result, previous, &[]).await?;
        if purge {
            // Job retention leaves the spent slot behind but removes its outcome evidence.
            sqlx::query("DELETE FROM build_jobs WHERE id = $1")
                .bind(latest.id.get())
                .execute(&mut *tx)
                .await?;
        }
        cases.push((
            name.parse::<MultibuildName>()?,
            RunVersion {
                id,
                generation,
                revision,
            },
            candidate,
            original,
            result == "unchanged" && !purge,
        ));
    }
    tx.commit().await?;
    MIGRATOR.run(pool).await?;

    for (member, run, candidate, original, promotes) in cases {
        let mut tx = pool.begin().await?;
        let request = original.map(|(job, _)| PromotionInstall {
            member: &member,
            job,
        });
        let output = if let Some(request) = request {
            let output = file(request.job, &manifest[0].name, "ab")?;
            lock_targets(&mut tx, &epoch, std::slice::from_ref(&target)).await?;
            PgBinaries
                .replace_package_results(
                    &mut tx,
                    &target,
                    &member.as_str().parse()?,
                    std::slice::from_ref(&output),
                    None,
                )
                .await?;
            Some(output)
        } else {
            None
        };
        let result = ledger::promote(
            &mut tx,
            &epoch,
            &target,
            guard(run, None),
            candidate,
            request.as_slice(),
            None,
        )
        .await;
        if promotes {
            result?;
            let (job, package_id) = original.expect("unchanged wave has its original receipt");
            let output = output.expect("original artifact installed for promotion");
            let binary_id = sqlx::query_scalar(
                "SELECT id FROM binaries WHERE repository_id = $1 AND arch = $2 AND package_name = $3",
            )
            .bind(target.repository_id)
            .bind(target.arch.as_str())
            .bind(member.as_str())
            .fetch_one(&mut *tx)
            .await?;
            let evidence = BinaryEvidence {
                binary_id,
                target: &target,
                producer: &member,
                sha256: &output.sha256,
                size: output.size,
                job: Some(job),
            };
            assert_eq!(
                PgBinaryProvenance.verify(&mut tx, &[evidence]).await?,
                [ProvenanceMatch::Verified { package_id, job }],
            );
            tx.commit().await?;
            let mut conn = pool.acquire().await?;
            assert_eq!(stable(&mut conn, &target).await?, Some(candidate));
        } else {
            assert!(
                matches!(result, Err(SccError::InvalidInput)),
                "{member} must not bypass a missing receipt: {result:?}",
            );
            assert_eq!(stable(&mut tx, &target).await?, None);
            tx.rollback().await?;
        }
    }
    drop(leader);
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn signed_receipt_survives_unchanged_wave_source_recreation_and_exact_rebase() -> TestResult {
    let fixture = Fixture::start(2, OnLimit::Held, PolicyMode::Bounded).await?;
    let members = ["one:flavor".parse()?];
    let member = &members[0];
    let ring = component("ring", &members);
    let run = fixture.runs("source:signed", &[ring]).await?[0];
    let (finished, files) = signed(&fixture, run, member, None).await?;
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
async fn signed_receipts_follow_members_through_split_merge_and_provider_changes() -> TestResult {
    let fixture = Fixture::start(2, OnLimit::Held, PolicyMode::Bounded).await?;
    let names = [
        "one:left".parse()?,
        "one:right".parse()?,
        "one:added".parse()?,
    ];
    let ring = Component {
        graph_hash: "provider:one:left",
        ..component("ring", &names[..2])
    };
    let initial = fixture.runs("source:split-signed", &[ring]).await?[0];
    let (left, left_files) = signed(&fixture, initial, &names[0], None).await?;
    let first = fixture.candidate(None, "manifests/first-signature").await?;
    let run = settle(&fixture, &left, Some(first), &left_files).await?;
    let (right, right_files) = signed(&fixture, run, &names[1], Some(first)).await?;
    let second = fixture.candidate(None, "manifests/both-signatures").await?;
    let original = settle(&fixture, &right, Some(second), &right_files).await?;
    let left_candidate = fixture.candidate(None, "manifests/split-left").await?;
    let right_candidate = fixture.candidate(None, "manifests/split-right").await?;
    let merged_candidate = fixture.candidate(None, "manifests/rejoined").await?;
    let split_plan = [
        Component {
            graph_hash: "provider:one:right",
            candidate: Some(left_candidate),
            ..component("left", &names[..1])
        },
        Component {
            candidate: Some(right_candidate),
            ..component("right", &names[1..2])
        },
    ];
    let mut tx = fixture.begin().await?;
    let original_slots = ledger::spent_slots(&mut tx, &fixture.target, original.generation).await?;
    assert_eq!(original_slots.len(), 2);
    assert!(matches!(
        ledger::reconcile(
            &mut tx,
            &fixture.epoch,
            &fixture.target,
            None,
            &[initial],
            &split_plan,
        )
        .await,
        Err(SccError::Conflict)
    ));
    assert!(matches!(
        ledger::reconcile(
            &mut tx,
            &fixture.epoch,
            &fixture.target,
            None,
            &[original],
            &[split_plan[0], component("right", &names[1..2])],
        )
        .await,
        Err(SccError::InvalidInput)
    ));
    assert_eq!(
        receipt_owners(&mut tx).await?,
        [
            (original.id, original.id, first.0),
            (original.id, original.id, second.0)
        ],
    );

    let split = ledger::reconcile(
        &mut tx,
        &fixture.epoch,
        &fixture.target,
        None,
        &[original],
        &split_plan,
    )
    .await?;
    let split_owners = [
        (original.id, split[0].id, first.0),
        (original.id, split[1].id, second.0),
    ];
    assert_eq!(receipt_owners(&mut tx).await?, split_owners);
    assert_eq!(
        ledger::spent_slots(&mut tx, &fixture.target, original.generation).await?,
        original_slots,
    );
    tx.commit().await?;

    let merged_plan = Component {
        members: &names,
        candidate: Some(merged_candidate),
        ..ring
    };
    let mut tx = fixture.begin().await?;
    assert!(matches!(
        ledger::reconcile(
            &mut tx,
            &fixture.epoch,
            &fixture.target,
            None,
            &split,
            &[Component {
                candidate: Some(second),
                ..merged_plan
            }],
        )
        .await,
        Err(SccError::Conflict)
    ));
    assert_eq!(receipt_owners(&mut tx).await?, split_owners);
    tx.commit().await?;

    let mut tx = fixture.begin().await?;
    lock_targets(
        &mut tx,
        &fixture.epoch,
        std::slice::from_ref(&fixture.target),
    )
    .await?;
    for (member, owner) in [(&names[1], split[0].id), (&names[0], split[1].id)] {
        sqlx::query(
            "UPDATE scc_private_receipt SET member = $2, authorized_run_id = $3 WHERE job_id = $1",
        )
        .bind(right.1.job.id.get())
        .bind(member.as_str())
        .bind(owner)
        .execute(&mut *tx)
        .await?;
        assert!(matches!(
            ledger::reconcile(
                &mut tx,
                &fixture.epoch,
                &fixture.target,
                None,
                &split,
                &[merged_plan],
            )
            .await,
            Err(SccError::InvalidInput)
        ));
        assert_eq!(
            receipt_owners(&mut tx).await?,
            [split_owners[0], (original.id, owner, second.0)],
        );
    }
    tx.rollback().await?;

    let mut tx = fixture.begin().await?;
    let merged = ledger::reconcile(
        &mut tx,
        &fixture.epoch,
        &fixture.target,
        None,
        &split,
        &[merged_plan],
    )
    .await?[0];
    let merged_owners = [
        (original.id, merged.id, first.0),
        (original.id, merged.id, second.0),
    ];
    assert_eq!(receipt_owners(&mut tx).await?, merged_owners);
    assert_eq!(
        ledger::spent_slots(&mut tx, &fixture.target, merged.generation).await?,
        original_slots,
    );
    let merged = ledger::advance(
        &mut tx,
        &fixture.epoch,
        &fixture.target,
        guard(merged, None),
    )
    .await?;
    tx.commit().await?;

    let unchanged = finish(
        &fixture,
        merged,
        &names[0],
        Some(merged_candidate),
        BuildOutcome::Unchanged,
        &[],
        false,
    )
    .await?;
    let current = fixture
        .candidate(None, "manifests/rejoined-unchanged")
        .await?;
    let merged = settle(&fixture, &unchanged, Some(current), &[]).await?;
    let requests = [
        PromotionInstall {
            member: &names[0],
            job: left.1.job,
        },
        PromotionInstall {
            member: &names[1],
            job: right.1.job,
        },
    ];
    let wrong_members = [
        PromotionInstall {
            member: &names[1],
            ..requests[0]
        },
        PromotionInstall {
            member: &names[0],
            ..requests[1]
        },
    ];
    let mut tx = fixture.begin().await?;
    assert_eq!(receipt_owners(&mut tx).await?, merged_owners);
    let slots = ledger::spent_slots(&mut tx, &fixture.target, merged.generation).await?;
    assert_eq!(slots.len(), 3);
    assert_eq!(slots[0], original_slots[0]);
    assert_eq!(slots[2], original_slots[1]);
    assert_eq!(slots[1].member, names[0].as_str());
    assert_eq!(slots[1].wave, 2);
    assert_eq!(slots[1].job_id, unchanged.1.job.id.get());
    assert_eq!(slots[1].outcome.as_deref(), Some("succeeded"));
    let expected = guard(merged, None);
    assert!(matches!(
        ledger::promote(
            &mut tx,
            &fixture.epoch,
            &fixture.target,
            expected,
            current,
            &wrong_members,
            None,
        )
        .await,
        Err(SccError::InvalidInput)
    ));
    let left_ids = install(&fixture, &mut tx, &names[0], &left_files).await?;
    let right_ids = install(&fixture, &mut tx, &names[1], &right_files).await?;
    ledger::promote(
        &mut tx,
        &fixture.epoch,
        &fixture.target,
        expected,
        current,
        &requests,
        None,
    )
    .await?;
    for (request, ids, files) in [
        (requests[0], left_ids, &left_files),
        (requests[1], right_ids, &right_files),
    ] {
        assert_eq!(
            verify(&mut tx, &fixture, request, &ids, files).await?,
            [ProvenanceMatch::Verified {
                package_id: fixture.producers[0],
                job: request.job
            }; 3],
        );
    }
    tx.commit().await?;
    let mut reader = fixture.pool().acquire().await?;
    assert_eq!(stable(&mut reader, &fixture.target).await?, Some(current));
    drop(reader);
    fixture.close().await;
    Ok(())
}

async fn receipt_owners(connection: &mut PgConnection) -> TestResult<Vec<(i64, i64, i64)>> {
    Ok(sqlx::query_as(
        "SELECT origin_run_id, authorized_run_id, candidate_revision
         FROM scc_private_receipt ORDER BY job_id",
    )
    .fetch_all(connection)
    .await?)
}

#[tokio::test]
async fn fileless_replacement_requires_receipt_and_can_only_regroup_within_generation() -> TestResult
{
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
    assert!(matches!(
        ledger::reconcile(
            &mut tx,
            &fixture.epoch,
            &fixture.target,
            None,
            &runs,
            &[Component {
                candidate: Some(first),
                ..component("old-ring", &members)
            }],
        )
        .await,
        Err(SccError::Conflict)
    ));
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

    let candidate = fixture.candidate(None, "manifests/regrouping").await?;
    let mut tx = fixture.begin().await?;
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
            &[],
            None,
        )
        .await,
        Err(SccError::InvalidInput)
    ));
    assert!(
        install(&fixture, &mut tx, &members[0], &[])
            .await?
            .is_empty()
    );
    ledger::promote(
        &mut tx,
        &fixture.epoch,
        &fixture.target,
        guard(regrouped, None),
        candidate,
        &[request],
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
