use obsr_db::build::{
    jobs::JobAttempt,
    transfers::{EvidenceFile, FileEvidence},
};
use sqlx::migrate::Migrator;

use super::*;

const SECOND_RPM: &str = "sub-app-1-1.noarch.rpm";
const RESIGNED_SHA: &str = "3333333333333333333333333333333333333333333333333333333333333333";

#[tokio::test]
async fn target_evidence_uses_the_callers_snapshot_and_requires_exact_file_facts() {
    let fixture = Fixture::start().await;
    let pool = fixture.pool();
    let dst = &fixture.plan.targets[0];
    let target = target(dst.repository_id);
    let aborted = register_and_verify(pool, &fixture.plan).await;
    PgTransfers
        .abort(pool, &aborted)
        .await
        .expect("abort before settling");
    let source_id = fixture.plan.inputs[0].files[0].binary_id;
    let job_id: i64 = sqlx::query_scalar("SELECT job_id FROM binaries WHERE id = $1")
        .bind(source_id)
        .fetch_one(pool)
        .await
        .expect("read the original job");
    let job = JobAttempt {
        id: JobId::new(job_id),
        attempt: Attempt::new(ATTEMPT.cast_unsigned()),
    };
    let lease = register_and_verify(pool, &fixture.plan).await;
    let mut snapshot = pool.begin().await.expect("begin before settling");
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *snapshot)
        .await
        .expect("pin a caller-owned read snapshot");
    let original = &fixture.plan.inputs[0].files[0];
    let mut file = EvidenceFile {
        binary_id: source_id,
        filename: &original.filename,
        sha256: &original.sha256,
        size: SIZE,
        job: Some(job),
    };
    let pending = PgTransfers
        .target_evidence(&mut snapshot, &target, &dst.producer, 2, &[file])
        .await
        .expect("read pending target evidence");
    assert_eq!(pending.live_generation, Some(0));
    assert_eq!(pending.files, [FileEvidence::Missing]);

    commit(pool, &lease).await.expect("settle release");
    let results = PgTransfers
        .results(pool, lease.id)
        .await
        .expect("read release");
    let dst_result = &results[0];
    file.binary_id = dst_result.files[0].binary_id;
    let old = PgTransfers
        .target_evidence(
            &mut snapshot,
            &target,
            &dst.producer,
            dst_result.generation,
            &[file],
        )
        .await
        .expect("query the old snapshot using the actual output ID");
    assert_eq!(old.live_generation, Some(0));
    assert_eq!(old.files, [FileEvidence::Missing]);
    snapshot.commit().await.expect("finish old read");

    let producer = Producer::Package(dst.producer.clone());
    let mut tx = pool.begin().await.expect("begin retention");
    let live_generation = PgBinaries
        .replace_package_results(
            &mut tx,
            &target,
            &producer,
            &[],
            Some(dst_result.generation),
        )
        .await
        .expect("remove the current binary rows");
    sqlx::query("DELETE FROM build_jobs WHERE id = $1")
        .bind(job_id)
        .execute(&mut *tx)
        .await
        .expect("remove the originating job");
    tx.commit().await.expect("commit retention");

    let wrong_name = SECOND_RPM.parse().expect("valid but different filename");
    let wrong_sha = RESIGNED_SHA.parse().expect("valid but different SHA");
    let wrong_job = JobAttempt {
        attempt: Attempt::new(2),
        ..job
    };
    let requests = [
        EvidenceFile {
            filename: &wrong_name,
            ..file
        },
        EvidenceFile {
            binary_id: source_id,
            ..file
        },
        EvidenceFile {
            size: SIZE + 1,
            ..file
        },
        file,
        EvidenceFile {
            job: Some(wrong_job),
            ..file
        },
        EvidenceFile {
            sha256: &wrong_sha,
            ..file
        },
    ];
    let mut conn = pool.acquire().await.expect("read committed evidence");
    let lookup = PgTransfers
        .target_evidence(
            &mut conn,
            &target,
            &dst.producer,
            dst_result.generation,
            &requests,
        )
        .await
        .expect("query mixed and repeated IDs");
    assert_eq!(lookup.committed_generation, dst_result.generation);
    assert_eq!(lookup.live_generation, Some(live_generation));
    let [
        name,
        missing,
        size,
        FileEvidence::Verified(found),
        attempt,
        sha,
    ] = lookup.files.as_slice()
    else {
        panic!("expected only the exact file to verify: {lookup:?}");
    };
    assert_eq!(*missing, FileEvidence::Missing);
    for mismatch in [name, size, attempt, sha] {
        assert_eq!(*mismatch, FileEvidence::Mismatch);
    }
    assert_eq!(found.receipt.transfer_id, lease.id);
    assert_eq!(found.job, Some(job));
    assert_eq!(found.input_binary_id, source_id);
    assert_eq!(found.package_id, dst_result.package_id);
    assert_eq!(found.revision_id, dst_result.revision_id);
    assert!(found.signature.is_none());
    assert!(found.upstream.is_none());

    let wrong_arch = Target {
        repository_id: target.repository_id,
        arch: "aarch64".parse().expect("valid alternate architecture"),
    };
    let base_name = "released-app"
        .parse()
        .expect("valid but unflavored producer");
    for (target, producer, generation) in [
        (&target, &dst.producer, live_generation),
        (&target, &base_name, dst_result.generation),
        (&wrong_arch, &dst.producer, dst_result.generation),
    ] {
        let lookup = PgTransfers
            .target_evidence(&mut conn, target, producer, generation, &[file])
            .await
            .expect("query a different scope");
        assert_eq!(lookup.files, [FileEvidence::Mismatch]);
    }
    drop(conn);
    fixture.db.close().await;
}

#[tokio::test]
async fn chained_re_signing_tracks_each_job_and_the_upstream_generation() {
    let mut fixture = Fixture::start().await;
    let old_input = &fixture.plan.inputs[0];
    let original_repo = old_input.repository_id;
    let original_package = old_input.package_id;
    let mut tx = fixture
        .pool()
        .begin()
        .await
        .expect("begin multi-job fixture");
    let first_job: i64 = sqlx::query_scalar("SELECT job_id FROM binaries WHERE id = $1")
        .bind(old_input.files[0].binary_id)
        .fetch_one(&mut *tx)
        .await
        .expect("read the first job");
    let second_job: i64 = sqlx::query_scalar(
        "INSERT INTO build_jobs (
             repository_id, arch, package_name, repo_shard_id, job_name, srcmd5, rev, versrel,
             bcnt, buildinfo, epoch, state, attempt, result, finished_at,
             manifest, manifest_digest, committed_lease_id, committed_at
         )
         SELECT repository_id, arch, package_name, repo_shard_id, 'sub-app-job', srcmd5, rev, versrel,
                bcnt + 1, buildinfo, epoch + 1, 'done', 2, 'succeeded', now(),
                $2, sha256('second fixture'::bytea), nextval('build_job_lease_seq'), now()
         FROM build_jobs WHERE id = $1 RETURNING id",
    )
    .bind(first_job)
    .bind(json!([{"name": SECOND_RPM, "size": SIZE, "sha256": SHA, "md5": MD5}]))
    .fetch_one(&mut *tx)
    .await
    .expect("store a second winning job for the same producer");
    let producer = Producer::Package(old_input.producer.clone());
    let build_target = target(original_repo);
    let jobs = [
        JobAttempt {
            id: JobId::new(first_job),
            attempt: Attempt::new(ATTEMPT.cast_unsigned()),
        },
        JobAttempt {
            id: JobId::new(second_job),
            attempt: Attempt::new(2),
        },
    ];
    let generation = PgBinaries
        .replace_package_results(
            &mut tx,
            &build_target,
            &producer,
            &[
                rpm(
                    RPM,
                    BinaryOrigin::Job {
                        id: jobs[0].id,
                        attempt: jobs[0].attempt,
                    },
                ),
                rpm(
                    SECOND_RPM,
                    BinaryOrigin::Job {
                        id: jobs[1].id,
                        attempt: jobs[1].attempt,
                    },
                ),
            ],
            Some(old_input.generation),
        )
        .await
        .expect("index files from both jobs");
    let input_files: Vec<InputFile> = PgBinaries
        .list_package(&mut tx, &build_target, &producer)
        .await
        .expect("read files from both jobs")
        .into_iter()
        .map(|b| InputFile {
            binary_id: b.id,
            filename: b.file.filename,
            sha256: b.file.sha256,
        })
        .collect();
    assert_eq!(input_files[0].binary_id, old_input.files[0].binary_id);
    seed_provenance(&mut tx, original_package, &[input_files[1].binary_id]).await;
    tx.commit().await.expect("commit source fixtures");
    fixture.plan.inputs[0].files = input_files;
    fixture.plan.inputs[0].generation = generation;
    require_target_signing(&mut fixture).await;

    let pool = fixture.pool();
    let first = settle_signed(pool, &fixture.plan, SHA, 1).await;
    let releases = PgTransfers
        .results(pool, first.id)
        .await
        .expect("read first release");
    let upstream = &releases[0];
    let first_dst = target(upstream.receipt.repository_id);
    let second_dst = &releases[1];
    let mut tx = pool.begin().await.expect("begin aggregate setup");
    // The current index can advance without replacing the producer or its receipt.
    let bumped = PgBinaries
        .update_full_entries(&mut tx, &first_dst, &[], upstream.generation)
        .await
        .expect("advance the upstream live generation");
    let package: i64 = sqlx::query_scalar(
        "INSERT INTO packages (project_id, name) VALUES ($1, 'bundle') RETURNING id",
    )
    .bind(fixture.destination_project)
    .fetch_one(&mut *tx)
    .await
    .expect("create the aggregate definition");
    let revision = seed_revision(&mut tx, package, "_aggregate").await;
    sqlx::query(
        "INSERT INTO aggregate_inputs (
             revision_id, repository_id, arch, position, source_repository_id, source_arch,
             source_package, binaries, no_sources, no_updateinfo, resign
         ) VALUES ($1, $2, 'x86_64', 0, $3, 'x86_64', $4, ARRAY[]::text[], false, false, true)",
    )
    .bind(revision)
    .bind(second_dst.receipt.repository_id)
    .bind(first_dst.repository_id)
    .bind(upstream.receipt.producer.as_str())
    .execute(&mut *tx)
    .await
    .expect("select the released producer as aggregate input");
    tx.commit().await.expect("commit aggregate setup");
    let aggregate = TransferPlan {
        kind: TransferKind::Aggregate,
        source_package_id: package,
        source_revision_id: revision,
        actor: fixture.plan.actor.clone(),
        inputs: vec![TransferInput {
            package_id: upstream.package_id,
            revision_id: upstream.revision_id,
            repository_id: first_dst.repository_id,
            arch: first_dst.arch.clone(),
            producer: upstream.receipt.producer.clone(),
            generation: bumped,
            files: upstream.files.clone(),
            selection: fixture.plan.inputs[0].selection.clone(),
        }],
        targets: vec![TransferTarget {
            repository_id: second_dst.receipt.repository_id,
            arch: second_dst.receipt.arch.clone(),
            producer: "bundle".parse().expect("valid aggregate producer"),
            package_id: Some(package),
            head_id: Some(revision),
            generation: second_dst.generation,
            inputs: vec![0],
            policy_digest: fixture.plan.targets[1].policy_digest.clone(),
        }],
    };
    let chain = settle_signed(pool, &aggregate, RESIGNED_SHA, 2).await;
    let chain_results = PgTransfers
        .results(pool, chain.id)
        .await
        .expect("read aggregate");
    let chain_result = &chain_results[0];

    let mut repeat = fixture.plan.clone();
    repeat.inputs[0].selection = RESIGNED_SHA.parse().expect("valid new selection identity");
    for (index, target) in repeat.targets.iter_mut().enumerate() {
        target.package_id = Some(releases[index].package_id);
        target.head_id = Some(releases[index].revision_id);
        target.generation = if index == 0 {
            bumped
        } else {
            chain_result.generation
        };
    }
    let latest = settle_signed(pool, &repeat, SHA, 3).await;
    let latest_results = PgTransfers
        .results(pool, latest.id)
        .await
        .expect("read later release");
    let reused = &latest_results[0];
    assert_eq!(
        reused.files, upstream.files,
        "identical outputs keep their binary IDs"
    );

    let mut conn = pool.acquire().await.expect("read both receipt histories");
    for result in [upstream, reused] {
        let trust = PgTransfers
            .target_evidence(
                &mut conn,
                &first_dst,
                &result.receipt.producer,
                result.generation,
                &exact_files(result, &jobs),
            )
            .await
            .expect("verify the exact release generation");
        assert_eq!(trust.live_generation, Some(reused.generation));
        assert_eq!(
            trust.files.len(),
            jobs.len(),
            "one result for each job's file"
        );
        for (file, job) in trust.files.iter().zip(jobs) {
            let FileEvidence::Verified(file) = file else {
                panic!("the release must prove the job of each file: {file:?}");
            };
            assert_eq!(file.receipt.transfer_id, result.receipt.transfer_id);
            assert_eq!(file.job, Some(job));
            assert!(file.upstream.is_none());
        }
    }
    let trust = PgTransfers
        .target_evidence(
            &mut conn,
            &target(chain_result.receipt.repository_id),
            &chain_result.receipt.producer,
            chain_result.generation,
            &exact_files(chain_result, &jobs),
        )
        .await
        .expect("verify the aggregate's final files");
    assert_eq!(
        trust.files.len(),
        jobs.len(),
        "one result for each aggregate input"
    );
    for ((file, original), job) in trust.files.iter().zip(&upstream.files).zip(jobs) {
        let FileEvidence::Verified(file) = file else {
            panic!("the aggregate must prove the job of each final file: {file:?}");
        };
        let prior = file
            .upstream
            .expect("aggregate file has an upstream receipt");
        assert_eq!(
            (prior.transfer_id, prior.generation),
            (first.id, upstream.generation)
        );
        assert_eq!(prior.position, 0);
        assert_eq!(file.input_binary_id, original.binary_id);
        assert_eq!(file.job, Some(job));
        let signing = file
            .signature
            .as_ref()
            .expect("aggregate recorded the re-signing");
        assert_eq!(signing.fingerprint, TARGET_SIGNER);
        assert_eq!(signing.sign_attempt, 2);
    }
    drop(conn);
    fixture.db.close().await;
}

fn exact_files<'a>(result: &'a CommittedTarget, jobs: &[JobAttempt]) -> Vec<EvidenceFile<'a>> {
    result
        .files
        .iter()
        .zip(jobs)
        .map(|(file, &job)| EvidenceFile {
            binary_id: file.binary_id,
            filename: &file.filename,
            sha256: &file.sha256,
            size: SIZE,
            job: Some(job),
        })
        .collect()
}

async fn settle_signed(pool: &PgPool, plan: &TransferPlan, sha: &str, sign_attempt: i32) -> Lease {
    let lease = register_and_claim(pool, plan).await;
    let sha = sha.parse::<Sha256>().expect("valid final digest");
    let mut receipts = receipts(plan, &lease);
    for (receipt, target) in receipts.iter_mut().zip(&plan.targets) {
        receipt.files = plan.inputs[0]
            .files
            .iter()
            .map(|file| OutputFile {
                binary_id: file.binary_id,
                filename: file.filename.clone(),
                sha256: sha.clone(),
                size: SIZE,
            })
            .collect();
        receipt.signature = Some(Signature {
            policy_digest: target.policy_digest.clone().expect("signing policy"),
            fingerprint: TARGET_SIGNER.to_owned(),
            sign_attempt,
            signed_outputs: None,
        });
    }
    verify(pool, &lease, &receipts)
        .await
        .expect("verify signed receipts");
    commit(pool, &lease).await.expect("commit signed transfer");
    lease
}

#[tokio::test]
async fn migration_keeps_only_the_facts_old_receipts_can_prove() {
    static MIGRATOR: Migrator = sqlx::migrate!("./migrations");
    let fixture = TestDb::empty().await;
    let pool = fixture.db().pool();
    MIGRATOR
        .run_to(20261215144501, pool)
        .await
        .expect("apply the schema before transfer evidence");

    let originals = json!([
        {"binary_id": 10, "filename": RPM, "sha256": SHA},
        {"binary_id": 11, "filename": SECOND_RPM, "sha256": SHA}
    ]);
    let plan = json!({
        "inputs": [{
            "repository_id": 6, "arch": ARCH, "producer": "app:extras",
            "package_id": 2, "revision_id": 3, "generation": 2, "files": originals
        }],
        "targets": [{"inputs": [0]}]
    });
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO artifact_transfers (
             operation_key, kind, source_package_id, source_revision_id, plan,
             state, attempt, verified_attempt, finished_at
         ) VALUES (sha256('legacy receipt'::bytea), 'release', 2, 3, $1, 'committed', 1, 1, now())
         RETURNING id",
    )
    .bind(plan)
    .fetch_one(pool)
    .await
    .expect("seed a historical committed transfer");
    sqlx::query(
        "INSERT INTO artifact_transfer_targets (
             transfer_id, position, repository_id, arch, producer, expected_generation,
             receipt, package_id, revision_id, generation, files
         ) VALUES ($1, 0, 7, 'x86_64', 'released-app:extras', 5, $2, 4, 5, 7, $3)",
    )
    .bind(id)
    .bind(json!({
        "transfer_id": id, "attempt": 1, "repository_id": 7,
        "arch": ARCH, "producer": "released-app:extras", "signature": null, "full": [],
        "files": [
            {"binary_id": 10, "filename": RPM, "sha256": RESIGNED_SHA, "size": SIZE + 1},
            {"binary_id": 11, "filename": SECOND_RPM, "sha256": SHA, "size": SIZE}
        ]
    }))
    .bind(json!([
        {"binary_id": 20, "filename": RPM, "sha256": RESIGNED_SHA},
        {"binary_id": 21, "filename": SECOND_RPM, "sha256": SHA}
    ]))
    .execute(pool)
    .await
    .expect("store old receipt and final file IDs without any live rows");
    sqlx::query(
        "INSERT INTO binary_provenance (
             binary_id, repository_id, arch, producer, package_id, job_id, job_attempt, sha256, size
         ) VALUES (10, 6, 'x86_64', 'app:extras', 2, 8, 3, $1, $2)",
    )
    .bind(SHA)
    .bind(i64::try_from(SIZE).expect("fixture size fits in PG"))
    .execute(pool)
    .await
    .expect("record direct proof for only one of the historical inputs");

    MIGRATOR
        .run(pool)
        .await
        .expect("index legacy receipt evidence");
    let final_sha = RESIGNED_SHA.parse().expect("valid final digest");
    let original_sha = SHA.parse().expect("valid original digest");
    let first_name = RPM.parse().expect("valid signed filename");
    let second_name = SECOND_RPM.parse().expect("valid second filename");
    let job = JobAttempt {
        id: JobId::new(8),
        attempt: Attempt::new(3),
    };
    let first = EvidenceFile {
        binary_id: 20,
        filename: &first_name,
        sha256: &final_sha,
        size: SIZE + 1,
        job: Some(job),
    };
    let second = EvidenceFile {
        binary_id: 21,
        filename: &second_name,
        sha256: &original_sha,
        size: SIZE,
        job: None,
    };
    let producer = "released-app:extras"
        .parse()
        .expect("valid historical producer");
    let mut conn = pool.acquire().await.expect("borrow a reader");
    let lookup = PgTransfers
        .target_evidence(
            &mut conn,
            &target(7),
            &producer,
            7,
            &[
                first,
                second,
                EvidenceFile {
                    job: Some(job),
                    ..second
                },
            ],
        )
        .await
        .expect("read historical facts without live data");
    assert_eq!(lookup.live_generation, None);
    let [
        FileEvidence::Verified(first),
        FileEvidence::Verified(second),
        FileEvidence::Missing,
    ] = lookup.files.as_slice()
    else {
        panic!("an old receipt must not invent a missing job: {lookup:?}");
    };
    assert_eq!(
        (first.receipt.transfer_id, first.input_binary_id, first.job),
        (id, 10, Some(job))
    );
    assert_eq!(
        (
            second.receipt.transfer_id,
            second.input_binary_id,
            second.job
        ),
        (id, 11, None)
    );
    drop(conn);
    fixture.close().await;
}
