#![cfg(feature = "testing")]

use std::slice;
use std::time::Duration;

use obsr_db::build::binaries::{
    Binary, BinaryDeps, BinaryFile, BinaryKind, BinaryOrigin, BinaryPackage, BinaryRepository,
    PgBinaries,
};
use obsr_db::build::jobs::{
    BuildImport, BuildJobRepository, BuildJobSelector, CommitStatus, JobAttempt, JobLease,
    NewBuildJob, PgBuildJobQueue, PgBuildJobs, ResultFile,
};
use obsr_db::build::provenance::{BinaryEvidence, PgBinaryProvenance, ProvenanceMatch};
use obsr_db::build::{BuildError, SchedulerEpoch, Target};
use obsr_db::dispatch::DispatchQueue;
use obsr_db::leader::{LeaderElector, Leadership};
use obsr_db::sign::{
    PgSignTaskQueue, SignCompletion, SignDeferral, SignOutcome, SignedFile, SignedFormat,
    SignedOutputs,
};
use obsr_db::testing::TestDb;
use obsr_db::{migrate, pool::Db};
use obsr_model::types::{
    Attempt, BuildOutcome, JobId, Md5, MultibuildName, Producer, Sha256, SrcMd5,
};
use sqlx::PgTransaction;
use sqlx::migrate::Migrator;
use time::OffsetDateTime;

const LEASE: Duration = Duration::from_secs(30);
const MD5: &str = "900150983cd24fb0d6963f7d28e17f72";
const ORIGINAL_SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const SIGNED_SHA: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
const RPM: &str = "example-1-1.noarch.rpm";

#[tokio::test]
async fn import_proves_local_flavors_and_verifies_each_snapshot_field() {
    use ProvenanceMatch::{Mismatch, Missing, Verified};

    let fixture = Fixture::start().await;
    let owner = fixture.package(fixture.build_project, "example").await;
    let producer = "example:debug".parse().expect("valid flavor");
    let (job, binary) = fixture.build_and_import(&producer, owner).await;
    let evidence = fixture.evidence(&binary, job);
    let other_repository = Target {
        repository_id: fixture.other_repo,
        ..fixture.target.clone()
    };
    let other_arch = Target {
        arch: "aarch64".parse().expect("valid architecture"),
        ..fixture.target.clone()
    };
    let base = "example".parse().expect("valid base producer");
    let other_sha = SIGNED_SHA.parse().expect("valid different SHA-256");
    let verified = Verified {
        package_id: owner,
        job,
    };
    let cases = [
        ("exact match", evidence, verified),
        (
            "repository",
            BinaryEvidence {
                target: &other_repository,
                ..evidence
            },
            Mismatch,
        ),
        (
            "architecture",
            BinaryEvidence {
                target: &other_arch,
                ..evidence
            },
            Mismatch,
        ),
        (
            "no old proof",
            BinaryEvidence {
                binary_id: i64::MAX,
                ..evidence
            },
            Missing,
        ),
        (
            "full producer, not just its base",
            BinaryEvidence {
                producer: &base,
                ..evidence
            },
            Mismatch,
        ),
        (
            "SHA-256",
            BinaryEvidence {
                sha256: &other_sha,
                ..evidence
            },
            Mismatch,
        ),
        (
            "size",
            BinaryEvidence {
                size: evidence.size + 1,
                ..evidence
            },
            Mismatch,
        ),
        (
            "job ID",
            BinaryEvidence {
                job: Some(JobAttempt {
                    id: JobId::new(job.id.get() + 1),
                    ..job
                }),
                ..evidence
            },
            Mismatch,
        ),
        (
            "job attempt",
            BinaryEvidence {
                job: Some(next_attempt(job)),
                ..evidence
            },
            Mismatch,
        ),
        (
            "v1 evidence without job fields",
            BinaryEvidence {
                job: None,
                ..evidence
            },
            verified,
        ),
    ];
    let actual = fixture.verify(&cases.map(|(_, facts, _)| facts)).await;
    assert_eq!(actual.len(), cases.len(), "one answer per request");
    for (got, (name, _, wanted)) in actual.into_iter().zip(cases) {
        assert_eq!(got, wanted, "{name}");
    }
    fixture.close().await;
}

#[tokio::test]
async fn generated_packages_bind_their_full_source_name_not_the_container() {
    let fixture = Fixture::start().await;
    for container in ["_product", "_patchinfo"] {
        let name = format!("{container}:edition");
        let producer = name.parse().expect("valid generated producer");
        let parent = fixture.package(fixture.build_project, container).await;
        let owner = fixture.package(fixture.build_project, &name).await;
        let mut tx = fixture.begin().await;
        assert!(matches!(
            PgBuildJobs
                .create_with_producer(&mut tx, &fixture.epoch, fixture.job(&producer), parent)
                .await,
            Err(BuildError::InvalidInput)
        ));
        tx.rollback().await.expect("roll back rejected admission");

        let (job, binary) = fixture.build_and_import(&producer, owner).await;
        assert_eq!(
            fixture.verify(&[fixture.evidence(&binary, job)]).await,
            [ProvenanceMatch::Verified {
                package_id: owner,
                job,
            }],
            "proof for {name} must not name its generating container"
        );
    }
    fixture.close().await;
}

#[tokio::test]
async fn cross_project_owner_survives_name_reuse_binary_replacement_and_job_purge() {
    let fixture = Fixture::start().await;
    fixture.package(fixture.build_project, "example").await;
    let old_owner = fixture.package(fixture.source_project, "example").await;
    let producer = "example:linked".parse().expect("valid flavor");
    let staged = worker_file(RPM);
    let old_job = fixture
        .finish(fixture.schedule(&producer, old_owner, false).await, &staged)
        .await;

    sqlx::query("UPDATE packages SET deleted_at = now() WHERE id = $1")
        .bind(old_owner)
        .execute(fixture.db().pool())
        .await
        .expect("delete the bound package before importing the old attempt");
    let new_owner = fixture.package(fixture.source_project, "example").await;
    assert_ne!(
        new_owner, old_owner,
        "the recreated source has a new identity"
    );

    let mut tx = fixture.begin().await;
    assert!(matches!(
        PgBuildJobs
            .create_with_producer(&mut tx, &fixture.epoch, fixture.job(&producer), old_owner)
            .await,
        Err(BuildError::InvalidInput)
    ));
    tx.rollback().await.expect("roll back rejected admission");

    let old_file = binary_file(old_job, &staged.name, staged.sha256, staged.size);
    let old_binary = fixture.import(old_job, &old_file).await;
    let mut tx = fixture.begin().await;
    assert_eq!(
        PgBuildJobs
            .purge_terminal(&mut tx, OffsetDateTime::now_utc() + LEASE)
            .await
            .expect("purge the completed old job"),
        1
    );
    tx.commit().await.expect("commit job purge");

    let (new_job, new_binary) = fixture.build_and_import(&producer, new_owner).await;
    assert_ne!(
        old_binary.id, new_binary.id,
        "replacement has a new binary ID"
    );
    assert_eq!(
        fixture
            .verify(&[
                fixture.evidence(&old_binary, old_job),
                fixture.evidence(&new_binary, new_job),
            ])
            .await,
        [
            ProvenanceMatch::Verified {
                package_id: old_owner,
                job: old_job,
            },
            ProvenanceMatch::Verified {
                package_id: new_owner,
                job: new_job,
            },
        ],
        "neither the local same-name package nor the recreated package owns the old binary"
    );
    fixture.close().await;
}

#[tokio::test]
async fn a_successful_bound_import_is_atomic_and_retry_settlement_is_fenced() {
    let fixture = Fixture::start().await;
    let owner = fixture.package(fixture.build_project, "example").await;
    let producer = "example".parse().expect("valid producer");
    let staged = worker_file(RPM);
    let job = fixture
        .finish(fixture.schedule(&producer, owner, false).await, &staged)
        .await;
    let file = binary_file(job, &staged.name, staged.sha256, staged.size);
    let files = slice::from_ref(&file);

    let mut tx = fixture.begin().await;
    let import = fixture.claim_import(&mut tx, job).await;
    assert!(matches!(
        PgBuildJobs.mark_imported(&mut tx, import.job).await,
        Err(BuildError::Conflict)
    ));
    assert!(matches!(
        PgBuildJobs
            .mark_imported_with_files(&mut tx, next_attempt(import.job), files)
            .await,
        Err(BuildError::InvalidTransition)
    ));
    assert!(matches!(
        PgBuildJobs
            .mark_imported_with_files(&mut tx, import.job, files)
            .await,
        Err(BuildError::Conflict)
    ));
    let discarded = fixture.replace(&mut tx, &producer, &file).await;
    assert!(matches!(
        PgBuildJobs
            .mark_imported_with_files(&mut tx, import.job, &[])
            .await,
        Err(BuildError::Conflict)
    ));
    let mut wrong_file = file.clone();
    wrong_file.sha256 = SIGNED_SHA.parse().expect("valid different SHA-256");
    assert!(matches!(
        PgBuildJobs
            .mark_imported_with_files(&mut tx, import.job, &[wrong_file])
            .await,
        Err(BuildError::Conflict)
    ));
    PgBuildJobs
        .mark_imported_with_files(&mut tx, import.job, files)
        .await
        .expect("finish import while keeping its transaction open");
    tx.rollback()
        .await
        .expect("roll back the successful import");

    let mut first = fixture.begin().await;
    let import = fixture.claim_import(&mut first, job).await;
    assert!(
        PgBinaries
            .list_package(&mut first, &fixture.target, &discarded.package)
            .await
            .expect("read the rolled back index")
            .is_empty()
    );
    assert_eq!(
        fixture.verify(&[fixture.evidence(&discarded, job)]).await,
        [ProvenanceMatch::Missing],
        "rolling back the binary also rolls back its proof"
    );
    assert_eq!(fixture.settlement_counts(job).await, (0, 0));

    let binary = fixture.replace(&mut first, &producer, &file).await;
    let mut retry = fixture.begin().await;
    let (rejected, settled) = tokio::join!(
        async {
            let result = PgBuildJobs
                .mark_imported_with_files(&mut retry, import.job, files)
                .await;
            retry
                .rollback()
                .await
                .expect("release the retry transaction");
            result
        },
        async {
            let result = PgBuildJobs
                .mark_imported_with_files(&mut first, import.job, files)
                .await;
            first.commit().await.expect("commit the claimed import");
            result
        }
    );
    settled.expect("the claimant settles the import");
    assert!(matches!(
        rejected,
        Err(BuildError::Fenced | BuildError::InvalidTransition)
    ));
    assert_eq!(fixture.settlement_counts(job).await, (1, 1));
    assert_eq!(
        fixture.verify(&[fixture.evidence(&binary, job)]).await,
        [ProvenanceMatch::Verified {
            package_id: owner,
            job,
        }]
    );
    fixture.close().await;
}

#[tokio::test]
async fn signed_apk_proves_the_final_digest_with_the_build_attempt() {
    let fixture = Fixture::start().await;
    let owner = fixture.package(fixture.build_project, "example").await;
    let producer = "example".parse().expect("valid producer");
    let staged = worker_file("example-1-r0.apk");
    let job = fixture
        .finish(fixture.schedule(&producer, owner, true).await, &staged)
        .await;
    let signer = PgSignTaskQueue::new(fixture.db());
    let [first]: [_; 1] = signer
        .claim(&fixture.shard, 1, LEASE, "first-signer")
        .await
        .expect("claim first signing attempt")
        .try_into()
        .expect("one first signing task");
    signer
        .defer(&first, SignDeferral::Shutdown)
        .await
        .expect("return the first signing attempt");
    let [winner]: [_; 1] = signer
        .claim(&fixture.shard, 1, LEASE, "second-signer")
        .await
        .expect("claim replacement signing attempt")
        .try_into()
        .expect("one replacement signing task");
    let sign_attempt = Attempt::new(
        winner
            .attempt
            .number()
            .try_into()
            .expect("positive attempt"),
    );
    assert_ne!(job.attempt, sign_attempt);
    let outputs = SignedOutputs {
        version: 1,
        format: SignedFormat::Apk,
        sign_attempt: winner.attempt.number(),
        files: vec![SignedFile {
            source_name: staged.name.clone(),
            source_sha256: staged.sha256.clone(),
            name: staged.name.clone(),
            size: staged.size + 7,
            sha256: SIGNED_SHA.parse().expect("valid final SHA-256"),
        }],
    };
    assert_eq!(
        signer
            .complete(
                &winner,
                SignOutcome::SucceededWithOutputs {
                    key_fingerprint: "0123456789abcdef0123456789abcdef01234567",
                    outputs: &outputs,
                },
            )
            .await
            .expect("complete winning signing attempt"),
        SignCompletion::Succeeded
    );

    let mut tx = fixture.begin().await;
    let import = fixture.claim_import(&mut tx, job).await;
    let signed = &import
        .signed_outputs(SignedFormat::Apk)
        .expect("read winning signed outputs")
        .files[0];
    let file = binary_file(import.job, &signed.name, signed.sha256.clone(), signed.size);
    let binary = fixture.replace(&mut tx, &producer, &file).await;
    PgBuildJobs
        .mark_imported_with_files(&mut tx, import.job, slice::from_ref(&file))
        .await
        .expect("settle the final signed file");
    tx.commit().await.expect("commit signed import");

    let evidence = fixture.evidence(&binary, job);
    assert_eq!(
        fixture
            .verify(&[
                evidence,
                BinaryEvidence {
                    sha256: &staged.sha256,
                    ..evidence
                },
                BinaryEvidence {
                    job: Some(JobAttempt {
                        attempt: sign_attempt,
                        ..job
                    }),
                    ..evidence
                },
            ])
            .await,
        [
            ProvenanceMatch::Verified {
                package_id: owner,
                job,
            },
            ProvenanceMatch::Mismatch,
            ProvenanceMatch::Mismatch,
        ]
    );
    fixture.close().await;
}

#[tokio::test]
async fn upgrade_preserves_legacy_binaries_without_attributing_them() {
    static MIGRATOR: Migrator = sqlx::migrate!("./migrations");
    const BEFORE_PROVENANCE: i64 = 20261215130112;

    let test = TestDb::empty().await;
    MIGRATOR
        .run_to(BEFORE_PROVENANCE, test.db().pool())
        .await
        .expect("install the schema without provenance");
    let fixture = Fixture::with_db(test).await;
    fixture.package(fixture.build_project, "example").await;
    let producer = "example".parse().expect("valid producer");
    // Use legacy writes while the fixture is on the pre-provenance schema.
    let id = JobId::new(
        sqlx::query_scalar(
            "INSERT INTO build_jobs (
                 repository_id, arch, package_name, repo_shard_id, job_name, srcmd5,
                 versrel, bcnt, buildinfo, epoch, meta, meta_md5
             ) VALUES ($1, $2, 'example', $3, 'example', $4, '1-1', 1, '<buildinfo/>', $5, $6, $7)
             RETURNING id",
        )
        .bind(fixture.target.repository_id)
        .bind(fixture.target.arch.as_str())
        .bind(fixture.shard)
        .bind(fixture.srcmd5.as_str())
        .bind(fixture.epoch.epoch)
        .bind("abc\n")
        .bind(fixture.meta_md5.as_str())
        .fetch_one(fixture.db().pool())
        .await
        .expect("schedule without a producer ID on the old schema"),
    );
    let lease_id = sqlx::query_scalar::<_, i64>(
        "UPDATE build_jobs SET state = 'dispatched', attempt = 1,
             lease_id = nextval('build_job_lease_seq'), lease_expires_at = now() + interval '1 minute',
             session_id = 'provenance-worker-session', worker_id = 'worker', host_arch = arch,
             dispatched_at = now()
         WHERE id = $1 RETURNING lease_id",
    )
    .bind(id.get())
    .fetch_one(fixture.db().pool())
    .await
    .expect("dispatch build on the old schema");
    let lease = JobLease::from_wire(
        id.get().try_into().expect("positive job ID"),
        1,
        lease_id.try_into().expect("positive lease ID"),
    )
    .expect("legacy assignment token");
    let staged = worker_file(RPM);
    let job = lease.job;
    let mut tx = fixture.begin().await;
    // The current commit path requires retry state, which this schema predates.
    let finished = sqlx::query(
        "UPDATE build_jobs
         SET state = 'finished', result = 'succeeded', manifest = $3,
             manifest_digest = sha256(convert_to(
                 jsonb_build_array('succeeded'::text, $3::jsonb)::text, 'UTF8')),
             committed_lease_id = lease_id, committed_at = statement_timestamp(),
             finished_at = statement_timestamp(), updated_at = statement_timestamp(),
             lease_id = NULL, session_id = NULL, lease_expires_at = NULL
         WHERE id = $1 AND lease_id = $2",
    )
    .bind(id.get())
    .bind(lease_id)
    .bind(serde_json::json!([staged]))
    .execute(&mut *tx)
    .await
    .expect("finish the build on the old schema");
    assert_eq!(finished.rows_affected(), 1);
    let file = binary_file(job, &staged.name, staged.sha256, staged.size);
    let legacy = fixture.replace(&mut tx, &producer, &file).await;
    tx.commit()
        .await
        .expect("commit a binary on the old schema");

    migrate::run(fixture.db())
        .await
        .expect("upgrade the schema with legacy binary and job rows");
    let mut tx = fixture.begin().await;
    assert_eq!(
        PgBinaries
            .list_package(&mut tx, &fixture.target, &legacy.package)
            .await
            .expect("read the upgraded binary index")
            .as_slice(),
        slice::from_ref(&legacy)
    );
    assert_eq!(
        PgBinaryProvenance
            .verify(&mut tx, &[fixture.evidence(&legacy, job)])
            .await
            .expect("verify the pre-upgrade binary"),
        [ProvenanceMatch::Missing]
    );
    let import = fixture.claim_import(&mut tx, job).await;
    PgBuildJobs
        .mark_imported(&mut tx, import.job)
        .await
        .expect("settle a legacy job without creating proof");
    tx.commit().await.expect("commit legacy settlement");
    assert_eq!(
        fixture.verify(&[fixture.evidence(&legacy, job)]).await,
        [ProvenanceMatch::Missing],
        "a current same-name package and surviving job are not provenance"
    );
    fixture.close().await;
}

struct Fixture {
    test: TestDb,
    target: Target,
    shard: i64,
    build_project: i64,
    source_project: i64,
    other_repo: i64,
    epoch: SchedulerEpoch,
    leader: Leadership,
    srcmd5: SrcMd5,
    meta_md5: Md5,
}

impl Fixture {
    async fn start() -> Self {
        Self::with_db(TestDb::start().await).await
    }

    async fn with_db(test: TestDb) -> Self {
        let (repository_id, shard, build_project, source_project, other_repo) =
            sqlx::query_as::<_, (i64, i64, i64, i64, i64)>(
                "WITH shards AS (
                     INSERT INTO storage_shards (kind, name, internal_url, external_url)
                     VALUES ('src', 'source', 'http://src.test', 'https://src.test'),
                            ('repo', 'results', 'http://repo.test', 'https://repo.test')
                     RETURNING id, kind
                 ), projects AS (
                     INSERT INTO projects (name, src_shard_id, repo_shard_id)
                     SELECT name, s.id, r.id FROM shards s, shards r, (VALUES ('Build'), ('Source')) p(name)
                     WHERE s.kind = 'src' AND r.kind = 'repo'
                     RETURNING id, name, repo_shard_id
                 ), repos AS (
                     INSERT INTO repositories (project_id, name)
                     SELECT id, 'standard' FROM projects RETURNING id, project_id
                 )
                 SELECT b.id, bp.repo_shard_id, bp.id, sp.id, s.id
                 FROM projects bp JOIN repos b ON b.project_id = bp.id,
                      projects sp JOIN repos s ON s.project_id = sp.id
                 WHERE bp.name = 'Build' AND sp.name = 'Source'",
            )
            .fetch_one(test.db().pool())
            .await
            .expect("create target and source projects");
        let leader = LeaderElector::new(test.db())
            .acquire("scheduler:x86_64", "provenance-test")
            .await
            .expect("elect scheduler")
            .expect("become scheduler");
        let target = Target {
            repository_id,
            arch: "x86_64".parse().expect("valid architecture"),
        };
        Self {
            test,
            epoch: SchedulerEpoch {
                arch: target.arch.clone(),
                epoch: leader.epoch(),
            },
            target,
            shard,
            build_project,
            source_project,
            other_repo,
            leader,
            srcmd5: MD5.parse().expect("valid source checksum"),
            meta_md5: MD5.parse().expect("valid meta checksum"),
        }
    }

    fn db(&self) -> &Db {
        self.test.db()
    }

    async fn close(self) {
        drop(self.leader);
        self.test.close().await;
    }

    async fn begin(&self) -> PgTransaction<'_> {
        self.db().pool().begin().await.expect("begin transaction")
    }

    async fn package(&self, project: i64, name: &str) -> i64 {
        sqlx::query_scalar("INSERT INTO packages (project_id, name) VALUES ($1, $2) RETURNING id")
            .bind(project)
            .bind(name)
            .fetch_one(self.db().pool())
            .await
            .expect("create source package")
    }

    fn job<'a>(&'a self, producer: &'a MultibuildName) -> NewBuildJob<'a> {
        NewBuildJob {
            recipe_type: None,
            recipe_max_jobs: None,
            target: &self.target,
            package_name: producer,
            job_name: producer.as_str(),
            srcmd5: &self.srcmd5,
            verifymd5: None,
            meta: "abc\n",
            meta_md5: &self.meta_md5,
            rev: None,
            versrel: "1-1",
            bcnt: 1,
            reason: None,
            buildinfo: "<buildinfo/>",
            sign: false,
            dispatch_score: 0.0,
        }
    }

    async fn schedule(&self, producer: &MultibuildName, owner: i64, sign: bool) -> JobId {
        let mut tx = self.begin().await;
        let id = PgBuildJobs
            .create_with_producer(
                &mut tx,
                &self.epoch,
                NewBuildJob {
                    sign,
                    ..self.job(producer)
                },
                owner,
            )
            .await
            .expect("schedule a job with an explicit source owner");
        tx.commit().await.expect("commit bound job");
        id
    }

    async fn finish(&self, id: JobId, file: &ResultFile) -> JobAttempt {
        let [claim]: [_; 1] = PgBuildJobQueue::new(self.db())
            .claim(
                &BuildJobSelector {
                    worker_incarnation: None,
                    host_arch: self.target.arch.clone(),
                    arch: self.target.arch.clone(),
                    session_id: "provenance-worker-session".into(),
                },
                1,
                LEASE,
                "worker",
            )
            .await
            .expect("claim scheduled build")
            .try_into()
            .expect("one build job");
        let lease = claim.item.lease;
        assert_eq!(lease.job.id, id);
        self.submit_result(lease, file).await
    }

    async fn submit_result(&self, lease: JobLease, file: &ResultFile) -> JobAttempt {
        let mut tx = self.begin().await;
        assert_eq!(
            PgBuildJobs
                .commit_result(
                    &mut tx,
                    lease,
                    &BuildOutcome::Succeeded,
                    slice::from_ref(file),
                )
                .await
                .expect("accept worker results"),
            CommitStatus::Accepted
        );
        tx.commit().await.expect("commit finished build");
        lease.job
    }

    async fn claim_import(&self, tx: &mut PgTransaction<'_>, job: JobAttempt) -> BuildImport {
        let [import]: [_; 1] = PgBuildJobs
            .claim_imports(tx, self.shard, 1)
            .await
            .expect("claim ready results")
            .try_into()
            .expect("one ready build attempt");
        assert_eq!(import.job, job);
        import
    }

    async fn replace(
        &self,
        tx: &mut PgTransaction<'_>,
        producer: &MultibuildName,
        file: &BinaryFile,
    ) -> Binary {
        let producer = Producer::Package(producer.clone());
        PgBinaries
            .replace_package_results(tx, &self.target, &producer, slice::from_ref(file), None)
            .await
            .expect("replace indexed package results");
        PgBinaries
            .find_file(tx, &self.target, &producer, &file.filename)
            .await
            .expect("read indexed file")
            .expect("the file was indexed")
    }

    async fn import(&self, job: JobAttempt, file: &BinaryFile) -> Binary {
        let mut tx = self.begin().await;
        let import = self.claim_import(&mut tx, job).await;
        assert_eq!(import.target, self.target);
        let binary = self.replace(&mut tx, &import.package_name, file).await;
        PgBuildJobs
            .mark_imported_with_files(&mut tx, import.job, slice::from_ref(file))
            .await
            .expect("settle indexed files");
        tx.commit().await.expect("commit import and proof");
        binary
    }

    async fn build_and_import(
        &self,
        producer: &MultibuildName,
        owner: i64,
    ) -> (JobAttempt, Binary) {
        let staged = worker_file(RPM);
        let job = self
            .finish(self.schedule(producer, owner, false).await, &staged)
            .await;
        let file = binary_file(job, &staged.name, staged.sha256, staged.size);
        (job, self.import(job, &file).await)
    }

    fn evidence<'a>(&'a self, binary: &'a Binary, job: JobAttempt) -> BinaryEvidence<'a> {
        BinaryEvidence {
            binary_id: binary.id,
            producer: binary.package.as_package().expect("built file"),
            target: &self.target,
            sha256: &binary.file.sha256,
            size: binary.file.size,
            job: Some(job),
        }
    }

    async fn verify(&self, evidence: &[BinaryEvidence<'_>]) -> Vec<ProvenanceMatch> {
        let mut conn = self.db().pool().acquire().await.expect("acquire reader");
        PgBinaryProvenance
            .verify(&mut conn, evidence)
            .await
            .expect("verify binary provenance")
    }

    async fn settlement_counts(&self, job: JobAttempt) -> (i64, i64) {
        sqlx::query_as(
            "SELECT (SELECT count(*) FROM build_job_history WHERE job_id = $1),
                    (SELECT count(*) FROM events WHERE kind = 'build.finished'
                        AND payload->>'job_id' = $1::bigint::text)",
        )
        .bind(job.id.get())
        .fetch_one(self.db().pool())
        .await
        .expect("count history and outbox entries for this import")
    }
}

fn next_attempt(job: JobAttempt) -> JobAttempt {
    JobAttempt {
        attempt: Attempt::new(job.attempt.get() + 1),
        ..job
    }
}

fn worker_file(name: &str) -> ResultFile {
    ResultFile {
        name: name.into(),
        size: 41,
        md5: MD5.parse().expect("valid staged MD5"),
        sha256: ORIGINAL_SHA.parse().expect("valid staged SHA-256"),
    }
}

fn binary_file(job: JobAttempt, name: &str, sha256: Sha256, size: u64) -> BinaryFile {
    BinaryFile {
        filename: name.parse().expect("valid binary filename"),
        kind: BinaryKind::Package(Box::new(BinaryPackage {
            name: "example".into(),
            epoch: 0,
            version: "1".into(),
            release: "1".into(),
            arch: "noarch".parse().expect("valid package arch"),
            hdrmd5: MD5.parse().expect("valid package MD5"),
            deps: BinaryDeps::default(),
        })),
        sha256,
        size,
        mtime: OffsetDateTime::UNIX_EPOCH,
        origin: BinaryOrigin::Job {
            id: job.id,
            attempt: job.attempt,
        },
    }
}
