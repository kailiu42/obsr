use obsr_db::sign::{SignedFile, SignedFormat, SignedOutputs};

use super::*;

const ARCH_PACKAGE: &str = "app-1-1-x86_64.pkg.tar.zst";
const ARCH_SIGNATURE: &str = "app-1-1-x86_64.pkg.tar.zst.sig";
const ARCH_FULL_NAME: &str = "app.pkg.tar.zst";
const SIGNATURE_SHA: &str = "3333333333333333333333333333333333333333333333333333333333333333";
const NEW_SIGNATURE_SHA: &str = "4444444444444444444444444444444444444444444444444444444444444444";
const FINGERPRINT: &str = "1234567890123456789012345678901234567890";
const SIGNATURE_SIZE: u64 = 70;
const SIGN_ATTEMPT: i32 = 1;

#[tokio::test]
async fn arch_release_rejects_either_half_of_a_winning_pair() {
    let fixture = arch_fixture(CompanionOrigin::SameBuild).await;
    let pool = fixture.pool();
    for filename in [ARCH_PACKAGE, ARCH_SIGNATURE] {
        let mut plan = fixture.plan.clone();
        plan.inputs[0]
            .files
            .retain(|file| file.filename.as_str() == filename);
        let lease = register_and_claim(pool, &plan).await;
        let receipts = arch_receipts(&plan, &lease);
        assert!(
            matches!(
                PgTransfers.verify(pool, &lease, &receipts).await,
                Err(TransferError::InvalidInput)
            ),
            "accepted an incomplete Arch result containing only {filename}"
        );
        assert!(matches!(
            PgTransfers.commit(pool, &lease).await,
            Err(TransferError::Conflict)
        ));
        assert_no_release_import(pool, &fixture).await;
    }
    fixture.db.close().await;
}

#[tokio::test]
async fn arch_release_rejects_a_signature_from_another_build() {
    let fixture = arch_fixture(CompanionOrigin::OtherBuild).await;
    let pool = fixture.pool();
    let lease = register_and_claim(pool, &fixture.plan).await;
    let receipts = arch_receipts(&fixture.plan, &lease);
    PgTransfers
        .verify(pool, &lease, &receipts)
        .await
        .expect("receipt has both filenames and matches the selected rows");
    assert!(matches!(
        PgTransfers.commit(pool, &lease).await,
        Err(TransferError::Conflict)
    ));
    assert_no_release_import(pool, &fixture).await;
    fixture.db.close().await;
}

#[tokio::test]
async fn arch_release_copies_a_winning_pair_without_a_new_signing_policy() {
    let fixture = arch_fixture(CompanionOrigin::SameBuild).await;
    let pool = fixture.pool();
    let lease = register_and_claim(pool, &fixture.plan).await;
    let receipts = arch_receipts(&fixture.plan, &lease);
    PgTransfers
        .verify(pool, &lease, &receipts)
        .await
        .expect("verify the inherited Arch package and signature");
    PgTransfers
        .commit(pool, &lease)
        .await
        .expect("commit the inherited pair");
    assert_arch_import(&fixture, SIGNATURE_SHA).await;
    fixture.db.close().await;
}

#[tokio::test]
async fn arch_release_accepts_a_new_signature_derived_from_the_package() {
    let mut fixture = arch_fixture(CompanionOrigin::SameBuild).await;
    fixture.plan.inputs[0]
        .files
        .retain(|file| file.filename.as_str() == ARCH_PACKAGE);
    let policy: Sha256 = SELECTION.parse().expect("valid policy digest");
    for destination in &mut fixture.plan.targets {
        destination.policy_digest = Some(policy.clone());
    }

    let pool = fixture.pool();
    let lease = register_and_claim(pool, &fixture.plan).await;
    let mut receipts = arch_receipts(&fixture.plan, &lease);
    for receipt in &mut receipts {
        let package = &receipt.files[0];
        let signed = signed_outputs(package.sha256.as_str(), NEW_SIGNATURE_SHA);
        receipt.files.push(OutputFile {
            binary_id: package.binary_id,
            filename: ARCH_SIGNATURE.parse().expect("valid signature filename"),
            sha256: signed.files[0].sha256.clone(),
            size: signed.files[0].size,
        });
        receipt.signature = Some(Signature {
            policy_digest: policy.clone(),
            fingerprint: FINGERPRINT.to_owned(),
            sign_attempt: SIGN_ATTEMPT,
            signed_outputs: Some(signed),
        });
    }
    PgTransfers
        .verify(pool, &lease, &receipts)
        .await
        .expect("verify the new signature and its source package");
    PgTransfers
        .commit(pool, &lease)
        .await
        .expect("commit the re-signed pair");
    assert_arch_import(&fixture, NEW_SIGNATURE_SHA).await;
    fixture.db.close().await;
}

enum CompanionOrigin {
    SameBuild,
    OtherBuild,
}

async fn arch_fixture(companion: CompanionOrigin) -> Fixture {
    let mut fixture = Fixture::start().await;
    let input = &fixture.plan.inputs[0];
    let target = target(input.repository_id);
    let producer = Producer::Package(input.producer.clone());
    let mut tx = fixture
        .pool()
        .begin()
        .await
        .expect("begin signed build fixture");
    let build = seed_signed_build(&mut tx, target.repository_id, "arch-primary", SHA).await;
    let signature_build = match companion {
        CompanionOrigin::SameBuild => build,
        // Same published filename, but the second build signed different bytes.
        CompanionOrigin::OtherBuild => {
            seed_signed_build(&mut tx, target.repository_id, "arch-other", SELECTION).await
        }
    };
    let package = rpm(ARCH_PACKAGE, build);
    let signature = BinaryFile {
        filename: ARCH_SIGNATURE.parse().expect("valid signature filename"),
        kind: BinaryKind::Other,
        sha256: SIGNATURE_SHA.parse().expect("valid signature digest"),
        size: SIGNATURE_SIZE,
        mtime: package.mtime,
        origin: signature_build,
    };
    let generation = PgBinaries
        .replace_package_results(&mut tx, &target, &producer, &[package, signature], None)
        .await
        .expect("index archive and detached signature");
    let files = PgBinaries
        .list_package(&mut tx, &target, &producer)
        .await
        .expect("read indexed Arch pair");
    let ids: Vec<_> = files.iter().map(|binary| binary.id).collect();
    seed_provenance(&mut tx, input.package_id, &ids).await;
    tx.commit().await.expect("commit signed source fixture");
    fixture.plan.inputs[0].generation = generation;
    fixture.plan.inputs[0].files = files
        .into_iter()
        .map(|binary| InputFile {
            binary_id: binary.id,
            filename: binary.file.filename,
            sha256: binary.file.sha256,
        })
        .collect();
    fixture
}

async fn seed_signed_build(
    tx: &mut PgTransaction<'_>,
    repository_id: i64,
    job_name: &str,
    package_sha: &str,
) -> BinaryOrigin {
    let manifest = json!([{"name": ARCH_PACKAGE, "size": SIZE, "sha256": package_sha, "md5": MD5}]);
    let signed = serde_json::to_value(signed_outputs(package_sha, SIGNATURE_SHA))
        .expect("encode winning signing outputs");
    let job: i64 = sqlx::query_scalar(
        "WITH job AS (
             INSERT INTO build_jobs (
                 repository_id, arch, package_name, repo_shard_id, job_name, srcmd5, rev, versrel,
                 bcnt, buildinfo, epoch, state, attempt, result, finished_at, sign,
                 manifest, manifest_digest, committed_lease_id, committed_at
             )
             SELECT repository_id, arch, package_name, repo_shard_id, $2, srcmd5, rev, versrel,
                    bcnt, buildinfo, epoch + 1, 'done', attempt, 'succeeded', now(), true,
                    $3::jsonb, sha256(convert_to($3::jsonb::text, 'UTF8')),
                    nextval('build_job_lease_seq'), now()
             FROM build_jobs WHERE repository_id = $1 AND job_name = 'job'
             RETURNING id, attempt, repo_shard_id
         )
         INSERT INTO sign_tasks (
             job_id, job_attempt, repo_shard_id, state, attempt, key_fingerprint, finished_at,
             signed_outputs
         )
         SELECT id, attempt, repo_shard_id, 'succeeded', $4, $5, now(), $6 FROM job
         RETURNING job_id",
    )
    .bind(repository_id)
    .bind(job_name)
    .bind(manifest)
    .bind(SIGN_ATTEMPT)
    .bind(FINGERPRINT)
    .bind(signed)
    .fetch_one(&mut **tx)
    .await
    .expect("store a successful Arch job and its winning signer output");
    BinaryOrigin::Job {
        id: JobId::new(job),
        attempt: Attempt::new(ATTEMPT.cast_unsigned()),
    }
}

fn signed_outputs(package_sha: &str, signature_sha: &str) -> SignedOutputs {
    SignedOutputs {
        version: 1,
        format: SignedFormat::Arch,
        sign_attempt: SIGN_ATTEMPT,
        files: vec![SignedFile {
            source_name: ARCH_PACKAGE.to_owned(),
            source_sha256: package_sha.parse().expect("valid package digest"),
            name: ARCH_SIGNATURE.to_owned(),
            size: SIGNATURE_SIZE,
            sha256: signature_sha.parse().expect("valid signature digest"),
        }],
    }
}

fn arch_receipts(plan: &TransferPlan, lease: &Lease) -> Vec<Receipt> {
    let files = &plan.inputs[0].files;
    plan.targets
        .iter()
        .map(|target| Receipt {
            transfer_id: lease.id,
            attempt: lease.attempt,
            repository_id: target.repository_id,
            arch: target.arch.clone(),
            producer: target.producer.clone(),
            signature: None,
            files: files
                .iter()
                .map(|file| OutputFile {
                    binary_id: file.binary_id,
                    filename: file.filename.clone(),
                    sha256: file.sha256.clone(),
                    size: if file.filename.as_str() == ARCH_SIGNATURE {
                        SIGNATURE_SIZE
                    } else {
                        SIZE
                    },
                })
                .collect(),
            full: files
                .iter()
                .find(|file| file.filename.as_str() == ARCH_PACKAGE)
                .map(|file| Selection::Output {
                    name: ARCH_FULL_NAME.parse().expect("valid Arch :full name"),
                    filename: file.filename.clone(),
                })
                .into_iter()
                .collect(),
        })
        .collect()
}

async fn assert_arch_import(fixture: &Fixture, signature_sha: &str) {
    let pool = fixture.pool();
    let mut conn = pool.acquire().await.expect("read committed Arch targets");
    for destination in &fixture.plan.targets {
        let files = PgBinaries
            .list_package(
                &mut conn,
                &target(destination.repository_id),
                &Producer::Package(destination.producer.clone()),
            )
            .await
            .expect("read imported Arch package and signature");
        let [package, signature] = files.as_slice() else {
            panic!("destination must contain exactly one Arch pair: {files:?}");
        };
        assert_eq!(package.file.filename.as_str(), ARCH_PACKAGE);
        assert_eq!(package.file.sha256.as_str(), SHA);
        assert_eq!(signature.file.filename.as_str(), ARCH_SIGNATURE);
        assert_eq!(signature.file.sha256.as_str(), signature_sha);
        assert_eq!(signature.file.size, SIGNATURE_SIZE);
        assert_eq!(signature.file.origin, package.file.origin);
    }
    drop(conn);
    assert_eq!(event_payloads(pool, "artifact.transferred").await.len(), 1);
    assert_eq!(
        event_payloads(pool, "repo.finished").await.len(),
        fixture.plan.targets.len()
    );
}
