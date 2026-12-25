use std::os::unix::fs::symlink;

use obsr_db::sign::{SignOutcome, SignedFile, SignedFormat, SignedOutputs};

use super::*;
use crate::tests::FULL_NAME;
use crate::tests::signing::apk::APK;

#[derive(Debug, Clone, Copy)]
enum Tamper {
    MissingWinner,
    Symlink,
    WrongMapping,
    DifferentSignatureBytes,
    ValidSignatureForDifferentInput,
    ReplacedSourceAndSignature,
    RetiredKey,
}

#[tokio::test]
async fn invalid_winning_outputs_do_not_replace_the_successful_view() -> Result<()> {
    let fixture = Fixture::start().await?;
    let previous = fixture.commit_rpm(RPM_1, LOG).await?;
    assert!(importer::import_package(&fixture.store.state).await?);
    let generation = fixture.generation().await?;
    let signer = TestSigner::new().await?;

    for (case, expected) in [
        (Tamper::MissingWinner, "missing or not regular"),
        (Tamper::Symlink, "missing or not regular"),
        (Tamper::WrongMapping, "invalid detached signature name"),
        (
            Tamper::DifferentSignatureBytes,
            "signed sidecar digest mismatch",
        ),
        (
            Tamper::ValidSignatureForDifferentInput,
            "invalid winning Arch detached signature",
        ),
        (
            Tamper::ReplacedSourceAndSignature,
            "signed source digest differs from worker manifest",
        ),
        (Tamper::RetiredKey, "active project key"),
    ] {
        let (lease, claim) = signed(&fixture, &signer, &[(ARCH_PACKAGE, ARCH_BYTES)]).await?;
        tamper(&fixture, &signer, lease, claim, case).await?;
        rejects(&fixture, lease, expected).await?;
        assert_eq!(fixture.generation().await?, generation, "{case:?}");

        let mut conn = fixture.db().pool().acquire().await?;
        let full = obsr_db::build::binaries::BinaryRepository::list_full(
            &PgBinaries,
            &mut conn,
            &fixture.target,
        )
        .await?;
        let [entry] = full.as_slice() else {
            anyhow::bail!("invalid import changed :full: {full:?}");
        };
        assert_eq!(entry.binary.file.origin.job_id(), Some(previous.job.id));
        drop(conn);

        let package_view = RepoLayout::package(
            fixture.target.repository_id,
            &fixture.target.arch,
            &fixture.package,
        )?;
        let package_view = fixture.dir.path().join(package_view.as_str());
        let marker = format!("{}/{}", previous.job.id, previous.job.attempt);
        for name in [".job", ".success-job"] {
            assert_eq!(std::fs::read_to_string(package_view.join(name))?, marker);
        }
        for route in [
            format!("{REPO_URL}/{PACKAGE}/payload.rpm"),
            format!("{REPO_URL}/_repository/{FULL_NAME}"),
        ] {
            let response = fixture.download(&route).await;
            assert_eq!(response.status(), StatusCode::OK, "{case:?}");
            assert_eq!(bytes(response).await, RPM_1, "{case:?}");
        }
        assert!(!package_view.join(SIDECAR).try_exists()?, "{case:?}");
    }
    fixture.close().await;
    Ok(())
}

async fn tamper(
    fixture: &Fixture,
    signer: &TestSigner,
    lease: JobLease,
    claim: Claim<SignTask>,
    case: Tamper,
) -> Result<()> {
    let job = lease.job;
    let winner = RepoLayout::signed_file(job.id, job.attempt, claim.attempt.number(), SIDECAR)?;
    let winner = fixture.dir.path().join(winner.as_str());
    let pool = fixture.db().pool();
    match case {
        Tamper::MissingWinner => {
            std::fs::remove_file(winner)?;
        }
        Tamper::Symlink => {
            let stale =
                RepoLayout::signed_file(job.id, job.attempt, claim.attempt.number() - 1, SIDECAR)?;
            let stale = fixture.dir.path().join(stale.as_str());
            assert!(
                stale.is_file(),
                "fixture must leave a stale attempt on disk"
            );
            std::fs::remove_file(&winner)?;
            symlink(stale, winner)?;
        }
        Tamper::WrongMapping => {
            sqlx::query(
                "UPDATE sign_tasks SET signed_outputs = jsonb_set(
                    signed_outputs, '{files,0,name}', to_jsonb($2::text)
                 ) WHERE id = $1",
            )
            .bind(claim.id)
            .bind(format!("../{SIDECAR}"))
            .execute(pool)
            .await?;
        }
        Tamper::DifferentSignatureBytes => {
            let mut signature = std::fs::read(&winner)?;
            signature[0] ^= 1;
            std::fs::write(winner, signature)?;
        }
        Tamper::ValidSignatureForDifferentInput | Tamper::ReplacedSourceAndSignature => {
            let mut data = ARCH_BYTES.to_vec();
            let last = data.last_mut().context("fixture Arch archive is empty")?;
            *last ^= 1;
            let client = signer.client();
            let signature = client
                .prepare(PROJECT, SignatureType::Binary, None)
                .await?
                .digest(&data)?
                .sign(&client)
                .await?
                .to_binary()?;
            std::fs::write(winner, &signature)?;
            let entry = file(SIDECAR, &signature);
            sqlx::query(
                "UPDATE sign_tasks SET signed_outputs = jsonb_set(jsonb_set(
                    signed_outputs, '{files,0,size}', to_jsonb($2::bigint)
                 ), '{files,0,sha256}', to_jsonb($3::text)) WHERE id = $1",
            )
            .bind(claim.id)
            .bind(i64::try_from(entry.size)?)
            .bind(entry.sha256.as_str())
            .execute(pool)
            .await?;
            if matches!(case, Tamper::ReplacedSourceAndSignature) {
                let source = RepoLayout::job_file(job.id, job.attempt, ARCH_PACKAGE)?;
                std::fs::write(fixture.dir.path().join(source.as_str()), data)?;
            }
        }
        Tamper::RetiredKey => {
            sqlx::query("UPDATE signing_keys SET retired_at = now() WHERE retired_at IS NULL")
                .execute(pool)
                .await?;
        }
    }
    Ok(())
}

async fn rejects(fixture: &Fixture, lease: JobLease, expected: &str) -> Result<()> {
    assert!(importer::import_package(&fixture.store.state).await?);
    assert_eq!(fixture.state(lease).await?, BuildJobState::Failed);
    let reason: String = sqlx::query_scalar("SELECT failure_reason FROM build_jobs WHERE id = $1")
        .bind(lease.job.id.get())
        .fetch_one(fixture.db().pool())
        .await?;
    assert!(
        reason.contains(expected),
        "expected {expected:?}, got {reason:?}"
    );
    Ok(())
}

#[tokio::test]
async fn unsigned_arch_and_worker_sidecars_cannot_bypass_import_verification() -> Result<()> {
    let fixture = Fixture::start().await?;
    let metadata = (
        "meta",
        b"fedcba9876543210fedcba9876543210  pkg\n".as_slice(),
    );
    for (file, expected) in [
        ((ARCH_PACKAGE, ARCH_BYTES), "missing signed files"),
        (
            (
                "elsewhere/unsigned.pkg.tar.zst.sig",
                b"forged signature".as_slice(),
            ),
            "reserved package sidecar",
        ),
    ] {
        let lease = fixture.schedule().await?;
        let files = fixture
            .stage(lease, &[metadata, file, ("logfile", LOG)])
            .await;
        assert_eq!(
            settlement(fixture.commit(lease, BuildOutcome::Succeeded, files).await).await,
            CommitResponse::Accepted,
        );
        rejects(&fixture, lease, expected).await?;
    }
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn untrusted_apk_replacements_leave_the_previous_view_intact() -> Result<()> {
    const NAME: &str = "packages/alpine-keys-2.5-r0.apk";
    let fixture = Fixture::start().await?;
    fixture.commit_rpm(RPM_1, LOG).await?;
    assert!(importer::import_package(&fixture.store.state).await?);
    let generation = fixture.generation().await?;
    let signer = TestSigner::new().await?;
    install_key(&fixture, &signer).await?;
    let identity = signer
        .client()
        .prepare(PROJECT, SignatureType::Binary, None)
        .await?;
    let queue = PgSignTaskQueue::new(fixture.db());
    for (data, diagnostic) in [
        (APK, "invalid winning APK signature"),
        (b"not an APK".as_slice(), "invalid winning APK"),
    ] {
        let lease = commit(&fixture, &[(NAME, APK)]).await?;
        let claim = claim_one(&fixture, &queue).await?;
        let job = lease.job;
        let target = RepoLayout::signed_file(job.id, job.attempt, claim.attempt.number(), NAME)?;
        let mut writer = fixture.store.state.volume.writer().await?;
        writer.write_chunk(data).await?;
        writer.commit_replace(&target).await?;
        let replacement = file(NAME, data);
        let outputs = SignedOutputs {
            version: 1,
            format: SignedFormat::Apk,
            sign_attempt: claim.attempt.number(),
            files: vec![SignedFile {
                source_name: NAME.into(),
                source_sha256: file(NAME, APK).sha256,
                name: NAME.into(),
                sha256: replacement.sha256,
                size: replacement.size,
            }],
        };
        assert_eq!(
            queue
                .complete(
                    &claim,
                    SignOutcome::SucceededWithOutputs {
                        key_fingerprint: identity.fingerprint(),
                        outputs: &outputs,
                    },
                )
                .await?,
            SignCompletion::Succeeded,
        );
        rejects(&fixture, lease, diagnostic).await?;
        assert_eq!(fixture.generation().await?, generation);
        let response = fixture
            .download(&format!("{REPO_URL}/_repository/{FULL_NAME}"))
            .await;
        assert_eq!(bytes(response).await, RPM_1);
    }
    fixture.close().await;
    Ok(())
}
