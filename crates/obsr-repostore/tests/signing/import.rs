//! A signed package and its detached signature must survive the same journal replay.

#[path = "invalid.rs"]
mod invalid;

use obsr_db::build::binaries::{BinaryKind, BinaryRepository as _, PgBinaries};
use obsr_db::sign::{NewSigningKey, PgSigningKeys, SigningKeyRepository as _, WrappedSecret};

use super::*;
use crate::tests::file;

const ARCH_PACKAGE: &str = "widget-1-1-x86_64.pkg.tar.gz";
const SIDECAR: &str = "widget-1-1-x86_64.pkg.tar.gz.sig";
// A gzip-compressed ustar containing only .PKGINFO (widget 1-1, pkgbase pkg).
const ARCH_BYTES: &[u8] = include_bytes!("../data/widget-1-1-x86_64.pkg.tar.gz");

async fn signed(fixture: &Fixture, signer: &TestSigner) -> Result<(JobLease, Claim<SignTask>)> {
    let client = signer.client();
    let params = client.prepare(PROJECT, SignatureType::Binary, None).await?;
    let mut tx = fixture.db().pool().begin().await?;
    PgSigningKeys
        .create_or_replace(
            &mut tx,
            None,
            &NewSigningKey {
                fingerprint: params.fingerprint(),
                algorithm: "RSA",
                key_size: 2048,
                user_id: "OBSR test signing key <signer@example.invalid>",
                public_key: signer.public_key(),
                ssl_certificate: None,
                expires_at: None,
            },
            &WrappedSecret::new("fixture".into(), vec![1]),
        )
        .await?;
    tx.commit().await?;

    let lease = commit(fixture, &[(ARCH_PACKAGE, ARCH_BYTES)]).await?;
    let queue = PgSignTaskQueue::new(fixture.db());
    let abandoned = claim_one(fixture, &queue).await?;
    crate::write_arch_outputs(&fixture.store, &abandoned, &client)
        .await?
        .context("first attempt")?;
    assert!(!importer::import_one(&fixture.store.state).await?);
    let winner = reclaim(fixture, &queue, &abandoned).await?;
    let written = crate::write_arch_outputs(&fixture.store, &winner, &client)
        .await?
        .context("reclaimed attempt")?;
    assert_eq!(
        crate::complete_with_outputs(&queue, &winner, &written).await?,
        SignCompletion::Succeeded
    );
    Ok((lease, winner))
}

#[tokio::test]
async fn replay_installs_only_the_winning_package_and_signature() -> Result<()> {
    let fixture = Fixture::start().await?;
    let signer = TestSigner::new().await?;
    let (lease, winner) = signed(&fixture, &signer).await?;
    let private = |attempt| -> Result<PathBuf> {
        let path = RepoLayout::signed_file(lease.job.id, lease.job.attempt, attempt, SIDECAR)?;
        Ok(fixture.dir.path().join(path.as_str()))
    };
    let attempt = winner.attempt.number();
    // A retry with the same timestamp and key can produce identical signature
    // bytes. Poison the abandoned path so selecting it would be observable.
    let stale = private(attempt - 1)?;
    std::fs::remove_file(&stale)?;
    std::fs::write(stale, b"abandoned")?;
    let expected = std::fs::read(private(attempt)?)?;
    importer::interrupt_import(&fixture.store.state, importer::CrashPoint::PgCommitted).await?;
    importer::recover(&fixture.store.state).await?;
    assert_eq!(fixture.state(lease).await?, BuildJobState::Done);
    assert!(!importer::import_one(&fixture.store.state).await?);

    let mut conn = fixture.db().pool().acquire().await?;
    let files = PgBinaries
        .list_package(&mut conn, &fixture.target, &fixture.package.clone().into())
        .await?;
    let [package, signature] = files.as_slice() else {
        anyhow::bail!("expected exactly the package and its signature: {files:?}");
    };
    assert_eq!(package.file.filename.as_str(), ARCH_PACKAGE);
    assert!(matches!(package.file.kind, BinaryKind::Package(_)));
    assert_eq!(signature.file.filename.as_str(), SIDECAR);
    assert!(matches!(signature.file.kind, BinaryKind::Other));
    for (entry, name, data) in [
        (package, ARCH_PACKAGE, ARCH_BYTES),
        (signature, SIDECAR, expected.as_slice()),
    ] {
        assert_eq!(entry.file.origin.job_id(), Some(lease.job.id));
        assert_eq!(entry.file.sha256, file(name, data).sha256);
        let response = fixture
            .download(&format!("{REPO_URL}/{PACKAGE}/{name}"))
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(bytes(response).await, data);
    }
    for entry in PgBinaries.list_full(&mut conn, &fixture.target).await? {
        assert_eq!(entry.binary.file.filename.as_str(), ARCH_PACKAGE);
    }
    drop(conn);
    let params = signer
        .client()
        .prepare(PROJECT, SignatureType::Binary, None)
        .await?;
    DetachedSignature::from_bytes(expected.as_slice())?
        .verify(&params.public_key().primary_key, ARCH_BYTES)?;
    fixture.close().await;
    Ok(())
}
