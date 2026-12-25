//! A signed package and its detached signature must survive the same journal replay.

#[path = "invalid.rs"]
mod invalid;

use obsr_db::build::binaries::{BinaryKind, BinaryRepository as _, PgBinaries};
use obsr_db::sign::{NewSigningKey, PgSigningKeys, SigningKeyRepository as _, WrappedSecret};
use obsr_solv::Pool;

use super::*;
use crate::tests::file;

const ARCH_PACKAGE: &str = "widget-1-1-x86_64.pkg.tar.gz";
const SIDECAR: &str = "widget-1-1-x86_64.pkg.tar.gz.sig";
// A gzip-compressed ustar containing only .PKGINFO (widget 1-1, pkgbase pkg).
const ARCH_BYTES: &[u8] = include_bytes!("../data/widget-1-1-x86_64.pkg.tar.gz");

pub(in crate::tests) async fn signed(
    fixture: &Fixture,
    signer: &TestSigner,
    artifacts: &[(&str, &'static [u8])],
) -> Result<(JobLease, Claim<SignTask>)> {
    install_key(fixture, signer).await?;
    let client = signer.client();
    let lease = commit(fixture, artifacts).await?;
    let queue = PgSignTaskQueue::new(fixture.db());
    let abandoned = claim_one(fixture, &queue).await?;
    crate::write_arch_outputs(&fixture.store, &abandoned, &client)
        .await?
        .context("first attempt")?;
    assert!(!importer::import_package(&fixture.store.state).await?);
    let winner = reclaim(fixture, &queue, &abandoned).await?;
    run_claim(
        &fixture.store,
        &queue,
        &client,
        winner.clone(),
        &CancellationToken::new(),
    )
    .await;
    assert_task(
        fixture,
        winner.id,
        ("succeeded", winner.attempt.number(), 0),
    )
    .await?;
    Ok((lease, winner))
}

pub(super) async fn install_key(fixture: &Fixture, signer: &TestSigner) -> Result<()> {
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
    Ok(())
}

#[tokio::test]
async fn replay_installs_only_the_winning_package_and_signature() -> Result<()> {
    const NESTED_PACKAGE: &str = "nested/widget-1-1-x86_64.pkg.tar.gz";
    const NESTED_SIDECAR: &str = "nested/widget-1-1-x86_64.pkg.tar.gz.sig";

    let fixture = Fixture::start().await?;
    let signer = TestSigner::new().await?;
    let (lease, winner) = signed(&fixture, &signer, &[(NESTED_PACKAGE, ARCH_BYTES)]).await?;
    let private = |attempt| -> Result<PathBuf> {
        let path =
            RepoLayout::signed_file(lease.job.id, lease.job.attempt, attempt, NESTED_SIDECAR)?;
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
    assert!(!importer::import_package(&fixture.store.state).await?);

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
    fixture
        .assert_provenance(
            &mut conn,
            lease.job,
            &[
                (package.id, &file(ARCH_PACKAGE, ARCH_BYTES)),
                (signature.id, &file(SIDECAR, &expected)),
            ],
        )
        .await?;
    let full = PgBinaries.list_full(&mut conn, &fixture.target).await?;
    let [entry] = full.as_slice() else {
        anyhow::bail!("only the signed Arch package belongs in :full: {full:?}");
    };
    assert_eq!(entry.binary.id, package.id);
    assert_eq!(entry.binary.file.filename.as_str(), ARCH_PACKAGE);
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

#[tokio::test]
async fn debug_artifacts_stay_downloadable_without_entering_full() -> Result<()> {
    // The Debian controls name widget-source, so both headers would be eligible for :full.
    const DEB: &str = "widget_1_amd64.deb";
    const DEB_BYTES: &[u8] = include_bytes!("../data/widget_1_amd64.deb");
    const DEB_DEBUG: &str = "widget-dbgsym_1_amd64.deb";
    const DEB_DEBUG_ALIAS: &str = "renamed.deb";
    const DEB_DEBUG_BYTES: &[u8] = include_bytes!("../data/widget-dbgsym_1_amd64.deb");
    const ARCH_DEBUG: &str = "widget-debug-1-1-x86_64.pkg.tar.zst";
    const ARCH_DEBUG_BYTES: &[u8] = include_bytes!("../data/widget-debug-1-1-x86_64.pkg.tar.zst");
    const ARCH_DEBUG_SIG: &str = "widget-debug-1-1-x86_64.pkg.tar.zst.sig";
    const FULL: &str = "widget.deb";

    let signer = TestSigner::new().await?;
    for replay in [false, true] {
        let fixture = Fixture::start().await?;
        let artifacts = [
            (DEB, DEB_BYTES),
            (DEB_DEBUG, DEB_DEBUG_BYTES),
            (DEB_DEBUG_ALIAS, DEB_DEBUG_BYTES),
        ];
        let lease = fixture.schedule().await?;
        let mut files = fixture.stage(lease, &artifacts).await;
        files.extend(
            fixture
                .stage(
                    lease,
                    &[
                        ("meta", b"fedcba9876543210fedcba9876543210  pkg\n"),
                        ("logfile", LOG),
                    ],
                )
                .await,
        );
        assert_eq!(
            settlement(fixture.commit(lease, BuildOutcome::Succeeded, files).await).await,
            CommitResponse::Accepted,
        );
        import_debug_build(&fixture, lease, replay).await?;

        let mut conn = fixture.db().pool().acquire().await?;
        let files = PgBinaries
            .list_package(&mut conn, &fixture.target, &fixture.package.clone().into())
            .await?;
        let full = PgBinaries.list_full(&mut conn, &fixture.target).await?;
        drop(conn);
        assert_eq!(files.len(), artifacts.len(), "{files:?}");
        let [selected] = full.as_slice() else {
            anyhow::bail!("expected only the installable Debian package in :full: {full:?}");
        };
        assert_eq!(selected.name.as_str(), FULL);

        for (name, data) in artifacts {
            let entry = files
                .iter()
                .find(|entry| entry.file.filename.as_str() == name)
                .with_context(|| format!("missing {name} from the package catalog"))?;
            assert_eq!(entry.file.origin.job_id(), Some(lease.job.id), "{name}");
            assert_eq!(entry.file.sha256, file(name, data).sha256, "{name}");
            if name == DEB {
                let BinaryKind::Package(header) = &entry.file.kind else {
                    anyhow::bail!("{DEB} has no indexed header");
                };
                assert_eq!(header.deps.source.as_deref(), Some("widget-source"));
                assert_eq!(selected.binary.id, entry.id);
            } else {
                assert_eq!(entry.file.kind, BinaryKind::Other, "{name}");
            }
            let response = fixture
                .download(&format!("{REPO_URL}/{PACKAGE}/{name}"))
                .await;
            assert_eq!(response.status(), StatusCode::OK, "{name}");
            assert_eq!(bytes(response).await, data, "{name}");
        }

        let response = fixture
            .download(&format!("{REPO_URL}/_repository/{FULL}"))
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(bytes(response).await, DEB_BYTES);
        let response = fixture
            .download(&format!("{REPO_URL}/_repository/widget-dbgsym.deb"))
            .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let response = fixture.download(&format!("{REPO_URL}/_full.solv")).await;
        assert_eq!(response.status(), StatusCode::OK);
        let mut pool = Pool::new();
        let solv = pool.repo_from_solv("debug-build", &bytes(response).await)?;
        let mut entries = pool.packages(solv);
        let package = pool
            .pkg(
                entries
                    .next()
                    .context("installable package missing from solv")?,
            )
            .context("invalid solv package")?;
        assert_eq!(package.name(), "widget");
        assert_eq!(package.data().path.as_deref(), Some(FULL));
        assert!(entries.next().is_none(), "solv contains an extra package");

        let (lease, winner) = signed(&fixture, &signer, &[(ARCH_DEBUG, ARCH_DEBUG_BYTES)]).await?;
        let sidecar = RepoLayout::signed_file(
            lease.job.id,
            lease.job.attempt,
            winner.attempt.number(),
            ARCH_DEBUG_SIG,
        )?;
        let signature = std::fs::read(fixture.dir.path().join(sidecar.as_str()))?;
        import_debug_build(&fixture, lease, replay).await?;
        let mut conn = fixture.db().pool().acquire().await?;
        let full = PgBinaries.list_full(&mut conn, &fixture.target).await?;
        assert!(
            full.is_empty(),
            "Arch debug package or sidecar entered :full: {full:?}"
        );
        drop(conn);
        for (name, data) in [
            (ARCH_DEBUG, ARCH_DEBUG_BYTES),
            (ARCH_DEBUG_SIG, signature.as_slice()),
        ] {
            let response = fixture
                .download(&format!("{REPO_URL}/{PACKAGE}/{name}"))
                .await;
            assert_eq!(response.status(), StatusCode::OK, "{name}");
            assert_eq!(bytes(response).await, data, "{name}");
        }
        fixture.close().await;
    }
    Ok(())
}

async fn import_debug_build(fixture: &Fixture, lease: JobLease, replay: bool) -> Result<()> {
    let state = &fixture.store.state;
    if replay {
        let journal = fixture.journal_dir(lease)?;
        importer::interrupt_import(state, importer::CrashPoint::PgCommitted).await?;
        assert!(journal.join("prepared.json").is_file());
        state.mark_settled(&fixture.target);
        importer::recover(state).await?;
        assert!(!journal.try_exists()?, "replay must retire the journal");
    } else {
        assert!(importer::import_package(state).await?);
    }
    assert_eq!(fixture.state(lease).await?, BuildJobState::Done);
    Ok(())
}
