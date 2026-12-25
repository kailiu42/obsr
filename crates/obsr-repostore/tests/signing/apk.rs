//! APK v2 artifacts stay private until the winning signing lease settles.

use flate2::bufread::GzDecoder;
use obsr_db::build::binaries::BinaryKind;
use obsr_db::sign::SignedFormat;
use obsr_model::xml::{self, BuildInfo};
use obsr_storage_client::sign::apk::ApkPublicKey;

use super::*;

const APK_NAME: &str = "alpine-keys-2.5-r0.apk";
const RESULT_NAME: &str = "APKS/alpine-keys-2.5-r0.apk";
// Official Alpine v3.22 main/x86_64, MIT; verified by apk before pinning.
// SHA-256: 1069fa68769607690e46b0d689f1ad9b5e346be2752ece313685b4f29ec70e25.
pub(super) const APK: &[u8] = include_bytes!("../data/alpine-keys-2.5-r0.apk");
const CONFIG: &str = "Type: apk\nBinarytype: apk\nRepotype: apk\n";

fn buildinfo(config: &str) -> Result<String> {
    let mut info = BuildInfo::default();
    info.config = Some(config.into());
    Ok(xml::to_string(&info)?)
}

#[tokio::test]
async fn apk_winner_survives_crash_at_import_commit() -> Result<()> {
    signing_race(false).await
}

#[tokio::test]
#[ignore = "requires Docker with Alpine 3.22 and host openssl"]
async fn apk_and_openssl_verify_the_same_winning_bytes() -> Result<()> {
    signing_race(true).await
}

#[tokio::test]
async fn apk_config_must_explicitly_authorize_the_format() -> Result<()> {
    let fixture = Fixture::start().await?;
    let signer = TestSigner::new().await?;
    let queue = PgSignTaskQueue::new(fixture.db());
    for (config, name, diagnostic) in [
        (
            "Type: apk\nBinarytype: apk\n",
            RESULT_NAME,
            "requires explicit Repotype: apk",
        ),
        (CONFIG, "renamed.rpm", "an APK job must submit APK packages"),
    ] {
        commit_with_buildinfo(&fixture, &[(name, APK)], &buildinfo(config)?).await?;
        let claim = claim_one(&fixture, &queue).await?;
        let error = steps::write_apk_outputs(&fixture.store, &claim, &signer.client())
            .await
            .expect_err("signed a result for the wrong repository policy");
        assert!(
            matches!(error, steps::StepError::Permanent(ref message) if message.contains(diagnostic)),
            "{error}"
        );
        steps::fail(&queue, &claim, diagnostic).await?;
    }
    fixture.close().await;
    Ok(())
}

async fn signing_race(native_verifiers: bool) -> Result<()> {
    let fixture = Fixture::start().await?;
    let signer = TestSigner::new().await?;
    let replica = TestSigner::new().await?;
    import::install_key(&fixture, &signer).await?;
    let client = signer.client();
    let lease = commit_with_buildinfo(&fixture, &[(RESULT_NAME, APK)], &buildinfo(CONFIG)?).await?;
    let sealed = fixture
        .dir
        .path()
        .join(RepoLayout::job_file(lease.job.id, lease.job.attempt, RESULT_NAME)?.as_str());
    let queue = PgSignTaskQueue::new(fixture.db());
    let abandoned = claim_one(&fixture, &queue).await?;
    let orphan = steps::write_apk_outputs(&fixture.store, &abandoned, &client)
        .await?
        .context("first attempt wrote the package before crashing")?;
    assert!(!importer::import_package(&fixture.store.state).await?);

    let winner = reclaim(&fixture, &queue, &abandoned).await?;
    assert!(matches!(
        steps::complete_with_outputs(&queue, &abandoned, &orphan).await,
        Err(SignTaskError::LeaseLost(_))
    ));
    let written = steps::write_apk_outputs(&fixture.store, &winner, &replica.client())
        .await?
        .context("replica did not write a replacement")?;
    assert_eq!(written.manifest().format, SignedFormat::Apk);
    assert_eq!(written.manifest().files, orphan.manifest().files);
    assert_eq!(std::fs::read(&sealed)?, APK);

    let private = |claim: &Claim<SignTask>| -> Result<PathBuf> {
        Ok(fixture.dir.path().join(
            RepoLayout::signed_file(
                lease.job.id,
                lease.job.attempt,
                claim.attempt.number(),
                RESULT_NAME,
            )?
            .as_str(),
        ))
    };
    let expected = std::fs::read(private(&winner)?)?;
    assert_eq!(std::fs::read(private(&abandoned)?)?, expected);
    assert_ne!(expected, APK);
    std::fs::write(private(&abandoned)?, b"discarded attempt")?;
    assert_eq!(
        steps::complete_with_outputs(&queue, &winner, &written).await?,
        SignCompletion::Succeeded,
    );
    importer::interrupt_import(&fixture.store.state, importer::CrashPoint::PgCommitted).await?;
    importer::recover(&fixture.store.state).await?;
    assert_eq!(fixture.state(lease).await?, BuildJobState::Done);
    assert!(!importer::import_package(&fixture.store.state).await?);
    let mut conn = fixture.db().pool().acquire().await?;
    let files = PgBinaries
        .list_package(&mut conn, &fixture.target, &fixture.package.clone().into())
        .await?;
    let [package] = files.as_slice() else {
        anyhow::bail!("expected only the winning APK: {files:?}");
    };
    assert!(matches!(package.file.kind, BinaryKind::Package(_)));
    assert_eq!(package.file.filename.as_str(), APK_NAME);
    assert_eq!(package.file.sha256, written.manifest().files[0].sha256);
    assert_eq!(package.file.size, written.manifest().files[0].size);
    let full = PgBinaries.list_full(&mut conn, &fixture.target).await?;
    assert_eq!(
        full.iter().map(|entry| entry.binary.id).collect::<Vec<_>>(),
        [package.id]
    );
    drop(conn);
    let result = fixture
        .download(&format!("{REPO_URL}/{PACKAGE}/{APK_NAME}"))
        .await;
    assert_eq!(result.status(), StatusCode::OK);
    assert_eq!(bytes(result).await, expected);

    let (signature_tar, control_and_data) = split(&expected)?;
    let (_, original_payload) = split(APK)?;
    assert_eq!(control_and_data, original_payload);
    if native_verifiers {
        let key = client.prepare(PROJECT, SignatureType::Binary, None).await?;
        let key = ApkPublicKey::from_armored(key.armored_public_key(), key.fingerprint())?;
        cross_verify(&key, &expected, &signature_tar, control_and_data)?;
    }
    fixture.close().await;
    Ok(())
}

fn split(input: &[u8]) -> Result<(Vec<u8>, &[u8])> {
    let mut gzip = GzDecoder::new(input);
    let mut member = Vec::new();
    gzip.read_to_end(&mut member)?;
    Ok((member, gzip.into_inner()))
}

fn cross_verify(
    key: &ApkPublicKey,
    signed: &[u8],
    signature_tar: &[u8],
    payload: &[u8],
) -> Result<()> {
    use std::{fs, process::Command};

    let dir = tempfile::tempdir()?;
    let root = dir.path();
    fs::create_dir(root.join("keys"))?;
    let public_key = root.join("keys").join(key.key_name());
    fs::write(&public_key, key.to_pem()?)?;
    fs::write(root.join(APK_NAME), signed)?;
    let (_, data) = split(payload)?;
    let control_size = payload.len() - data.len();
    fs::write(root.join("control.gz"), &payload[..control_size])?;
    // POSIX tar size field; read the actual on-disk RSA signature with no OBSR decoder.
    let size = std::str::from_utf8(&signature_tar[124..136])?.trim_matches([' ', '\0']);
    let size = usize::from_str_radix(size, 8)?;
    fs::write(root.join("signature"), &signature_tar[512..512 + size])?;
    assert!(
        Command::new("openssl")
            .current_dir(root)
            .args(["dgst", "-sha256", "-verify"])
            .arg(&public_key)
            .args(["-signature", "signature", "control.gz"])
            .status()?
            .success()
    );

    let verify = |name: &str| -> Result<bool> {
        Ok(Command::new("docker")
            .args(["run", "--rm", "--network", "none", "-v"])
            .arg(format!("{}:/fixture:ro", root.display()))
            .args([
                "alpine:3.22",
                "apk",
                "--repositories-file",
                "/dev/null",
                "--no-network",
                "--no-cache",
                "--keys-dir",
                "/fixture/keys",
                "verify",
            ])
            .arg(format!("/fixture/{name}"))
            .status()?
            .success())
    };
    assert!(verify(APK_NAME)?);
    let mut wrong_rsa = signature_tar[512..512 + size].to_vec();
    wrong_rsa[0] ^= 1;
    fs::write(
        root.join("wrong-rsa.apk"),
        [key.signature_member(&wrong_rsa)?.as_slice(), payload].concat(),
    )?;
    assert!(
        !verify("wrong-rsa.apk")?,
        "apk accepted a bad RSA signature"
    );
    let sig_size = signed.len() - payload.len();
    for (name, offset) in [
        ("tampered-signature.apk", sig_size - 8),
        ("tampered-control.apk", sig_size + control_size - 8),
        ("tampered-data.apk", signed.len() - 8),
    ] {
        let mut tampered = signed.to_vec();
        tampered[offset] ^= 1;
        fs::write(root.join(name), tampered)?;
        assert!(!verify(name)?, "apk accepted {name}");
    }
    fs::remove_file(public_key)?;
    fs::write(root.join("keys").join("unrelated.rsa.pub"), key.to_pem()?)?;
    assert!(!verify(APK_NAME)?, "apk accepted a differently named key");
    Ok(())
}
