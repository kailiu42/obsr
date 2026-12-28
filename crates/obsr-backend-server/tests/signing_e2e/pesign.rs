use std::time::Duration;

use anyhow::{Context as _, Result};
use axum::body::to_bytes;
use axum::http::StatusCode;
use obsr_config::components::PesignPolicy;
use obsr_db::build::jobs::{BuildJobSelector, PgBuildJobQueue};
use obsr_db::dispatch::DispatchQueue as _;
use obsr_db::sign::{
    FollowupState, PESIGN_REPACKAGE_RECIPE, PesignBinding, PgBuildFollowups, PgPesignBindings,
    PgSigningKeys, SigningKeyRepository as _,
};
use obsr_storage_client::sign::apk::ApkPublicKey;
use serde_json::json;
use sha2::{Digest as _, Sha256};
use tokio::fs;
use x509_parser::pem::parse_x509_pem;

use super::{
    RPMS,
    fixture::{Fixture, PACKAGE, PROJECT},
};

const REQUEST: &str = "kernel.cpio.rsasign";

#[tokio::test]
async fn pesign_source_is_private_and_only_the_repackage_is_imported() -> Result<()> {
    let policy: PesignPolicy = serde_json::from_value(
        json!({"allowed_packages":[{"project":PROJECT,"package":PACKAGE}]}),
    )?;
    let fixture = Fixture::start_with_policy(policy.clone()).await?;
    let mut settings = fixture
        .signing
        .settings("pesign", [0x41; 32], ([127, 0, 0, 1], 0).into())
        .await?;
    settings.pesign = policy;
    settings.service_auth.pesign_service_account = settings
        .service_auth
        .allowed_service_accounts
        .first()
        .cloned();
    let (signer, _) = fixture.signing.serve(settings).await?;
    let db = &fixture.build.db;
    let key = signer.admin.create_key(PROJECT, None).await?;
    let stored = PgSigningKeys
        .public_key(&mut *db.pool().acquire().await?, key.key_id)
        .await?
        .context("project key")?;
    let cert = stored.ssl_certificate.context("project certificate")?;
    let (_, cert) = parse_x509_pem(cert.as_bytes())?;
    let binding = PesignBinding {
        key_id: key.key_id,
        fingerprint: key.fingerprint.clone(),
        cert_der_sha256: Sha256::digest(cert.contents).into(),
    };
    let (rpm, original) = RPMS[0];
    let leader = fixture.build.scheduling_leadership().await?;
    let (source, meta) = fixture.build.schedule(true, &leader, None).await?;
    PgPesignBindings::new(db).bind(source, &binding).await?;
    let mut cpio = Vec::new();
    for index in 0..65 {
        record(
            &mut cpio,
            &format!("./lib/{index}.ko"),
            &member(index),
            index + 1,
        );
    }
    record(&mut cpio, "TRAILER!!!", b"", 0);
    fixture
        .build
        .submit(
            source,
            &[
                (rpm, original),
                (REQUEST, &cpio),
                (PESIGN_REPACKAGE_RECIPE, b"repack\n"),
            ],
            &meta,
            b"source build log\n",
        )
        .await?;
    let state = fixture.run_executor(&signer.client, source.job).await?;
    assert_eq!(state.job_state, "scheduled");
    assert_eq!(fixture.download(rpm).await?.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        fs::read(fixture.build.sealed_files(source.job)?.join(rpm)).await?,
        original
    );
    let followups = PgBuildFollowups::new(db);
    let handoff = followups
        .get(source.job.id)
        .await?
        .context("durable winning handoff")?;
    assert_eq!(handoff.binding, binding);
    assert_eq!(handoff.manifest.signatures.len(), 1);
    let entry = &handoff.manifest.signatures[0];
    assert_eq!(entry.name, format!("{REQUEST}.sig"));
    let sidecar = fs::read(fixture.build.root().join(&entry.volume_ref)).await?;
    let rsa = ApkPublicKey::from_armored(&key.public_key, &key.fingerprint)?;
    let mut remaining = sidecar.as_slice();
    for index in 0..65 {
        let (name, signature) = next_record(&mut remaining)?;
        assert_eq!(name, format!("./lib/{index}.ko.sig"));
        rsa.verify(&Sha256::digest(member(index)).into(), signature)?;
    }
    assert_eq!(next_record(&mut remaining)?, ("TRAILER!!!", b"".as_slice()));
    assert!(remaining.is_empty());

    let selector = BuildJobSelector {
        worker_incarnation: None,
        arch: fixture.build.target.arch.clone(),
        host_arch: fixture.build.target.arch.clone(),
        session_id: "pesign-test".into(),
    };
    let queue = PgBuildJobQueue::new(db);
    assert!(
        queue
            .claim(&selector, 1, Duration::from_secs(60), "old")
            .await?
            .is_empty()
    );
    let final_build = queue
        .with_pesign_followups()
        .claim(&selector, 1, Duration::from_secs(60), "kvm")
        .await?
        .pop()
        .context("pesign repackage assignment")?
        .item
        .lease;
    assert_eq!(final_build.job.id, source.job.id);
    assert_eq!(final_build.job.attempt.get(), source.job.attempt.get() + 1);
    PgPesignBindings::new(db)
        .bind(final_build, &binding)
        .await?;
    fixture
        .build
        .submit(final_build, &[(rpm, original)], &meta, b"repackage log\n")
        .await?;
    let state = fixture
        .run_executor(&signer.client, final_build.job)
        .await?;
    assert_eq!(state.job_state, "finished");
    assert_eq!(state.fingerprint.as_deref(), Some(key.fingerprint.as_str()));
    fixture.import(final_build.job).await?;
    let response = fixture.download(rpm).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = to_bytes(response.into_body(), 4 * 1024 * 1024).await?;
    assert_ne!(
        bytes.as_ref(),
        original,
        "downloaded RPM has a new signature header"
    );
    for name in [REQUEST, &entry.name, PESIGN_REPACKAGE_RECIPE] {
        assert_eq!(
            fixture.download(name).await?.status(),
            StatusCode::NOT_FOUND
        );
    }
    let log = fixture.download("_log").await?;
    assert_eq!(log.status(), StatusCode::OK);
    assert_eq!(to_bytes(log.into_body(), 4096).await?.as_ref(),
        b"=== pesign: source build ===\nsource build log\n\n=== pesign: repackage build ===\nrepackage log\n");
    assert_eq!(
        followups
            .get(source.job.id)
            .await?
            .context("settled handoff")?
            .state,
        FollowupState::Terminal
    );
    signer.stop().await?;
    fixture.close().await
}

fn member(index: u32) -> Vec<u8> {
    // Include an empty member as well as unique nonempty digests across the batch boundary.
    if index == 0 {
        Vec::new()
    } else {
        index.to_be_bytes().to_vec()
    }
}

fn record(out: &mut Vec<u8>, name: &str, bytes: &[u8], inode: u32) {
    let fields = [
        inode,
        0o100644,
        0,
        0,
        1,
        0,
        bytes.len() as u32,
        0,
        0,
        0,
        0,
        name.len() as u32 + 1,
        0,
    ];
    out.extend_from_slice(b"070701");
    for field in fields {
        out.extend_from_slice(format!("{field:08x}").as_bytes());
    }
    out.extend_from_slice(name.as_bytes());
    out.push(0);
    out.resize(out.len().next_multiple_of(4), 0);
    out.extend_from_slice(bytes);
    out.resize(out.len().next_multiple_of(4), 0);
}

fn next_record<'a>(bytes: &mut &'a [u8]) -> Result<(&'a str, &'a [u8])> {
    assert_eq!(&bytes[..6], b"070701");
    let size = usize::from_str_radix(std::str::from_utf8(&bytes[54..62])?, 16)?;
    let name_len = usize::from_str_radix(std::str::from_utf8(&bytes[94..102])?, 16)?;
    let data_start = (110 + name_len).next_multiple_of(4);
    let name = std::str::from_utf8(&bytes[110..110 + name_len - 1])?;
    let data = &bytes[data_start..data_start + size];
    *bytes = &bytes[(data_start + size).next_multiple_of(4)..];
    Ok((name, data))
}
