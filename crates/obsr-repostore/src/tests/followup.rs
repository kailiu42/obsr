use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::Context as _;
use axum::body::{Body, to_bytes};
use axum::http::{Method, StatusCode};
use obsr_db::build::jobs::{BuildJobRepository as _, CancelMode, PgBuildJobQueue, PgBuildJobs};
use obsr_db::leader::LeaderElector;
use obsr_db::sign::{
    FollowupFile, FollowupManifest, NewSigningKey, PESIGN_REPACKAGE_RECIPE, PesignBinding,
    PgBuildFollowups, PgPesignBindings, PgSignTaskQueue, PgSigningKeys, SignDeferral,
    SigningKeyRepository as _, WrappedSecret,
};
use obsr_filestore::{
    StoreError, Volume, VolumeIdentity, VolumeOptions, VolumePath, layout::RepoLayout,
};
use obsr_model::types::{BuildOutcome, FileName, LeaseId, Md5};
use obsr_storage_client::sign::testing::TestSigner;
use obsr_storage_client::v1::{CommitResponse, MAX_FOLLOWUP_METADATA_BYTES};
use obsr_storage_client::{ShardEndpoint, ShardKind};
use rcgen::{CertificateParams, KeyPair};
use sha2::{Digest as _, Sha256};
use time::{Duration as TimeDuration, OffsetDateTime};
use tokio_util::sync::CancellationToken;

use super::{
    BuildJobState, Fixture, JobLease, MAX_OBJECT_BYTES, PACKAGE, PROJECT, REPO_URL, RPM_1, SERVICE,
    SchedulerEpoch, capability, file, importer, send, settlement,
};
use crate::signing::{PESIGN_MD5_METADATA, run_claim, steps};
use crate::{Repostore, VolumeSettings};

const REQUEST: &str = "nested/driver.cpio.rsasign";
const SIDECAR: &str = "driver.cpio.rsasign.sig";
const SIGNATURE: &[u8] = b"verified sidecar";
const FINGERPRINT: &str = "0123456789abcdef0123456789abcdef01234567";

#[tokio::test]
async fn unsigned_rpm_without_pesign_inputs_is_rejected_only_for_allowlisted_package()
-> anyhow::Result<()> {
    for (policy_package, expected_state, expected_http) in [
        (
            PACKAGE.to_owned(),
            BuildJobState::Failed,
            StatusCode::NOT_FOUND,
        ),
        (
            format!("{PACKAGE}:other"),
            BuildJobState::Done,
            StatusCode::OK,
        ),
    ] {
        let policy = serde_json::from_value(serde_json::json!({
            "allowed_packages": [{"project":PROJECT, "package":policy_package}]
        }))?;
        let fixture = Fixture::start_with_settings(MAX_OBJECT_BYTES, None, policy).await?;
        // Simulate a scheduler that disabled signing because no usable key was found.
        let lease = fixture.commit_rpm(RPM_1, b"unsigned first build").await?;
        assert_eq!(fixture.state(lease).await?, BuildJobState::Finished);
        assert!(importer::import_package(&fixture.store.state).await?);
        assert_eq!(fixture.state(lease).await?, expected_state);
        assert_eq!(
            fixture
                .download(&format!("{REPO_URL}/{PACKAGE}/payload.rpm"))
                .await
                .status(),
            expected_http
        );
        fixture.close().await;
    }
    Ok(())
}

#[tokio::test]
async fn followup_reads_require_the_current_lease_and_retain_only_the_winning_source()
-> anyhow::Result<()> {
    let fixture = start().await?;
    let (source, winning_claim) =
        publish_followup(&fixture, OffsetDateTime::now_utc() + TimeDuration::days(1)).await?;
    let later = fixture
        .claim_using(PgBuildJobQueue::new(fixture.db()).with_pesign_followups())
        .await?;
    let id = source.job.id;
    let source_attempt = source.job.attempt;
    let cap = capability(later, 0, 0);
    let gateway = "/repos/main/v1/worker";
    let input = format!("{gateway}/followup/{id}/{}/{SIDECAR}", later.job.attempt);
    let metadata = format!("{gateway}/followup-metadata/{id}/{}", later.job.attempt);
    let stale = capability(
        JobLease {
            lease_id: LeaseId::new(later.lease_id.get() + 1),
            ..later
        },
        0,
        0,
    );
    let old = capability(source, 0, 0);
    for token in [SERVICE, stale.as_str(), old.as_str()] {
        let response = send(&fixture.app, Method::GET, &input, token, &[], Body::empty()).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
    let response = send(
        &fixture.app,
        Method::HEAD,
        &input,
        cap.as_str(),
        &[],
        Body::empty(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);

    let state = &fixture.store.state;
    let sealed = RepoLayout::job_attempt(id, source_attempt)?;
    let winner = RepoLayout::signed_file(id, source_attempt, winning_claim, SIDECAR)?;
    let loser = RepoLayout::signed_file(id, source_attempt, winning_claim - 1, SIDECAR)?;
    importer::gc(state).await?;
    assert!(state.volume.tree_exists(&sealed).await?);
    assert!(state.volume.open_object(&winner).await.is_ok());
    assert!(matches!(
        state.volume.open_object(&loser).await,
        Err(obsr_filestore::StoreError::NotFound)
    ));

    let response = send(
        &fixture.app,
        Method::GET,
        &input,
        cap.as_str(),
        &[],
        Body::empty(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(to_bytes(response.into_body(), 1024).await?, SIGNATURE);
    let response = send(
        &fixture.app,
        Method::GET,
        &metadata,
        cap.as_str(),
        &[],
        Body::empty(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let checksums: BTreeMap<FileName, Md5> = serde_json::from_slice(
        &to_bytes(response.into_body(), MAX_FOLLOWUP_METADATA_BYTES).await?,
    )?;
    assert_eq!(checksums[SIDECAR], file(SIDECAR, SIGNATURE).md5);
    let unknown = input.replace(SIDECAR, PESIGN_MD5_METADATA);
    let response = send(
        &fixture.app,
        Method::GET,
        &unknown,
        cap.as_str(),
        &[],
        Body::empty(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let request = input.replace(SIDECAR, "driver.cpio.rsasign");
    let response = send(
        &fixture.app,
        Method::GET,
        &request,
        cap.as_str(),
        &[],
        Body::empty(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        to_bytes(response.into_body(), 1024).await?,
        b"request".as_slice()
    );
    // A same-length mutation must not be served, even from the winning claim.
    tokio::fs::write(
        fixture.dir.path().join(winner.as_str()),
        vec![0; SIGNATURE.len()],
    )
    .await?;
    let response = send(
        &fixture.app,
        Method::GET,
        &input,
        cap.as_str(),
        &[],
        Body::empty(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);

    let reads = PgBuildFollowups::new(fixture.db());
    let held = reads
        .acquire_read(&later, Duration::from_secs(60))
        .await?
        .context("live read")?;
    let leadership = LeaderElector::new(fixture.db())
        .acquire(
            &SchedulerEpoch::election_name(&fixture.target.arch),
            "followup-test",
        )
        .await?
        .context("scheduler leadership")?;
    let mut tx = fixture.db().pool().begin().await?;
    PgBuildJobs.release(&mut tx, later).await?;
    PgBuildJobs
        .cancel(
            &mut tx,
            &SchedulerEpoch {
                arch: fixture.target.arch.clone(),
                epoch: leadership.epoch(),
            },
            later.job,
            CancelMode::Discard,
        )
        .await?;
    tx.commit().await?;
    importer::gc(state).await?;
    assert!(
        state.volume.tree_exists(&sealed).await?,
        "terminal jobs still protect readers"
    );
    sqlx::query(
        "UPDATE build_followup_readers SET expires_at = clock_timestamp() - interval '1 second' \
         WHERE job_id = $1",
    )
    .bind(id.get())
    .execute(fixture.db().pool())
    .await?;
    importer::gc(state).await?;
    assert!(
        !state.volume.tree_exists(&sealed).await?,
        "expired terminal sources are reclaimed"
    );
    let retained: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM build_followup_readers WHERE id = $1)")
            .bind(held.reader_id)
            .fetch_one(fixture.db().pool())
            .await?;
    assert!(!retained, "expired reader rows are reclaimed");
    drop(leadership);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn pesign_import_rejects_expired_certificate_for_an_unexpired_key() -> anyhow::Result<()> {
    let fixture = start().await?;
    let (source, _) =
        publish_followup(&fixture, OffsetDateTime::now_utc() - TimeDuration::days(1)).await?;
    let final_build = fixture
        .claim_using(PgBuildJobQueue::new(fixture.db()).with_pesign_followups())
        .await?;
    assert_eq!(final_build.job.id, source.job.id);
    let files = fixture.stage_rpm(final_build, RPM_1).await;
    assert_eq!(
        settlement(
            fixture
                .commit(final_build, BuildOutcome::Succeeded, files)
                .await
        )
        .await,
        CommitResponse::Accepted,
    );
    // Model successful signer settlement before certificate expiry without waiting
    // for the clock: the importer must enforce validity independently.
    let queue = PgSignTaskQueue::new(fixture.db());
    let claim = steps::claim(&queue, fixture.store.state.shard.id.0, 1, "test/pod/boot")
        .await?
        .pop()
        .context("final signing claim")?;
    assert_eq!(claim.item.job_attempt, final_build.job.attempt);
    steps::complete(&queue, &claim, FINGERPRINT).await?;
    assert!(importer::import_package(&fixture.store.state).await?);
    assert_eq!(fixture.state(final_build).await?, BuildJobState::Failed);
    let diagnostic: Option<String> =
        sqlx::query_scalar("SELECT failure_reason FROM build_jobs WHERE id = $1")
            .bind(final_build.job.id.get())
            .fetch_one(fixture.db().pool())
            .await?;
    assert_eq!(
        diagnostic.as_deref(),
        Some("pesign key or certificate is no longer valid for import")
    );
    assert_eq!(
        fixture
            .download(&format!("{REPO_URL}/{PACKAGE}/payload.rpm"))
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn pesign_low_disk_space_never_settles_the_first_round() -> anyhow::Result<()> {
    let fixture = start().await?;
    let source = fixture.schedule_job("", true, "<buildinfo/>").await?;
    bind_source(
        &fixture,
        source,
        OffsetDateTime::now_utc() + TimeDuration::days(1),
    )
    .await?;
    const CPIO: &[u8] = concat!(
        "070701",
        "00000001",
        "000081a4",
        "00000000",
        "00000000",
        "00000001",
        "00000000",
        "00000006",
        "00000000",
        "00000000",
        "00000000",
        "00000000",
        "0000000c",
        "00000000",
        "./module.ko\0\0\0",
        "module\0\0",
        "070701",
        "00000000",
        "00000000",
        "00000000",
        "00000000",
        "00000001",
        "00000000",
        "00000000",
        "00000000",
        "00000000",
        "00000000",
        "00000000",
        "0000000b",
        "00000000",
        "TRAILER!!!\0\0\0\0",
    )
    .as_bytes();
    let inputs = [
        (PESIGN_REPACKAGE_RECIPE, b"recipe".as_slice()),
        ("payload.rpm", RPM_1),
        ("driver.cpio.rsasign", CPIO),
        ("logfile", b"first build"),
    ];
    let committed = fixture.stage(source, &inputs).await;
    assert_eq!(
        settlement(
            fixture
                .commit(source, BuildOutcome::Succeeded, committed)
                .await
        )
        .await,
        CommitResponse::Accepted,
    );
    let exhausted = tempfile::tempdir()?;
    let state = &fixture.store.state;
    let volume = Volume::open(
        exhausted.path(),
        VolumeIdentity::new("repo", &state.shard.name),
        VolumeOptions {
            reserve_free_bytes: u64::MAX,
            ..Default::default()
        },
    )
    .await?;
    assert!(matches!(
        volume.writer().await,
        Err(StoreError::InsufficientSpace)
    ));
    let replica = Repostore::open(
        volume,
        &ShardEndpoint {
            kind: ShardKind::Repository,
            id: state.shard.id,
            name: state.shard.name.clone(),
            internal_url: "http://repo.test".parse()?,
            external_url: "https://gateway.test/repos/main".parse()?,
        },
        fixture.db().clone(),
        state.auth.clone(),
        VolumeSettings {
            root: exhausted.path().to_owned(),
            max_object_bytes: MAX_OBJECT_BYTES,
            evidence: None,
            pesign: state.pesign.clone(),
            plan_cache: None,
        },
    )
    .await?;
    let job = source.job;
    let files = RepoLayout::job_files(job.id, job.attempt)?;
    tokio::fs::create_dir_all(exhausted.path().join(files.as_str())).await?;
    let manifest = RepoLayout::job_manifest(job.id, job.attempt)?;
    tokio::fs::copy(
        fixture.dir.path().join(manifest.as_str()),
        exhausted.path().join(manifest.as_str()),
    )
    .await?;
    for (name, content) in inputs {
        let path = RepoLayout::job_file(job.id, job.attempt, name)?;
        tokio::fs::write(exhausted.path().join(path.as_str()), content).await?;
    }
    let queue = PgSignTaskQueue::new(fixture.db());
    let claim = steps::claim(&queue, state.shard.id.0, 1, "test/pod/boot")
        .await?
        .pop()
        .context("claim")?;
    let sidecar = RepoLayout::signed_file(job.id, job.attempt, claim.attempt.number(), SIDECAR)?;
    let signer = TestSigner::new().await?;
    run_claim(
        &replica,
        &queue,
        &signer.client(),
        claim,
        &CancellationToken::new(),
    )
    .await;
    assert_eq!(fixture.state(source).await?, BuildJobState::Signing);
    assert!(matches!(
        replica.state.volume.open_object(&sidecar).await,
        Err(StoreError::NotFound)
    ));
    assert!(
        PgBuildFollowups::new(fixture.db())
            .get(job.id)
            .await?
            .is_none()
    );
    assert!(!importer::import_package(&replica.state).await?);
    let rpm = RepoLayout::job_file(job.id, job.attempt, "payload.rpm")?;
    assert_eq!(
        tokio::fs::read(exhausted.path().join(rpm.as_str())).await?,
        RPM_1
    );
    fixture.close().await;
    Ok(())
}

async fn start() -> anyhow::Result<Fixture> {
    let policy = serde_json::from_value(serde_json::json!({
        "allowed_packages": [{"project":PROJECT, "package":PACKAGE}]
    }))?;
    Fixture::start_with_settings(MAX_OBJECT_BYTES, None, policy).await
}

async fn bind_source(
    fixture: &Fixture,
    source: JobLease,
    not_after: OffsetDateTime,
) -> anyhow::Result<PesignBinding> {
    let mut params = CertificateParams::default();
    params.not_before = not_after - TimeDuration::days(2);
    params.not_after = not_after;
    let cert = params.self_signed(&KeyPair::generate()?)?;
    let pem = cert.pem();
    let mut tx = fixture.db().pool().begin().await?;
    let project: i64 = sqlx::query_scalar("SELECT project_id FROM repositories WHERE id = $1")
        .bind(fixture.target.repository_id)
        .fetch_one(&mut *tx)
        .await?;
    let key = PgSigningKeys.create_or_replace(
        &mut tx,
        Some(project),
        &NewSigningKey {
            fingerprint: FINGERPRINT,
            algorithm: "RSA",
            key_size: 2048,
            user_id: "Test signer",
            public_key: "-----BEGIN PGP PUBLIC KEY BLOCK-----\nfixture\n-----END PGP PUBLIC KEY BLOCK-----",
            ssl_certificate: Some(&pem),
            expires_at: None,
        },
        &WrappedSecret::new("test".into(), vec![1]),
    )
    .await?;
    tx.commit().await?;
    let binding = PesignBinding {
        key_id: key.id,
        fingerprint: FINGERPRINT.into(),
        cert_der_sha256: Sha256::digest(cert.der()).into(),
    };
    PgPesignBindings::new(fixture.db())
        .bind(source, &binding)
        .await?;
    Ok(binding)
}

async fn publish_followup(
    fixture: &Fixture,
    not_after: OffsetDateTime,
) -> anyhow::Result<(JobLease, i32)> {
    let source = fixture.schedule_job("", true, "<buildinfo/>").await?;
    let binding = bind_source(fixture, source, not_after).await?;
    let inputs: [(&str, &[u8]); 4] = [
        (PESIGN_REPACKAGE_RECIPE, b"recipe"),
        ("payload.rpm", b"rpm"),
        (REQUEST, b"request"),
        ("logfile", b"first build"),
    ];
    let committed = fixture.stage(source, &inputs).await;
    assert_eq!(
        settlement(
            fixture
                .commit(source, BuildOutcome::Succeeded, committed.clone())
                .await
        )
        .await,
        CommitResponse::Accepted,
    );
    let state = &fixture.store.state;
    let queue = PgSignTaskQueue::new(fixture.db());
    let shard = state.shard.id.0;
    let earlier = steps::claim(&queue, shard, 1, "test/old/boot")
        .await?
        .pop()
        .context("claim")?;
    queue.defer(&earlier, SignDeferral::Shutdown).await?;
    let winner = steps::claim(&queue, shard, 1, "test/new/boot")
        .await?
        .pop()
        .context("winner")?;
    let job = source.job;
    let winner_number = winner.attempt.number();
    let signature = RepoLayout::signed_file(job.id, job.attempt, winner_number, SIDECAR)?;
    let loser = RepoLayout::signed_file(job.id, job.attempt, earlier.attempt.number(), SIDECAR)?;
    write_file(fixture, &signature, SIGNATURE).await?;
    write_file(fixture, &loser, b"abandoned").await?;

    let entry = file(SIDECAR, SIGNATURE);
    let mut checksums = BTreeMap::from([(SIDECAR.to_owned(), entry.md5)]);
    let mut originals = Vec::with_capacity(committed.len());
    for file in committed {
        let basename = file.name.rsplit('/').next().context("basename")?;
        checksums.insert(basename.to_owned(), file.md5);
        let path = RepoLayout::job_file(job.id, job.attempt, &file.name)?;
        originals.push(FollowupFile {
            name: file.name,
            volume_ref: path.as_str().to_owned(),
            size: file.size,
            sha256: file.sha256,
        });
    }
    let metadata =
        RepoLayout::signed_file(job.id, job.attempt, winner_number, PESIGN_MD5_METADATA)?;
    write_file(fixture, &metadata, &serde_json::to_vec(&checksums)?).await?;
    queue
        .complete_for_followup(
            &winner,
            &binding,
            &FollowupManifest {
                version: 1,
                originals,
                signatures: vec![FollowupFile {
                    name: entry.name,
                    volume_ref: signature.as_str().to_owned(),
                    size: entry.size,
                    sha256: entry.sha256,
                }],
            },
        )
        .await?;
    Ok((source, winner_number))
}

async fn write_file(fixture: &Fixture, path: &VolumePath, bytes: &[u8]) -> anyhow::Result<()> {
    let mut writer = fixture.store.state.volume.writer().await?;
    writer.write_chunk(bytes).await?;
    writer
        .commit_new_verified(path, |_| Ok::<_, anyhow::Error>(()))
        .await?;
    Ok(())
}
