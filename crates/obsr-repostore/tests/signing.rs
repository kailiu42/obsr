#[path = "signing/apk.rs"]
mod apk;
#[path = "signing/import.rs"]
pub(super) mod import;

use std::cell::RefCell;
use std::collections::HashMap;
use std::future::{Future, poll_fn};
use std::io::{Read as _, Write as _};
use std::num::NonZeroU64;
use std::os::unix::fs::MetadataExt as _;
use std::path::PathBuf;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use anyhow::{Context as _, Result};
use metrics::atomics::AtomicU64;
use metrics::{
    Counter, Gauge, Histogram, Key, KeyName, Label, Metadata, Recorder, SharedString, Unit,
};
use obsr_db::build::binaries::{BinaryRepository as _, PgBinaries};
use obsr_db::build::jobs::{BuildJobRepository as _, CancelMode};
use obsr_db::lease::Claim;
use obsr_db::sign::{
    PgSignTaskQueue, SignCompletion, SignDeferral, SignDeferred, SignTask, SignTaskError,
};
use obsr_db::testing::expire_sign_task_lease;
use obsr_db::wakeup::{PgWakeupBus, Subscription as _, Topic, Wakeup, WakeupBus as _};
use obsr_model::types::ResourceTelemetry;
use obsr_storage_client::sign::SignClient;
use obsr_storage_client::sign::proto::SignatureType;
use obsr_storage_client::sign::testing::{Fault, TestSigner};
use pgp::composed::{Deserializable as _, DetachedSignature};
use rpm::PackageMetadata;
use tokio_util::sync::CancellationToken;
use tonic::Code;

use super::{
    BuildJobState, BuildOutcome, CommitResponse, Fixture, JobLease, LeaderElector, PACKAGE,
    PROJECT, PgBuildJobs, REPO_URL, RPM_1, RepoLayout, SchedulerEpoch, StatusCode, VERIFY,
    VIEW_TIMEOUT, Volume, VolumeIdentity, VolumeOptions, bytes, file as commit_file, importer,
    settlement, timeout,
};
use crate::signing::{run_claim, run_with_intervals, steps};

const RPM_NAME: &str = "payload.rpm";
const LOG: &[u8] = b"build completed; result should be archived\n";
const ARCH_NAME: &str = "nested/package-1-1-any.pkg.tar.zst";
const ARCH_BYTES: &[u8] = b"the package is signed as opaque compressed bytes";

async fn commit(fixture: &Fixture, artifacts: &[(&str, &'static [u8])]) -> Result<JobLease> {
    commit_with_buildtime(fixture, artifacts, 1_700_000_011).await
}

async fn commit_with_buildtime(
    fixture: &Fixture,
    artifacts: &[(&str, &'static [u8])],
    buildtime: u64,
) -> Result<JobLease> {
    commit_with_buildinfo(
        fixture,
        artifacts,
        &format!("<buildinfo><buildtime>{buildtime}</buildtime></buildinfo>"),
    )
    .await
}

async fn commit_with_buildinfo(
    fixture: &Fixture,
    artifacts: &[(&str, &'static [u8])],
    buildinfo: &str,
) -> Result<JobLease> {
    let lease = fixture
        .schedule_job(&format!("{VERIFY}  {PACKAGE}\n"), true, buildinfo)
        .await?;
    let mut files = fixture.stage(lease, artifacts).await;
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
        CommitResponse::Accepted
    );
    assert_eq!(fixture.state(lease).await?, BuildJobState::Signing);
    Ok(lease)
}

fn rpm_path(fixture: &Fixture, lease: JobLease) -> Result<PathBuf> {
    let path = RepoLayout::job_file(lease.job.id, lease.job.attempt, RPM_NAME)?;
    Ok(fixture.dir.path().join(path.as_str()))
}

async fn claim_one(fixture: &Fixture, queue: &PgSignTaskQueue) -> Result<Claim<SignTask>> {
    let mut claims =
        steps::claim(queue, fixture.store.state.shard.id.0, 1, "test/pod/boot").await?;
    claims.pop().context("expected a due signing task")
}

async fn due(fixture: &Fixture, task: i64) -> Result<()> {
    sqlx::query("UPDATE sign_tasks SET run_at = now() WHERE id = $1")
        .bind(task)
        .execute(fixture.db().pool())
        .await?;
    Ok(())
}

async fn reclaim(
    fixture: &Fixture,
    queue: &PgSignTaskQueue,
    old_claim: &Claim<SignTask>,
) -> Result<Claim<SignTask>> {
    assert!(expire_sign_task_lease(fixture.db().pool(), old_claim.id).await?);
    assert!(matches!(
        steps::renew(queue, old_claim).await,
        Err(SignTaskError::LeaseLost(_))
    ));
    assert_eq!(steps::reap(queue).await?, 1);
    due(fixture, old_claim.id).await?;
    let new_claim = claim_one(fixture, queue).await?;
    assert_eq!(new_claim.id, old_claim.id);
    assert_eq!(new_claim.attempt.number(), old_claim.attempt.number() + 1);
    Ok(new_claim)
}

async fn task_state(fixture: &Fixture, task: i64) -> Result<String> {
    Ok(
        sqlx::query_scalar("SELECT state FROM sign_tasks WHERE id = $1")
            .bind(task)
            .fetch_one(fixture.db().pool())
            .await?,
    )
}

async fn set_attempt_budget(fixture: &Fixture, lease: JobLease, budget: i32) -> Result<i64> {
    Ok(
        sqlx::query_scalar(
            "UPDATE sign_tasks SET max_attempts = $2 WHERE job_id = $1 RETURNING id",
        )
        .bind(lease.job.id.get())
        .bind(budget)
        .fetch_one(fixture.db().pool())
        .await?,
    )
}

async fn assert_task(fixture: &Fixture, task: i64, expected: (&str, i32, i32)) -> Result<()> {
    let (state, attempt, deferrals): (String, i32, i32) =
        sqlx::query_as("SELECT state, attempt, deferrals FROM sign_tasks WHERE id = $1")
            .bind(task)
            .fetch_one(fixture.db().pool())
            .await?;
    assert_eq!(
        (state.as_str(), attempt, deferrals),
        expected,
        "task {task}"
    );
    Ok(())
}

async fn verified_rpm(data: &[u8], client: &SignClient) -> Result<u32> {
    let mut input = data;
    let rpm = PackageMetadata::parse(&mut input)?;
    let signatures = rpm.raw_signatures()?;
    let [signature] = signatures.as_slice() else {
        anyhow::bail!("expected one signature, got {}", signatures.len());
    };
    let signature = DetachedSignature::from_bytes(signature.as_ref())?;
    let params = client.prepare(PROJECT, SignatureType::Binary, None).await?;
    let offsets = rpm.get_package_segment_offsets();
    signature.verify(
        &params.public_key().primary_key,
        &data[offsets.header as usize..offsets.payload as usize],
    )?;
    Ok(signature
        .signature
        .created()
        .context("missing signature time")?
        .as_secs())
}

#[tokio::test]
async fn a_durable_private_set_does_not_win_without_the_live_lease() -> Result<()> {
    let fixture = Fixture::start().await?;
    let signer = TestSigner::new().await?;
    let client = signer.client();
    let lease = commit(&fixture, &[(ARCH_NAME, ARCH_BYTES)]).await?;
    let queue = PgSignTaskQueue::new(fixture.db());
    let old = claim_one(&fixture, &queue).await?;
    let original_manifest = RepoLayout::job_manifest(lease.job.id, lease.job.attempt)?;
    let original_manifest = fixture.dir.path().join(original_manifest.as_str());
    let worker_manifest = tokio::fs::read(&original_manifest).await?;

    let abandoned = steps::write_arch_outputs(&fixture.store, &old, &client)
        .await?
        .context("write the initial signing attempt")?;
    let sidecar = &abandoned.manifest().files[0].name;
    let disk_path = |claim: &Claim<SignTask>| -> Result<PathBuf> {
        let path = RepoLayout::signed_file(
            lease.job.id,
            lease.job.attempt,
            claim.attempt.number(),
            sidecar,
        )?;
        Ok(fixture.dir.path().join(path.as_str()))
    };
    let abandoned_path = disk_path(&old)?;
    let abandoned_signature = tokio::fs::read(&abandoned_path).await?;
    assert_eq!(fixture.state(lease).await?, BuildJobState::Signing);
    assert!(!importer::import_package(&fixture.store.state).await?);

    let winner = reclaim(&fixture, &queue, &old).await?;
    assert!(matches!(
        steps::complete_with_outputs(&queue, &old, &abandoned).await,
        Err(SignTaskError::LeaseLost(_))
    ));
    assert!(matches!(
        steps::complete_with_outputs(&queue, &winner, &abandoned).await,
        Err(SignTaskError::InvalidOutputs(_))
    ));
    assert_eq!(fixture.state(lease).await?, BuildJobState::Signing);

    run_claim(
        &fixture.store,
        &queue,
        &client,
        winner.clone(),
        &CancellationToken::new(),
    )
    .await;
    assert_eq!(task_state(&fixture, winner.id).await?, "succeeded");
    let winner_path = disk_path(&winner)?;
    assert_ne!(
        tokio::fs::metadata(&abandoned_path).await?.ino(),
        tokio::fs::metadata(&winner_path).await?.ino(),
        "the attempts must not share an inode"
    );
    let signature = tokio::fs::read(winner_path).await?;
    let key = client.prepare(PROJECT, SignatureType::Binary, None).await?;
    let packet = DetachedSignature::from_bytes(&signature[..])?;
    packet.verify(&key.public_key().primary_key, ARCH_BYTES)?;
    assert_eq!(
        packet
            .signature
            .created()
            .context("signature creation time")?
            .as_secs(),
        1_700_000_011
    );
    assert_eq!(tokio::fs::read(abandoned_path).await?, abandoned_signature);
    let json: sqlx::types::Json<obsr_db::sign::SignedOutputs> =
        sqlx::query_scalar("SELECT signed_outputs FROM sign_tasks WHERE id = $1")
            .bind(winner.id)
            .fetch_one(fixture.db().pool())
            .await?;
    assert_eq!(json.0.sign_attempt, winner.attempt.number());
    assert_eq!(json.0.format, obsr_db::sign::SignedFormat::Arch);
    let [file] = json.0.files.as_slice() else {
        anyhow::bail!("expected one winning signature, got {:?}", json.0.files);
    };
    assert_eq!(file.source_name, ARCH_NAME);
    assert_eq!(file.name.as_str(), sidecar);
    assert_eq!(fixture.state(lease).await?, BuildJobState::Finished);
    assert_eq!(tokio::fs::read(original_manifest).await?, worker_manifest);
    let source = RepoLayout::job_file(lease.job.id, lease.job.attempt, ARCH_NAME)?;
    assert_eq!(
        tokio::fs::read(fixture.dir.path().join(source.as_str())).await?,
        ARCH_BYTES
    );
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn arch_output_rejects_corruption_and_signer_faults_without_leaving_a_sidecar() -> Result<()>
{
    let fixture = Fixture::start().await?;
    let signer = TestSigner::new().await?;
    let client = signer.client();
    let lease = commit(&fixture, &[(ARCH_NAME, ARCH_BYTES)]).await?;
    let queue = PgSignTaskQueue::new(fixture.db());
    let claim = claim_one(&fixture, &queue).await?;
    let destination =
        RepoLayout::signed_attempt(lease.job.id, lease.job.attempt, claim.attempt.number())?;

    signer.set_fault(Fault::BadSignature);
    assert!(matches!(
        steps::write_arch_outputs(&fixture.store, &claim, &client).await,
        Err(steps::StepError::Retry(_))
    ));
    signer.set_fault(Fault::MissingKey);
    assert!(matches!(
        steps::write_arch_outputs(&fixture.store, &claim, &client).await,
        Err(steps::StepError::Permanent(_))
    ));
    signer.set_fault(Fault::None);
    let source = RepoLayout::job_file(lease.job.id, lease.job.attempt, ARCH_NAME)?;
    // A size check alone cannot detect changes to the sealed bytes.
    tokio::fs::write(
        fixture.dir.path().join(source.as_str()),
        vec![0; ARCH_BYTES.len()],
    )
    .await?;
    assert!(matches!(
        steps::write_arch_outputs(&fixture.store, &claim, &client).await,
        Err(steps::StepError::Permanent(error)) if error.contains("does not match its submission")
    ));
    assert!(!fixture.store.state.volume.tree_exists(&destination).await?);
    assert_eq!(fixture.state(lease).await?, BuildJobState::Signing);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn failed_verification_never_publishes_and_verified_outputs_cannot_be_replaced() -> Result<()>
{
    use obsr_filestore::StoreError;

    let dir = tempfile::tempdir()?;
    let volume = Volume::open(
        dir.path(),
        VolumeIdentity::new("repo", "main"),
        VolumeOptions::default(),
    )
    .await?;
    let path = "private/file.sig".parse()?;
    let verify = |stage: &mut std::fs::File| {
        let mut packet = [0; 11];
        stage.read_exact(&mut packet)?;
        if &packet != b"good packet" {
            return Err(StoreError::Collision);
        }
        Ok(())
    };
    let mut rejected = volume.writer().await?;
    rejected.write_chunk(b"evil packet").await?;
    let failure = rejected.commit_new_verified(&path, verify).await;
    assert!(matches!(failure, Err(StoreError::Collision)));
    assert!(matches!(
        volume.open_object(&path).await,
        Err(StoreError::NotFound)
    ));
    assert!(std::fs::read_dir(dir.path().join(".tmp"))?.next().is_none());

    let mut first = volume.writer().await?;
    first.write_chunk(b"good packet").await?;
    first.commit_new_verified(&path, verify).await?;
    let inode = volume.open_object(&path).await?.ino();
    let mut replay = volume.writer().await?;
    replay.write_chunk(b"good packet").await?;
    assert!(matches!(
        replay.commit_new_verified(&path, verify).await,
        Err(StoreError::AlreadyExists)
    ));
    assert_eq!(volume.open_object(&path).await?.ino(), inode);
    Ok(())
}

#[tokio::test]
async fn executor_finishes_and_wakes_import_without_mutating_an_existing_link() -> Result<()> {
    const SUBMITTED: &[(&str, &[u8])] = &[
        (RPM_NAME, RPM_1),
        ("_statistics", b"wallclock=5\n"),
        ("nested/rpmlint.log", b"lint completed\n"),
        ("logfile", LOG),
        ("meta", b"fedcba9876543210fedcba9876543210  pkg\n"),
        ("_buildenv", b"LC_ALL=C\n"),
    ];

    let fixture = Fixture::start_with_evidence(NonZeroU64::new(1024 * 1024).unwrap()).await?;
    let signer = TestSigner::new().await?;
    let client = signer.client();
    let lease = fixture
        .schedule_job(
            &format!("{VERIFY}  {PACKAGE}\n"),
            true,
            "<buildinfo><buildtime>1700000011</buildtime></buildinfo>",
        )
        .await?;
    let mut manifest = fixture.stage(lease, SUBMITTED).await;
    assert_eq!(
        settlement(
            fixture
                .commit_with_resolution(
                    lease,
                    BuildOutcome::Succeeded,
                    manifest.clone(),
                    Some(ResourceTelemetry {
                        main_wall_ms: Some(50),
                        evidence: Some("control-plane observation".into()),
                        ..ResourceTelemetry::default()
                    }),
                    None,
                )
                .await,
        )
        .await,
        CommitResponse::Accepted,
    );
    assert_eq!(fixture.state(lease).await?, BuildJobState::Signing);
    fixture.assert_evidence(lease, SUBMITTED)?;
    manifest.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    let db_manifest: serde_json::Value =
        sqlx::query_scalar("SELECT manifest FROM build_jobs WHERE id = $1")
            .bind(lease.job.id.get())
            .fetch_one(fixture.db().pool())
            .await?;
    assert_eq!(db_manifest, serde_json::to_value(&manifest)?);
    let seal = RepoLayout::job_manifest(lease.job.id, lease.job.attempt)?;
    let sealed_manifest: serde_json::Value =
        serde_json::from_slice(&tokio::fs::read(fixture.dir.path().join(seal.as_str())).await?)?;
    assert_eq!(
        sealed_manifest,
        serde_json::json!({"lease_id": lease.lease_id, "outcome": "succeeded", "files": db_manifest}),
    );
    let path = rpm_path(&fixture, lease)?;
    let pinned = fixture.dir.path().join("pinned.rpm");
    tokio::fs::hard_link(&path, &pinned).await?;

    let bus = PgWakeupBus::connect(fixture.db()).await?;
    let mut subscription = bus.subscribe(&[Topic::Dispatch]).await?;
    let hint = format!("import:{}", fixture.store.state.shard.id);
    let stop = CancellationToken::new();
    tokio::try_join!(fixture.store.run_signing(&client, &stop), async {
        timeout(VIEW_TIMEOUT, async {
            while let Some(wakeup) = subscription.recv().await {
                if matches!(wakeup, Wakeup::Hint { hint: received, .. } if received == hint) {
                    return Ok(());
                }
            }
            anyhow::bail!("signing import wakeup stream closed")
        })
        .await
        .context("timed out waiting for the import wakeup")??;
        stop.cancel();
        Ok(())
    })?;
    assert_eq!(fixture.state(lease).await?, BuildJobState::Finished);
    let signed = tokio::fs::read(path).await?;
    let created = verified_rpm(&signed, &client).await?;
    let prepared = client
        .prepare(PROJECT, SignatureType::Binary, Some(1_700_000_011))
        .await?;
    assert_eq!(created, prepared.created());
    assert_eq!(tokio::fs::read(pinned).await?, RPM_1);
    assert_ne!(signed, RPM_1);

    importer::interrupt_import(&fixture.store.state, importer::CrashPoint::PgCommitted).await?;
    importer::recover(&fixture.store.state).await?;
    assert_eq!(fixture.state(lease).await?, BuildJobState::Done);
    let response = fixture
        .download(&format!("{REPO_URL}/{PACKAGE}/{RPM_NAME}"))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(bytes(response).await.as_ref(), signed.as_slice());
    let sealed = RepoLayout::job_attempt(lease.job.id, lease.job.attempt)?;
    assert!(!fixture.dir.path().join(sealed.as_str()).try_exists()?);
    fixture.assert_evidence(lease, SUBMITTED)?;
    let archive = fixture.archived_attempt(lease);
    for (path, expected) in [
        (archive.join("files"), 6),
        (archive.join("files/nested"), 1),
        (archive, 2),
    ] {
        assert_eq!(std::fs::read_dir(&path)?.count(), expected, "{path:?}");
    }
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn competing_claims_preserve_late_valid_writeback_and_skip_it_on_retry() -> Result<()> {
    let fixture = Fixture::start().await?;
    let signer = TestSigner::new().await?;
    let client = signer.client();
    let rotated = TestSigner::with_seed(1_600_000_001).await?;
    let rotated_client = rotated.client();
    let lease = commit(&fixture, &[(RPM_NAME, RPM_1)]).await?;
    let path = rpm_path(&fixture, lease)?;
    let queue = PgSignTaskQueue::new(fixture.db());
    let shard = fixture.store.state.shard.id.0;
    let (first, second) = tokio::try_join!(
        steps::claim(&queue, shard, 1, "shard/first/boot"),
        steps::claim(&queue, shard, 1, "shard/second/boot"),
    )?;
    assert_eq!(
        first.len() + second.len(),
        1,
        "only one live claim for a task"
    );
    let old_claim = first
        .into_iter()
        .chain(second)
        .next()
        .context("missing winning claim")?;
    assert!(steps::renew(&queue, &old_claim).await? >= old_claim.lease_expires_at);
    let task = steps::load(&fixture.store, &old_claim, &client)
        .await?
        .context("task input")?;
    let steps::Preparation::Prepared(file) = steps::prepare(&task, RPM_NAME).await? else {
        anyhow::bail!("unsigned RPM should be ready to sign");
    };
    let signature = file
        .params(&task, &client)
        .await?
        .digest(file.header())?
        .sign(&client)
        .await?;
    let new_claim = reclaim(&fixture, &queue, &old_claim).await?;

    steps::write_back(&task, file, signature).await?;
    let written = tokio::fs::read(&path).await?;
    verified_rpm(&written, &client).await?;
    assert!(matches!(
        steps::complete(&queue, &old_claim, task.fingerprint()).await,
        Err(SignTaskError::LeaseLost(_)),
    ));
    let replaced_key = steps::load(&fixture.store, &new_claim, &rotated_client)
        .await?
        .context("rotated retry input")?;
    assert_ne!(replaced_key.fingerprint(), task.fingerprint());
    let steps::Preparation::Prepared(file) = steps::prepare(&replaced_key, RPM_NAME).await? else {
        anyhow::bail!("RPM signed by another key should be ready to sign");
    };
    let signature = file
        .params(&replaced_key, &rotated_client)
        .await?
        .digest(file.header())?
        .sign(&rotated_client)
        .await?;
    let retry_claim = reclaim(&fixture, &queue, &new_claim).await?;
    let retry = steps::load(&fixture.store, &retry_claim, &client)
        .await?
        .context("retry input")?;
    assert!(matches!(
        steps::prepare(&retry, RPM_NAME).await?,
        steps::Preparation::AlreadySigned
    ));
    assert!(matches!(
        steps::write_back(&replaced_key, file, signature).await,
        Err(steps::StepError::Retry(_))
    ));

    signer.set_fault(Fault::BackendError);
    run_claim(
        &fixture.store,
        &queue,
        &client,
        retry_claim,
        &CancellationToken::new(),
    )
    .await;
    assert_eq!(fixture.state(lease).await?, BuildJobState::Finished);
    assert_eq!(tokio::fs::read(path).await?, written);
    let (first_import, second_import) = tokio::try_join!(
        importer::import_package(&fixture.store.state),
        importer::import_package(&fixture.store.state),
    )?;
    assert_ne!(
        first_import, second_import,
        "import the signed attempt once"
    );
    let response = fixture
        .download(&format!("{REPO_URL}/{PACKAGE}/{RPM_NAME}"))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(bytes(response).await.as_ref(), written.as_slice());
    let expected = commit_file(RPM_NAME, &written);
    assert_ne!(expected.sha256, commit_file(RPM_NAME, RPM_1).sha256);
    let mut conn = fixture.db().pool().acquire().await?;
    let files = PgBinaries
        .list_package(&mut conn, &fixture.target, &fixture.package.clone().into())
        .await?;
    let [rpm] = files.as_slice() else {
        anyhow::bail!("expected exactly one signed RPM: {files:?}");
    };
    fixture
        .assert_provenance(&mut conn, lease.job, &[(rpm.id, &expected)])
        .await?;
    drop(conn);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn rotated_claim_writes_first_and_fences_late_writeback() -> Result<()> {
    let fixture = Fixture::start().await?;
    let signer = TestSigner::new().await?;
    let client = signer.client();
    let rotated = TestSigner::with_seed(1_600_000_001).await?;
    let rotated_client = rotated.client();
    let lease = commit(&fixture, &[(RPM_NAME, RPM_1)]).await?;
    let path = rpm_path(&fixture, lease)?;
    let queue = PgSignTaskQueue::new(fixture.db());

    let old_claim = claim_one(&fixture, &queue).await?;
    let old = steps::load(&fixture.store, &old_claim, &client)
        .await?
        .context("original task input")?;
    let steps::Preparation::Prepared(pinned) = steps::prepare(&old, RPM_NAME).await? else {
        anyhow::bail!("unsigned RPM should be ready to sign");
    };
    let old_signature = pinned
        .params(&old, &client)
        .await?
        .digest(pinned.header())?
        .sign(&client)
        .await?;

    let new_claim = reclaim(&fixture, &queue, &old_claim).await?;
    let new = steps::load(&fixture.store, &new_claim, &rotated_client)
        .await?
        .context("rotated task input")?;
    assert_ne!(new.fingerprint(), old.fingerprint());
    let steps::Preparation::Prepared(file) = steps::prepare(&new, RPM_NAME).await? else {
        anyhow::bail!("unsigned RPM should be ready for the rotated key");
    };
    let new_signature = file
        .params(&new, &rotated_client)
        .await?
        .digest(file.header())?
        .sign(&rotated_client)
        .await?;
    steps::write_back(&new, file, new_signature).await?;
    let written = tokio::fs::read(&path).await?;
    verified_rpm(&written, &rotated_client).await?;

    assert!(matches!(
        steps::write_back(&old, pinned, old_signature).await,
        Err(steps::StepError::Retry(_))
    ));
    assert!(matches!(
        steps::complete(&queue, &old_claim, old.fingerprint()).await,
        Err(SignTaskError::LeaseLost(_))
    ));
    assert_eq!(
        steps::complete(&queue, &new_claim, new.fingerprint()).await?,
        SignCompletion::Succeeded
    );
    assert_eq!(tokio::fs::read(path).await?, written);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn signer_faults_leave_bytes_untouched_and_retry_exhaustion_only_archives_failure()
-> Result<()> {
    let fixture = Fixture::start().await?;
    let signer = TestSigner::new().await?;
    let client = signer.client();
    let lease = commit(&fixture, &[(RPM_NAME, RPM_1)]).await?;
    let path = rpm_path(&fixture, lease)?;
    let queue = PgSignTaskQueue::new(fixture.db());
    let task_id = set_attempt_budget(&fixture, lease, 3).await?;
    for (i, fault) in [
        Fault::BackendError,
        Fault::BadSignature,
        Fault::Status(Code::Internal),
    ]
    .into_iter()
    .enumerate()
    {
        let claim = claim_one(&fixture, &queue).await?;
        assert_eq!(claim.id, task_id);
        signer.set_fault(fault);
        run_claim(
            &fixture.store,
            &queue,
            &client,
            claim,
            &CancellationToken::new(),
        )
        .await;
        assert_eq!(task_state(&fixture, task_id).await?, "running");
        assert_eq!(fixture.state(lease).await?, BuildJobState::Signing);
        assert_eq!(tokio::fs::read(&path).await?, RPM_1);
        assert!(expire_sign_task_lease(fixture.db().pool(), task_id).await?);
        assert_eq!(steps::reap(&queue).await?, 1);
        if i < 2 {
            assert_eq!(task_state(&fixture, task_id).await?, "pending");
            due(&fixture, task_id).await?;
        }
    }
    assert_eq!(task_state(&fixture, task_id).await?, "failed");
    assert_eq!(fixture.state(lease).await?, BuildJobState::Finished);
    assert!(importer::import_package(&fixture.store.state).await?);
    let log = fixture
        .download(&format!("{REPO_URL}/{PACKAGE}/_log"))
        .await;
    assert_eq!(log.status(), StatusCode::OK);
    assert_eq!(bytes(log).await, LOG);
    let binary = fixture
        .download(&format!("{REPO_URL}/{PACKAGE}/{RPM_NAME}"))
        .await;
    assert_eq!(binary.status(), StatusCode::NOT_FOUND);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn prolonged_signer_outage_does_not_exhaust_the_retry_budget() -> Result<()> {
    let fixture = Fixture::start().await?;
    let signer = TestSigner::new().await?;
    let client = signer.client();
    let lease = commit(&fixture, &[(RPM_NAME, RPM_1)]).await?;
    let path = rpm_path(&fixture, lease)?;
    let url = format!("{REPO_URL}/{PACKAGE}/{RPM_NAME}");
    let queue = PgSignTaskQueue::new(fixture.db());
    let task = set_attempt_budget(&fixture, lease, 2).await?;
    let shutdown = CancellationToken::new();

    signer.set_fault(Fault::Unavailable);
    for attempt in 1..=6 {
        let claim = claim_one(&fixture, &queue).await?;
        assert_eq!(claim.id, task);
        assert_eq!(claim.attempt.number(), attempt);
        run_claim(&fixture.store, &queue, &client, claim, &shutdown).await;
        assert_task(&fixture, task, ("pending", attempt, attempt)).await?;
        assert_eq!(tokio::fs::read(&path).await?, RPM_1);
        assert_eq!(fixture.state(lease).await?, BuildJobState::Signing);
        assert!(!importer::import_package(&fixture.store.state).await?);
        assert_eq!(fixture.download(&url).await.status(), StatusCode::NOT_FOUND);
        due(&fixture, task).await?;
    }

    signer.set_fault(Fault::None);
    let claim = claim_one(&fixture, &queue).await?;
    run_claim(&fixture.store, &queue, &client, claim, &shutdown).await;
    assert_task(&fixture, task, ("succeeded", 7, 6)).await?;
    assert!(importer::import_package(&fixture.store.state).await?);
    let downloaded = fixture.download(&url).await;
    assert_eq!(downloaded.status(), StatusCode::OK);
    verified_rpm(&bytes(downloaded).await, &client).await?;
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn only_reaped_signer_statuses_exhaust_the_retry_budget() -> Result<()> {
    let unavailable = [
        Code::Unavailable,
        Code::Cancelled,
        Code::DeadlineExceeded,
        Code::ResourceExhausted,
        Code::Unauthenticated,
        Code::PermissionDenied,
    ];
    let reapable = [
        Code::Internal,
        Code::FailedPrecondition,
        Code::Unknown,
        Code::Aborted,
        Code::AlreadyExists,
        Code::Unimplemented,
        Code::DataLoss,
    ];
    let fixture = Fixture::start().await?;
    let signer = TestSigner::new().await?;
    let client = signer.client();
    let lease = commit(&fixture, &[(RPM_NAME, RPM_1)]).await?;
    let queue = PgSignTaskQueue::new(fixture.db());
    let budget = i32::try_from(reapable.len())?;
    let task = set_attempt_budget(&fixture, lease, budget).await?;
    let shutdown = CancellationToken::new();

    let mut unavailable = unavailable.into_iter();
    let mut deferrals = 0;
    for (index, retryable_code) in (1..=budget).zip(reapable) {
        if let Some(code) = unavailable.next() {
            signer.set_fault(Fault::Status(code));
            let claim = claim_one(&fixture, &queue).await?;
            let attempt = claim.attempt.number();
            run_claim(&fixture.store, &queue, &client, claim, &shutdown).await;
            deferrals += 1;
            assert_task(&fixture, task, ("pending", attempt, deferrals)).await?;
            due(&fixture, task).await?;
        }
        signer.set_fault(Fault::Status(retryable_code));
        let claim = claim_one(&fixture, &queue).await?;
        let attempt = claim.attempt.number();
        run_claim(&fixture.store, &queue, &client, claim, &shutdown).await;
        assert_task(&fixture, task, ("running", attempt, deferrals)).await?;
        assert!(expire_sign_task_lease(fixture.db().pool(), task).await?);
        assert_eq!(steps::reap(&queue).await?, 1, "after {retryable_code:?}");
        if index == budget {
            assert_task(&fixture, task, ("failed", budget + deferrals, deferrals)).await?;
        } else {
            assert_task(&fixture, task, ("pending", attempt, deferrals)).await?;
            assert_eq!(fixture.state(lease).await?, BuildJobState::Signing);
            due(&fixture, task).await?;
        }
    }
    assert_eq!(fixture.state(lease).await?, BuildJobState::Finished);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn permanent_artifact_errors_finish_with_readable_build_diagnostics() -> Result<()> {
    let fixture = Fixture::start().await?;
    let signer = TestSigner::new().await?;
    let client = signer.client();
    let queue = PgSignTaskQueue::new(fixture.db());
    for (artifacts, missing, fault, diagnostic) in [
        (
            &[("disk.iso", RPM_1)][..],
            false,
            Fault::None,
            "signing is not supported for result disk.iso",
        ),
        (
            &[(ARCH_NAME, ARCH_BYTES), (RPM_NAME, RPM_1)],
            false,
            Fault::None,
            "mixed package formats",
        ),
        (
            &[(ARCH_NAME, ARCH_BYTES), ("package.deb", ARCH_BYTES)],
            false,
            Fault::None,
            "mixed package formats",
        ),
        (
            &[("package.ddeb", ARCH_BYTES), (ARCH_NAME, ARCH_BYTES)],
            false,
            Fault::None,
            "mixed package formats",
        ),
        (
            &[
                (ARCH_NAME, ARCH_BYTES),
                ("elsewhere/package-1-1-any.pkg.tar.zst", ARCH_BYTES),
            ],
            false,
            Fault::None,
            "duplicate basename",
        ),
        (
            &[
                (ARCH_NAME, ARCH_BYTES),
                ("elsewhere/package-1-1-any.pkg.tar.zst.sig", b"forged"),
            ],
            false,
            Fault::None,
            "reserved package sidecar",
        ),
        (
            &[("unrelated/orphan.pkg.tar.gz.sig", b"forged")],
            false,
            Fault::None,
            "reserved package sidecar",
        ),
        (
            &[(ARCH_NAME, ARCH_BYTES)],
            false,
            Fault::MissingKey,
            "no signing key is available",
        ),
        (
            &[("package.apk", ARCH_BYTES)],
            false,
            Fault::None,
            "APK signing requires explicit Repotype: apk",
        ),
        (
            &[("package.apk", ARCH_BYTES), (RPM_NAME, RPM_1)],
            false,
            Fault::None,
            "mixed package formats",
        ),
        (
            &[("package.apk", ARCH_BYTES), ("package.apk.sig", b"forged")],
            false,
            Fault::None,
            "reserved package sidecar",
        ),
        (
            &[(RPM_NAME, &b"invalid RPM"[..])],
            false,
            Fault::None,
            "truncated RPM metadata",
        ),
        (
            &[(RPM_NAME, RPM_1)],
            true,
            Fault::None,
            "sealed result payload.rpm is missing",
        ),
        (
            &[(RPM_NAME, RPM_1)],
            false,
            Fault::MissingKey,
            "no signing key is available",
        ),
        (
            &[(RPM_NAME, RPM_1)],
            false,
            Fault::Status(Code::InvalidArgument),
            "signer rejected the signing request",
        ),
        (
            &[(RPM_NAME, RPM_1)],
            false,
            Fault::Status(Code::OutOfRange),
            "signer rejected the signing request",
        ),
    ] {
        let lease = commit(&fixture, artifacts).await?;
        if missing {
            tokio::fs::remove_file(rpm_path(&fixture, lease)?).await?;
        }
        let claim = claim_one(&fixture, &queue).await?;
        let task_id = claim.id;
        signer.set_fault(fault);
        run_claim(
            &fixture.store,
            &queue,
            &client,
            claim,
            &CancellationToken::new(),
        )
        .await;
        assert_task(&fixture, task_id, ("failed", 1, 0)).await?;
        let (result, reason, diagnostic_on_task): (String, String, String) = sqlx::query_as(
            "SELECT j.result, j.failure_reason, t.last_error
             FROM sign_tasks t JOIN build_jobs j ON j.id = t.job_id WHERE t.id = $1",
        )
        .bind(task_id)
        .fetch_one(fixture.db().pool())
        .await?;
        assert_eq!(result, "failed");
        assert!(
            reason.contains(diagnostic),
            "unexpected failure reason: {reason}"
        );
        assert!(
            diagnostic_on_task.contains(diagnostic),
            "unexpected signing diagnostic: {diagnostic_on_task}"
        );
        assert!(importer::import_package(&fixture.store.state).await?);
        for (name, _) in artifacts {
            let name = name.rsplit('/').next().context("missing basename")?;
            let response = fixture
                .download(&format!("{REPO_URL}/{PACKAGE}/{name}"))
                .await;
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{name}");
        }
    }
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn future_build_timestamps_fail_on_first_claim_with_an_artifact_diagnostic() -> Result<()> {
    let fixture = Fixture::start().await?;
    let signer = TestSigner::new().await?;
    let client = signer.client();
    let queue = PgSignTaskQueue::new(fixture.db());
    let shutdown = CancellationToken::new();
    for buildtime in [u64::from(u32::MAX), u64::MAX] {
        let lease = commit_with_buildtime(&fixture, &[(RPM_NAME, RPM_1)], buildtime).await?;
        let claim = claim_one(&fixture, &queue).await?;
        let task_id = claim.id;
        run_claim(&fixture.store, &queue, &client, claim, &shutdown).await;
        assert_eq!(task_state(&fixture, task_id).await?, "failed");
        assert_eq!(fixture.state(lease).await?, BuildJobState::Finished);
        assert_eq!(tokio::fs::read(rpm_path(&fixture, lease)?).await?, RPM_1);
        let reason: String =
            sqlx::query_scalar("SELECT failure_reason FROM build_jobs WHERE id = $1")
                .bind(lease.job.id.get())
                .fetch_one(fixture.db().pool())
                .await?;
        assert!(reason.contains(RPM_NAME), "{reason}");
        assert!(reason.contains(&buildtime.to_string()), "{reason}");
        assert!(reason.contains("too far in the future"), "{reason}");
        assert!(importer::import_package(&fixture.store.state).await?);
    }
    fixture.close().await;
    Ok(())
}

struct ShutdownOnFile(CancellationToken);

impl metrics::HistogramFn for ShutdownOnFile {
    fn record(&self, _value: f64) {
        self.0.cancel();
    }
}

#[derive(Default)]
struct SignMetrics {
    counters: RefCell<HashMap<Key, Arc<AtomicU64>>>,
    gauges: RefCell<HashMap<Key, Arc<AtomicU64>>>,
    stop_after_file: Option<Histogram>,
}

impl SignMetrics {
    async fn record<T>(&self, work: impl Future<Output = T>) -> T {
        let mut work = pin!(work);
        // The signing loop and its claims are polled inline, not spawned.
        poll_fn(|cx| metrics::with_local_recorder(self, || work.as_mut().poll(cx))).await
    }

    fn count(&self, key: &Key) -> u64 {
        self.counters
            .borrow()
            .get(key)
            .map_or(0, |value| value.load(Ordering::Relaxed))
    }

    fn gauge(&self, key: &Key) -> Option<f64> {
        self.gauges
            .borrow()
            .get(key)
            .map(|value| f64::from_bits(value.load(Ordering::Relaxed)))
    }
}

impl Recorder for SignMetrics {
    fn describe_counter(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}

    fn describe_gauge(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}

    fn describe_histogram(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}

    fn register_counter(&self, key: &Key, _: &Metadata<'_>) -> Counter {
        Counter::from_arc(metric_cell(&self.counters, key))
    }

    fn register_gauge(&self, key: &Key, _: &Metadata<'_>) -> Gauge {
        Gauge::from_arc(metric_cell(&self.gauges, key))
    }

    fn register_histogram(&self, key: &Key, _: &Metadata<'_>) -> Histogram {
        if key.name() == "obsr_repostore_sign_file_seconds"
            && let Some(stop) = &self.stop_after_file
        {
            return stop.clone();
        }
        Histogram::noop()
    }
}

fn metric_cell(values: &RefCell<HashMap<Key, Arc<AtomicU64>>>, key: &Key) -> Arc<AtomicU64> {
    let mut values = values.borrow_mut();
    if let Some(value) = values.get(key) {
        return Arc::clone(value);
    }
    let value = Arc::new(AtomicU64::new(0));
    values.insert(key.clone(), Arc::clone(&value));
    value
}

fn labelled_metric(name: &'static str, label: &'static str, value: &'static str) -> Key {
    Key::from_parts(name, vec![Label::new(label, value)])
}

async fn observe_metrics(description: &str, observed: impl Fn() -> bool) -> Result<()> {
    timeout(VIEW_TIMEOUT, async {
        while !observed() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .with_context(|| format!("timed out waiting for {description}"))
}

#[tokio::test]
async fn signing_loop_reports_outage_and_backlog_until_recovery() -> Result<()> {
    let fixture = Fixture::start().await?;
    let signer = TestSigner::new().await?;
    let client = signer.client();
    commit(&fixture, &[(RPM_NAME, RPM_1)]).await?;
    let queue = PgSignTaskQueue::new(fixture.db());
    // Hold one live claim until the loop has sampled the running backlog.
    let held = claim_one(&fixture, &queue).await?;
    signer.set_fault(Fault::Status(Code::DeadlineExceeded));
    let shutdown = CancellationToken::new();
    let recorder = SignMetrics::default();
    let available = Key::from_name("obsr_repostore_signer_available");
    let oldest = Key::from_name("obsr_repostore_sign_backlog_oldest_seconds");
    let backlog_keys = ["pending", "deferred", "running"]
        .map(|state| labelled_metric("obsr_repostore_sign_backlog_tasks", "state", state));
    let backlog = || backlog_keys.each_ref().map(|key| recorder.gauge(key));
    let cadence = Duration::from_millis(20);

    tokio::try_join!(
        recorder.record(run_with_intervals(
            &fixture.store,
            &client,
            &shutdown,
            cadence,
            cadence,
            Duration::from_millis(100),
        )),
        async {
            observe_metrics("one running task", || {
                backlog() == [Some(0.0), Some(0.0), Some(1.0)]
                    && recorder.gauge(&oldest).is_some_and(|age| age > 0.0)
            })
            .await?;
            assert_eq!(recorder.gauge(&available), Some(1.0));
            assert!(matches!(
                steps::defer(&queue, &held, SignDeferral::Shutdown).await?,
                SignDeferred::Pending { .. }
            ));
            observe_metrics("signer outage and deferred backlog", || {
                recorder.gauge(&available) == Some(0.0)
                    && backlog() == [Some(1.0), Some(1.0), Some(0.0)]
                    && recorder.gauge(&oldest).is_some_and(|age| age > 0.0)
            })
            .await?;
            assert_eq!(
                recorder.count(&labelled_metric(
                    "obsr_repostore_sign_tasks_total",
                    "result",
                    "deferred",
                )),
                1
            );
            assert_eq!(
                recorder.count(&labelled_metric(
                    "obsr_repostore_signer_unavailable_total",
                    "code",
                    "deadline_exceeded",
                )),
                1
            );
            signer.set_fault(Fault::None);
            due(&fixture, held.id).await?;
            observe_metrics("signer recovery and empty backlog", || {
                recorder.gauge(&available) == Some(1.0)
                    && backlog() == [Some(0.0); 3]
                    && recorder.gauge(&oldest) == Some(0.0)
            })
            .await?;
            shutdown.cancel();
            Ok(())
        },
    )?;
    assert_task(&fixture, held.id, ("succeeded", 3, 2)).await?;
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn shutdown_leaves_remaining_files_for_the_next_claim() -> Result<()> {
    const SECOND: &str = "second.rpm";

    let fixture = Fixture::start().await?;
    let signer = TestSigner::new().await?;
    let client = signer.client();
    let lease = commit(&fixture, &[(RPM_NAME, RPM_1), (SECOND, RPM_1)]).await?;
    let path = rpm_path(&fixture, lease)?;
    let second = RepoLayout::job_file(lease.job.id, lease.job.attempt, SECOND)?;
    let second = fixture.dir.path().join(second.as_str());
    let queue = PgSignTaskQueue::new(fixture.db());
    let claim = claim_one(&fixture, &queue).await?;
    let shutdown = CancellationToken::new();
    let recorder = SignMetrics {
        stop_after_file: Some(Histogram::from_arc(Arc::new(ShutdownOnFile(
            shutdown.clone(),
        )))),
        ..SignMetrics::default()
    };
    // Cancel exactly at the first RPM boundary, without polling the file or
    // changing the recorder used by other tests.
    timeout(
        VIEW_TIMEOUT,
        recorder.record(run_claim(
            &fixture.store,
            &queue,
            &client,
            claim.clone(),
            &shutdown,
        )),
    )
    .await
    .context("signing claim did not stop")?;
    assert_eq!(
        recorder.count(&labelled_metric(
            "obsr_repostore_sign_tasks_total",
            "result",
            "released",
        )),
        1
    );
    let first_signed = tokio::fs::read(&path).await?;
    verified_rpm(&first_signed, &client).await?;
    assert_eq!(tokio::fs::read(&second).await?, RPM_1);
    assert_task(&fixture, claim.id, ("pending", 1, 1)).await?;
    assert_eq!(fixture.state(lease).await?, BuildJobState::Signing);
    assert!(!importer::import_package(&fixture.store.state).await?);

    let retry = claim_one(&fixture, &queue).await?;
    assert_eq!(retry.id, claim.id);
    assert_eq!(retry.attempt.number(), 2);
    let key = client.prepare(PROJECT, SignatureType::Binary, None).await?;
    assert!(matches!(
        steps::complete(&queue, &claim, key.fingerprint()).await,
        Err(SignTaskError::LeaseLost(_))
    ));
    assert!(matches!(
        steps::defer(&queue, &claim, SignDeferral::Shutdown).await,
        Err(SignTaskError::LeaseLost(_))
    ));
    assert!(matches!(
        steps::renew(&queue, &claim).await,
        Err(SignTaskError::LeaseLost(_))
    ));
    run_claim(
        &fixture.store,
        &queue,
        &client,
        retry,
        &CancellationToken::new(),
    )
    .await;
    assert_task(&fixture, claim.id, ("succeeded", 2, 1)).await?;
    assert_eq!(fixture.state(lease).await?, BuildJobState::Finished);
    assert_eq!(tokio::fs::read(path).await?, first_signed);
    verified_rpm(&tokio::fs::read(second).await?, &client).await?;
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn arch_outage_and_shutdown_defer_without_exposing_partial_signatures() -> Result<()> {
    const SECOND: &str = "second-1-1-x86_64.pkg.tar.xz";

    let fixture = Fixture::start().await?;
    let signer = TestSigner::new().await?;
    let client = signer.client();
    let lease = commit(&fixture, &[(ARCH_NAME, ARCH_BYTES), (SECOND, ARCH_BYTES)]).await?;
    let queue = PgSignTaskQueue::new(fixture.db());
    let first = claim_one(&fixture, &queue).await?;
    let id = first.id;
    let stop = CancellationToken::new();
    signer.set_fault(Fault::Unavailable);
    run_claim(&fixture.store, &queue, &client, first, &stop).await;
    assert_task(&fixture, id, ("pending", 1, 1)).await?;
    due(&fixture, id).await?;

    signer.set_fault(Fault::None);
    let interrupted = claim_one(&fixture, &queue).await?;
    let recorder = SignMetrics {
        stop_after_file: Some(Histogram::from_arc(Arc::new(ShutdownOnFile(stop.clone())))),
        ..SignMetrics::default()
    };
    timeout(
        VIEW_TIMEOUT,
        recorder.record(run_claim(
            &fixture.store,
            &queue,
            &client,
            interrupted,
            &stop,
        )),
    )
    .await
    .context("Arch signing claim did not stop")?;
    assert_task(&fixture, id, ("pending", 2, 2)).await?;
    let sidecar = |attempt, name| -> Result<PathBuf> {
        let path = RepoLayout::signed_file(
            lease.job.id,
            lease.job.attempt,
            attempt,
            &format!("{name}.sig"),
        )?;
        Ok(fixture.dir.path().join(path.as_str()))
    };
    assert!(sidecar(2, ARCH_NAME)?.is_file());
    assert!(!sidecar(2, SECOND)?.try_exists()?);
    assert!(!importer::import_package(&fixture.store.state).await?);

    let winner = claim_one(&fixture, &queue).await?;
    run_claim(
        &fixture.store,
        &queue,
        &client,
        winner,
        &CancellationToken::new(),
    )
    .await;
    assert_task(&fixture, id, ("succeeded", 3, 2)).await?;
    let key = client.prepare(PROJECT, SignatureType::Binary, None).await?;
    for name in [ARCH_NAME, SECOND] {
        let packet = tokio::fs::read(sidecar(3, name)?).await?;
        DetachedSignature::from_bytes(packet.as_slice())?
            .verify(&key.public_key().primary_key, ARCH_BYTES)?;
    }
    fixture.close().await;
    Ok(())
}

async fn cancel(fixture: &Fixture, lease: JobLease) -> Result<()> {
    let arch = &fixture.target.arch;
    let leadership = LeaderElector::new(fixture.db())
        .acquire(&SchedulerEpoch::election_name(arch), "cancel-signing-test")
        .await?
        .context("own scheduler leadership")?;
    let mut tx = fixture.db().pool().begin().await?;
    PgBuildJobs
        .cancel(
            &mut tx,
            &SchedulerEpoch {
                arch: arch.clone(),
                epoch: leadership.epoch(),
            },
            lease.job,
            CancelMode::Kill,
        )
        .await?;
    tx.commit().await?;
    drop(leadership);
    assert_eq!(fixture.state(lease).await?, BuildJobState::Cancelled);
    Ok(())
}

#[tokio::test]
async fn cancellation_settles_both_deferred_and_running_signing_tasks() -> Result<()> {
    let fixture = Fixture::start().await?;
    let queue = PgSignTaskQueue::new(fixture.db());
    let unavailable = SignDeferral::Unavailable {
        diagnostic: "signer unavailable",
    };

    let lease = commit(&fixture, &[(RPM_NAME, RPM_1)]).await?;
    let deferred = claim_one(&fixture, &queue).await?;
    assert!(matches!(
        steps::defer(&queue, &deferred, unavailable).await?,
        SignDeferred::Pending { .. }
    ));
    cancel(&fixture, lease).await?;
    assert_task(&fixture, deferred.id, ("cancelled", 1, 1)).await?;
    assert!(!importer::import_package(&fixture.store.state).await?);

    let lease = commit(&fixture, &[(RPM_NAME, RPM_1)]).await?;
    let running = claim_one(&fixture, &queue).await?;
    cancel(&fixture, lease).await?;
    assert_eq!(
        steps::defer(&queue, &running, unavailable).await?,
        SignDeferred::Cancelled
    );
    assert_task(&fixture, running.id, ("cancelled", 1, 0)).await?;
    assert!(!importer::import_package(&fixture.store.state).await?);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn cancelled_arch_claim_settles_without_outputs() -> Result<()> {
    let fixture = Fixture::start().await?;
    let signer = TestSigner::new().await?;
    let client = signer.client();
    let lease = commit(&fixture, &[(ARCH_NAME, ARCH_BYTES)]).await?;
    let queue = PgSignTaskQueue::new(fixture.db());
    let claim = claim_one(&fixture, &queue).await?;
    let destination =
        RepoLayout::signed_attempt(lease.job.id, lease.job.attempt, claim.attempt.number())?;

    cancel(&fixture, lease).await?;
    assert!(
        steps::write_arch_outputs(&fixture.store, &claim, &client)
            .await?
            .is_none(),
        "a cancelled build must not produce signed outputs"
    );
    assert_eq!(
        steps::fail(&queue, &claim, "build attempt no longer needs signing").await?,
        SignCompletion::Cancelled
    );
    assert_eq!(task_state(&fixture, claim.id).await?, "cancelled");
    assert!(!fixture.store.state.volume.tree_exists(&destination).await?);
    assert!(!importer::import_package(&fixture.store.state).await?);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn cancellation_settles_claim_without_recreating_swept_attempt() -> Result<()> {
    let fixture = Fixture::start().await?;
    let signer = TestSigner::new().await?;
    let client = signer.client();
    let lease = commit(&fixture, &[(RPM_NAME, RPM_1)]).await?;
    let queue = PgSignTaskQueue::new(fixture.db());
    let claim = claim_one(&fixture, &queue).await?;
    let task = steps::load(&fixture.store, &claim, &client)
        .await?
        .context("task input")?;
    let steps::Preparation::Prepared(file) = steps::prepare(&task, RPM_NAME).await? else {
        anyhow::bail!("unsigned RPM should be ready to sign");
    };
    let signed = file
        .params(&task, &client)
        .await?
        .digest(file.header())?
        .sign(&client)
        .await?;

    cancel(&fixture, lease).await?;

    let sealed = RepoLayout::job_attempt(lease.job.id, lease.job.attempt)?;
    fixture.store.state.volume.remove_tree(&sealed).await?;
    assert!(matches!(
        steps::write_back(&task, file, signed).await,
        Err(steps::StepError::Permanent(_))
    ));
    assert!(!fixture.store.state.volume.tree_exists(&sealed).await?);
    assert_eq!(
        steps::complete(&queue, &claim, task.fingerprint()).await?,
        SignCompletion::Cancelled
    );
    assert_eq!(task_state(&fixture, claim.id).await?, "cancelled");
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn restart_cleans_unpublished_staging_and_pinned_file_stays_read_only() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let identity = VolumeIdentity::new("repo", "main");
    let volume = Volume::open(dir.path(), identity.clone(), VolumeOptions::default()).await?;
    let path = "kept.rpm".parse()?;
    let mut writer = volume.writer().await?;
    writer.write_chunk(RPM_1).await?;
    writer.commit_replace(&path).await?;

    // Emulate what remains on disk after an abrupt process exit before rename.
    let orphan = dir.path().join(".tmp").join("abandoned-signature");
    tokio::fs::write(&orphan, b"partially written RPM").await?;
    drop(volume);
    let volume = steps::recover(dir.path(), identity, VolumeOptions::default()).await?;
    assert!(!orphan.exists());
    let mut file = volume.open_object(&path).await?.into_file();
    assert!(file.write_all(b"not allowed").is_err());
    let mut contents = Vec::new();
    file.read_to_end(&mut contents)?;
    assert_eq!(contents, RPM_1);
    Ok(())
}
