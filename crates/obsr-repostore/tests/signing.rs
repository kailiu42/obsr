use std::future::poll_fn;
use std::io::{Read as _, Write as _};
use std::path::PathBuf;
use std::pin::pin;
use std::sync::Arc;

use anyhow::{Context as _, Result};
use obsr_db::build::jobs::{BuildJobRepository as _, CancelMode};
use obsr_db::lease::Claim;
use obsr_db::sign::{PgSignTaskQueue, SignCompletion, SignTask, SignTaskError};
use obsr_db::testing::expire_sign_task_lease;
use obsr_db::wakeup::{PgWakeupBus, Subscription as _, Topic, Wakeup, WakeupBus as _};
use obsr_storage_client::sign::SignClient;
use obsr_storage_client::sign::proto::SignatureType;
use obsr_storage_client::sign::testing::{Fault, TestSigner};
use pgp::composed::{Deserializable as _, DetachedSignature};
use rpm::PackageMetadata;
use tokio_util::sync::CancellationToken;

use super::{
    BuildJobState, BuildOutcome, CommitResponse, Fixture, JobLease, LeaderElector, PACKAGE,
    PROJECT, PgBuildJobs, REPO_URL, RPM_1, RepoLayout, SchedulerEpoch, StatusCode, VERIFY,
    VIEW_TIMEOUT, Volume, VolumeIdentity, VolumeOptions, bytes, importer, settlement, timeout,
};
use crate::signing::{run_claim, steps};

const RPM_NAME: &str = "payload.rpm";
const LOG: &[u8] = b"build completed; result should be archived\n";

async fn commit(fixture: &Fixture, artifacts: &[(&str, &'static [u8])]) -> Result<JobLease> {
    commit_with_buildtime(fixture, artifacts, 1_700_000_011).await
}

async fn commit_with_buildtime(
    fixture: &Fixture,
    artifacts: &[(&str, &'static [u8])],
    buildtime: u64,
) -> Result<JobLease> {
    let lease = fixture
        .schedule_job(
            &format!("{VERIFY}  {PACKAGE}\n"),
            true,
            &format!("<buildinfo><buildtime>{buildtime}</buildtime></buildinfo>"),
        )
        .await?;
    let mut files = fixture.stage(lease, artifacts).await;
    files.extend(fixture.stage(lease, &[("logfile", LOG)]).await);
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
async fn executor_finishes_and_wakes_import_without_mutating_an_existing_link() -> Result<()> {
    let fixture = Fixture::start().await?;
    let signer = TestSigner::new().await?;
    let client = signer.client();
    let lease = commit(&fixture, &[(RPM_NAME, RPM_1)]).await?;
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
    let task_id: i64 =
        sqlx::query_scalar("UPDATE sign_tasks SET max_attempts = 3 WHERE job_id = $1 RETURNING id")
            .bind(lease.job.id.get())
            .fetch_one(fixture.db().pool())
            .await?;
    for (i, fault) in [Fault::Unavailable, Fault::BackendError, Fault::BadSignature]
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
    assert!(importer::import_one(&fixture.store.state).await?);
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
async fn permanent_artifact_errors_finish_with_readable_build_diagnostics() -> Result<()> {
    let fixture = Fixture::start().await?;
    let signer = TestSigner::new().await?;
    let client = signer.client();
    let queue = PgSignTaskQueue::new(fixture.db());
    for (name, body, missing, fault, diagnostic) in [
        (
            "disk.iso",
            RPM_1,
            false,
            Fault::None,
            "signing is not supported for result disk.iso",
        ),
        (
            RPM_NAME,
            &b"invalid RPM"[..],
            false,
            Fault::None,
            "truncated RPM metadata",
        ),
        (
            RPM_NAME,
            RPM_1,
            true,
            Fault::None,
            "sealed result payload.rpm is missing",
        ),
        (
            RPM_NAME,
            RPM_1,
            false,
            Fault::MissingKey,
            "no signing key is available",
        ),
    ] {
        let lease = commit(&fixture, &[(name, body)]).await?;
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
        assert_eq!(task_state(&fixture, task_id).await?, "failed");
        let (result, reason): (String, String) =
            sqlx::query_as("SELECT result, failure_reason FROM build_jobs WHERE id = $1")
                .bind(lease.job.id.get())
                .fetch_one(fixture.db().pool())
                .await?;
        assert_eq!(result, "failed");
        assert!(
            reason.contains(diagnostic),
            "unexpected failure reason: {reason}"
        );
        assert!(importer::import_one(&fixture.store.state).await?);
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
        assert!(importer::import_one(&fixture.store.state).await?);
    }
    fixture.close().await;
    Ok(())
}

#[derive(Clone)]
struct ShutdownOnFile(CancellationToken);

impl metrics::HistogramFn for ShutdownOnFile {
    fn record(&self, _value: f64) {
        self.0.cancel();
    }
}

impl metrics::Recorder for ShutdownOnFile {
    fn describe_counter(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }

    fn describe_gauge(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }

    fn describe_histogram(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }

    fn register_counter(&self, _: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Counter {
        metrics::Counter::noop()
    }

    fn register_gauge(&self, _: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Gauge {
        metrics::Gauge::noop()
    }

    fn register_histogram(
        &self,
        key: &metrics::Key,
        _: &metrics::Metadata<'_>,
    ) -> metrics::Histogram {
        if key.name() == "obsr_repostore_sign_file_seconds" {
            metrics::Histogram::from_arc(Arc::new(self.clone()))
        } else {
            metrics::Histogram::noop()
        }
    }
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
    let recorder = ShutdownOnFile(shutdown.clone());
    {
        // Cancel exactly at the first RPM boundary, without polling the file or
        // changing the recorder used by other tests.
        let mut work = pin!(run_claim(
            &fixture.store,
            &queue,
            &client,
            claim.clone(),
            &shutdown,
        ));
        timeout(
            VIEW_TIMEOUT,
            poll_fn(|cx| metrics::with_local_recorder(&recorder, || work.as_mut().poll(cx))),
        )
        .await
        .context("signing claim did not stop")?;
    }
    let first_signed = tokio::fs::read(&path).await?;
    verified_rpm(&first_signed, &client).await?;
    assert_eq!(tokio::fs::read(&second).await?, RPM_1);
    assert_eq!(task_state(&fixture, claim.id).await?, "running");
    assert_eq!(fixture.state(lease).await?, BuildJobState::Signing);
    assert!(!importer::import_one(&fixture.store.state).await?);

    let retry = reclaim(&fixture, &queue, &claim).await?;
    run_claim(
        &fixture.store,
        &queue,
        &client,
        retry,
        &CancellationToken::new(),
    )
    .await;
    assert_eq!(task_state(&fixture, claim.id).await?, "succeeded");
    assert_eq!(fixture.state(lease).await?, BuildJobState::Finished);
    assert_eq!(tokio::fs::read(path).await?, first_signed);
    verified_rpm(&tokio::fs::read(second).await?, &client).await?;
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
