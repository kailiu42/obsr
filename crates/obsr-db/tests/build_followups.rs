#![cfg(feature = "testing")]

use std::time::Duration;

use obsr_db::build::SchedulerEpoch;
use obsr_db::build::diagnostic_queue::QueueFilter;
use obsr_db::build::jobs::{
    BuildAssignment, BuildJobRepository, BuildJobSelector, CancelMode, CommitStatus, JobAttempt,
    JobLease, PgBuildJobQueue, PgBuildJobs, ResultFile,
};
use obsr_db::dispatch::DispatchQueue;
use obsr_db::leader::LeaderElector;
use obsr_db::lease::Claim;
use obsr_db::pool::{Db, DbOptions};
use obsr_db::sign::{
    FollowupError, FollowupFile, FollowupManifest, FollowupState, NewSigningKey,
    PESIGN_REPACKAGE_RECIPE, PesignBinding, PesignBindingError, PesignSignClaim, PgBuildFollowups,
    PgPesignBindings, PgSignTaskQueue, PgSigningKeys, SignCompletion, SignDeferral, SignOutcome,
    SignTask, SignTaskError, SigningKeyRepository, WrappedSecret,
};
use obsr_db::testing::{TestDb, expire_sign_task_lease};
use obsr_model::types::{BuildOutcome, JobId};
use serde_json::Value;
use sqlx::PgPool;
use sqlx::postgres::PgListener;
use time::OffsetDateTime;
use tokio::time::{sleep, timeout};

const LEASE: Duration = Duration::from_secs(120);
const DEADLINE: Duration = Duration::from_secs(5);
const MD5: &str = "0123456789abcdef0123456789abcdef";
const FINGERPRINT: &str = "0123456789abcdef0123456789abcdef01234567";
const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
// The repository hashes the decoded bytes; the worker checks the certificate itself.
const CERTIFICATE: &str = "-----BEGIN CERTIFICATE-----\nZml4dHVyZS1h\n-----END CERTIFICATE-----";
const REPLACEMENT: &str = "-----BEGIN CERTIFICATE-----\nZml4dHVyZS1i\n-----END CERTIFICATE-----";
const SIGNED: SignOutcome<'static> = SignOutcome::Succeeded {
    key_fingerprint: FINGERPRINT,
};

#[tokio::test]
async fn winning_claim_replays_concurrently_but_cannot_be_replaced() {
    let fixture = Fixture::start().await;
    let source = fixture.start_signing("race", 1).await;
    let signer = fixture.signer();
    signer
        .defer(&source.claim, SignDeferral::Shutdown)
        .await
        .expect("release the original signing claim");
    let winner = fixture.claim_signing("replacement").await;
    assert_eq!(source.claim.id, winner.id);
    assert_ne!(source.claim.attempt, winner.attempt);

    let (stale, first, second) = tokio::join!(
        signer.complete_for_followup(&source.claim, &fixture.binding, &source.manifest),
        signer.complete_for_followup(&winner, &fixture.binding, &source.manifest),
        signer.complete_for_followup(&winner, &fixture.binding, &source.manifest),
    );
    assert!(
        matches!(stale, Err(FollowupError::Fenced | FollowupError::Conflict)),
        "the stale claim cannot win the handoff: {stale:?}"
    );
    let first = first.expect("settle the winning claim");
    assert_eq!(second.expect("replay the same winning claim"), first);
    assert_eq!(first.source_task_id, winner.id);
    assert_eq!(first.source_claim_attempt, winner.attempt.number());
    assert_eq!(first.source_attempt, source.lease.job.attempt);
    assert_eq!(first.recipe, PESIGN_REPACKAGE_RECIPE);
    assert_eq!(first.step, 1);

    let mut different = source.manifest.clone();
    different.signatures[0].volume_ref = "sign/other-writer/driver.cpio.rsasign.sig".into();
    assert!(matches!(
        signer
            .complete_for_followup(&winner, &fixture.binding, &different)
            .await,
        Err(FollowupError::Conflict)
    ));
    assert!(matches!(
        signer
            .complete_for_followup(&source.claim, &fixture.binding, &source.manifest)
            .await,
        Err(FollowupError::Conflict)
    ));
    assert_eq!(
        fixture
            .followups()
            .get(first.job_id)
            .await
            .expect("read handoff"),
        Some(first)
    );
    assert_eq!(
        sqlx::query_as::<_, (String, i32)>(
            "SELECT state, max_attempts FROM build_jobs WHERE id = $1"
        )
        .bind(source.lease.job.id.get())
        .fetch_one(fixture.pool())
        .await
        .expect("read the retry cap following repeated settlement"),
        ("scheduled".into(), 2),
        "the handoff extends the exhausted source cap exactly once"
    );
    fixture.assert_no_import().await;
    fixture.test.close().await;
}

#[tokio::test]
async fn expiry_while_waiting_for_the_job_lock_fences_handoff_and_cancellation_keeps_it_fenced() {
    let fixture = Fixture::start().await;
    let source = fixture.start_signing("lock-wait", 2).await;
    let signer = fixture.signer();
    let mut blocker = fixture
        .pool()
        .begin()
        .await
        .expect("begin blocking transaction");
    let blocker_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *blocker)
        .await
        .expect("read blocking backend PID");
    sqlx::query("SELECT id FROM build_jobs WHERE id = $1 FOR UPDATE")
        .bind(source.lease.job.id.get())
        .execute(&mut *blocker)
        .await
        .expect("lock the source job without changing it");
    let mut completion = std::pin::pin!(signer.complete_for_followup(
        &source.claim,
        &fixture.binding,
        &source.manifest
    ));
    tokio::select! {
        result = &mut completion => panic!("handoff returned before waiting for the job lock: {result:?}"),
        observed = timeout(DEADLINE, async {
            while !sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (
                     SELECT FROM pg_locks WHERE NOT granted AND $1 = ANY(pg_blocking_pids(pid))
                 )",
            )
            .bind(blocker_pid)
            .fetch_one(fixture.pool())
            .await
            .expect("inspect PostgreSQL lock wait")
            {
                sleep(Duration::from_millis(10)).await;
            }
        }) => observed.expect("observe handoff blocked by the source job lock"),
    }
    assert!(
        expire_sign_task_lease(&mut *blocker, source.claim.id)
            .await
            .expect("force expiry while handoff is blocked")
    );
    blocker
        .commit()
        .await
        .expect("publish expiry and unblock handoff");
    assert!(matches!(
        timeout(DEADLINE, &mut completion)
            .await
            .expect("handoff returns once the job lock is released"),
        Err(FollowupError::Fenced)
    ));
    fixture.assert_unsettled(&source).await;

    let live = fixture.start_signing("cancelled", 2).await;
    let leadership = LeaderElector::new(fixture.test.db())
        .acquire("scheduler:x86_64", "followups-test")
        .await
        .expect("elect scheduler")
        .expect("become scheduler");
    let epoch = SchedulerEpoch {
        arch: selector().arch,
        epoch: leadership.epoch(),
    };
    let mut tx = fixture.pool().begin().await.expect("begin cancellation");
    PgBuildJobs
        .cancel(&mut tx, &epoch, live.lease.job, CancelMode::Discard)
        .await
        .expect("cancel the source while its signing claim is live");
    tx.commit().await.expect("commit cancellation");
    assert!(matches!(
        signer
            .complete_for_followup(&live.claim, &fixture.binding, &live.manifest)
            .await,
        Err(FollowupError::Fenced)
    ));
    assert!(
        fixture
            .followups()
            .get(live.lease.job.id)
            .await
            .expect("read cancelled handoff")
            .is_none()
    );
    assert_eq!(
        signer
            .complete(&live.claim, SIGNED)
            .await
            .expect("drain cancelled signing claim"),
        SignCompletion::Cancelled
    );
    fixture.assert_no_import().await;
    drop(leadership);
    fixture.test.close().await;
}

#[tokio::test]
async fn handoff_requires_the_exact_live_project_key_and_certificate() {
    let fixture = Fixture::start().await;
    let foreign_project: i64 = sqlx::query_scalar(
        "INSERT INTO projects (name, src_shard_id, repo_shard_id)
         SELECT 'Foreign', src_shard_id, repo_shard_id FROM projects WHERE id = $1 RETURNING id",
    )
    .bind(fixture.project)
    .fetch_one(fixture.pool())
    .await
    .expect("create another project");
    let lease = fixture.schedule_and_claim("key-fencing", 2).await;
    for owner in [Some(foreign_project), None] {
        let key_id = install_key(fixture.pool(), owner).await;
        let foreign = PesignBinding {
            key_id,
            ..fixture.binding.clone()
        };
        assert!(matches!(
            fixture.bindings().bind(lease, &foreign).await,
            Err(PesignBindingError::KeyUnavailable)
        ));
    }
    let source = fixture.commit_source(lease).await;
    let signer = fixture.signer();
    let package = "key-fencing".parse().expect("valid package name");
    assert!(matches!(
        fixture
            .bindings()
            .expected_for_signing(
                PesignSignClaim::from(&source.claim),
                &"Foreign".parse().expect("valid foreign project name"),
                &package,
            )
            .await,
        Err(PesignBindingError::Fenced)
    ));
    let replaced = sqlx::query("UPDATE signing_keys SET ssl_certificate = $2 WHERE id = $1")
        .bind(fixture.binding.key_id)
        .bind(REPLACEMENT)
        .execute(fixture.pool())
        .await
        .expect("replace the certificate under the same key ID");
    assert_eq!(replaced.rows_affected(), 1);
    let before = fixture.snapshot(&source).await;
    assert!(matches!(
        signer
            .complete_for_followup(&source.claim, &fixture.binding, &source.manifest)
            .await,
        Err(FollowupError::Binding(PesignBindingError::KeyUnavailable))
    ));
    assert_eq!(fixture.snapshot(&source).await, before);

    sqlx::query("UPDATE signing_keys SET ssl_certificate = $2 WHERE id = $1")
        .bind(fixture.binding.key_id)
        .bind(CERTIFICATE)
        .execute(fixture.pool())
        .await
        .expect("restore the original certificate to isolate retirement");
    let mut tx = fixture.pool().begin().await.expect("begin key retirement");
    let retired = PgSigningKeys
        .retire_project_key(&mut tx, fixture.project)
        .await
        .expect("retire the bound project key")
        .expect("project key exists");
    assert_eq!(retired.id, fixture.binding.key_id);
    tx.commit().await.expect("commit retirement");
    assert!(matches!(
        signer
            .complete_for_followup(&source.claim, &fixture.binding, &source.manifest)
            .await,
        Err(FollowupError::Binding(PesignBindingError::KeyUnavailable))
    ));
    assert_eq!(fixture.snapshot(&source).await, before);
    fixture.assert_unsettled(&source).await;
    fixture.test.close().await;
}

#[tokio::test]
async fn runnable_conflict_rolls_back_the_handoff_and_attempt_overflow_is_rejected() {
    let fixture = Fixture::start().await;
    let source = fixture.start_signing("conflict", 2).await;
    let signer = fixture.signer();
    let competing = fixture.schedule("conflict", 2).await;
    let before = fixture.snapshot(&source).await;
    assert!(matches!(
        signer
            .complete_for_followup(&source.claim, &fixture.binding, &source.manifest)
            .await,
        Err(FollowupError::RunnableConflict)
    ));
    assert_eq!(
        fixture.snapshot(&source).await,
        before,
        "the losing transaction must restore the source result and running signing claim"
    );
    fixture.assert_unsettled(&source).await;
    assert_eq!(
        sqlx::query("DELETE FROM build_jobs WHERE id = $1 AND state = 'scheduled'")
            .bind(competing.get())
            .execute(fixture.pool())
            .await
            .expect("remove the competing runnable job")
            .rows_affected(),
        1
    );
    signer
        .complete_for_followup(&source.claim, &fixture.binding, &source.manifest)
        .await
        .expect("retry the same live claim after removing the conflict");
    // Keep the now-scheduled handoff out of ordinary dispatch while starting another source.
    let exhausted = fixture.start_signing("overflow", i32::MAX).await;
    let before = fixture.snapshot(&exhausted).await;
    assert!(matches!(
        signer
            .complete_for_followup(&exhausted.claim, &fixture.binding, &exhausted.manifest)
            .await,
        Err(FollowupError::AttemptLimit)
    ));
    assert_eq!(fixture.snapshot(&exhausted).await, before);
    fixture.assert_unsettled(&exhausted).await;
    fixture.assert_no_import().await;
    fixture.test.close().await;
}

#[tokio::test]
async fn unsigned_build_with_pesign_requests_keeps_its_normal_import_path() {
    let fixture = Fixture::start().await;
    let job = fixture.schedule("unsigned", 2).await;
    sqlx::query("UPDATE build_jobs SET sign = false WHERE id = $1")
        .bind(job.get())
        .execute(fixture.pool())
        .await
        .expect("disable signing before dispatch");
    let lease = claim_build(&PgBuildJobQueue::new(fixture.test.db()))
        .await
        .item
        .lease;
    assert_eq!(lease.job.id, job);
    let files = source_files();
    fixture.commit_build(lease, &files).await;

    let pending = fixture
        .signer()
        .claim(&fixture.shard, 1, LEASE, "unsigned-probe")
        .await
        .expect("inspect signing queue");
    assert!(
        pending.is_empty(),
        "unsigned builds must not enqueue signing"
    );

    let mut tx = fixture.pool().begin().await.expect("begin unsigned import");
    let [import]: [_; 1] = PgBuildJobs
        .claim_imports(&mut tx, fixture.shard, 2)
        .await
        .expect("claim unsigned build result")
        .try_into()
        .expect("exactly one result is importable");
    assert_eq!(import.job, lease.job);
    assert_eq!(import.outcome, BuildOutcome::Succeeded);
    assert!(import.key_fingerprint.is_none());
    assert_eq!(import.manifest, files);
    tx.rollback().await.expect("release import claim");
    fixture.test.close().await;
}

#[tokio::test]
async fn restart_dispatch_retry_and_final_import_keep_source_files_until_readers_drain() {
    let fixture = Fixture::start().await;
    let source = fixture.start_signing("lifecycle", 2).await;
    let source_job = source.lease.job;
    let signer = fixture.signer();
    assert!(matches!(
        signer.complete(&source.claim, SIGNED).await,
        Err(SignTaskError::InvalidOutputs(_))
    ));
    fixture.assert_no_import().await;

    let mut listener = PgListener::connect(fixture.test.url())
        .await
        .expect("open a dedicated dispatch listener");
    listener
        .listen("obsr_dispatch")
        .await
        .expect("subscribe to dispatch hints");
    let handoff = signer
        .complete_for_followup(&source.claim, &fixture.binding, &source.manifest)
        .await
        .expect("handoff the signed intermediates");
    assert_eq!(receive_hint(&mut listener).await, "job:x86_64");
    fixture.assert_no_import().await;
    drop(signer);

    let restarted = Db::connect(&DbOptions::new(fixture.test.url()))
        .await
        .expect("reopen queues and repositories on a fresh connection pool");
    let readers = PgBuildFollowups::new(&restarted);
    assert_eq!(
        readers.get(source_job.id).await.expect("reload handoff"),
        Some(handoff.clone())
    );
    assert!(referenced(&readers, source_job).await);
    assert!(matches!(
        readers.acquire_read(&source.lease, LEASE).await,
        Err(FollowupError::Fenced)
    ));
    let ordinary = PgBuildJobQueue::new(&restarted);
    let filter = QueueFilter {
        job_id: Some(source_job.id),
        ..QueueFilter::default()
    };
    assert!(
        !ordinary
            .has_claimable(&selector().arch)
            .await
            .expect("ordinary readiness")
    );
    let ordinary_page = ordinary
        .diagnostic_queue(filter, None, 1)
        .await
        .expect("read the ordinary dispatcher queue");
    assert_eq!(ordinary_page.waiting, 0);
    assert!(ordinary_page.jobs.is_empty());
    assert!(
        ordinary
            .claim(&selector(), 1, LEASE, "ordinary-worker")
            .await
            .expect("attempt ordinary dispatch")
            .is_empty()
    );
    let capable = ordinary.with_pesign_followups();
    assert!(
        capable
            .has_claimable(&selector().arch)
            .await
            .expect("pesign readiness")
    );
    let capable_page = capable
        .diagnostic_queue(filter, None, 1)
        .await
        .expect("read the pesign-capable dispatcher queue");
    assert_eq!(capable_page.waiting, 1);
    assert_eq!(capable_page.jobs[0].job, source_job);
    let first = claim_build(&capable).await;
    assert_eq!(first.item.lease.job.id, source_job.id);
    assert_eq!(
        first.item.lease.job.attempt.get(),
        source_job.attempt.get() + 1
    );
    let read = readers
        .acquire_read(&first.item.lease, Duration::from_secs(300))
        .await
        .expect("acquire first read reservation")
        .expect("dispatch can see the handoff");
    assert_eq!(read.followup, handoff);
    assert_eq!(read.read_deadline, first.lease_expires_at);

    let mut tx = restarted.pool().begin().await.expect("begin retry");
    PgBuildJobs
        .release(&mut tx, first.item.lease)
        .await
        .expect("release the interrupted repackage attempt");
    tx.commit().await.expect("make the retry runnable");
    assert_eq!(receive_hint(&mut listener).await, "job:x86_64");
    assert!(matches!(
        readers.acquire_read(&first.item.lease, LEASE).await,
        Err(FollowupError::Fenced)
    ));
    readers
        .release_read(read.reader_id)
        .await
        .expect("release the interrupted reader");
    assert!(
        referenced(&readers, source_job).await,
        "pending retry protects the source"
    );

    let retry = claim_build(&capable).await.item.lease;
    assert_eq!(retry.job.id, source_job.id);
    assert_eq!(
        retry.job.attempt.get(),
        first.item.lease.job.attempt.get() + 1
    );
    let read = readers
        .acquire_read(&retry, LEASE)
        .await
        .expect("read on retry")
        .expect("follow-up");
    let other = readers
        .acquire_read(&retry, LEASE)
        .await
        .expect("read concurrently")
        .expect("follow-up");
    assert_eq!(read.followup, handoff);
    assert_eq!(other.followup, handoff);
    assert_ne!(read.reader_id, other.reader_id);
    assert!(
        !referenced(&readers, retry.job).await,
        "retention belongs to the source attempt"
    );

    let files = [result_file("driver-1-1.x86_64.rpm")];
    fixture.commit_build(retry, &files).await;
    assert_eq!(
        receive_hint(&mut listener).await,
        format!("sign:{}", fixture.shard)
    );
    let final_claim = fixture.claim_signing("final-signer").await;
    assert_eq!(final_claim.item.job_attempt, retry.job.attempt);
    let final_key = PgPesignBindings::new(&restarted)
        .load_for_signing(
            PesignSignClaim::from(&final_claim),
            &"Followups".parse().expect("valid project name"),
            &"lifecycle".parse().expect("valid package name"),
            &fixture.binding,
        )
        .await
        .expect("authorize the final signing task against the original binding")
        .0;
    assert_eq!(final_key.id, fixture.binding.key_id);
    let signer = PgSignTaskQueue::new(&restarted);
    assert!(matches!(
        signer
            .complete_for_followup(&final_claim, &fixture.binding, &source.manifest)
            .await,
        Err(FollowupError::Conflict)
    ));
    assert!(matches!(
        signer
            .complete(
                &final_claim,
                SignOutcome::Succeeded {
                    key_fingerprint: "fedcba9876543210fedcba9876543210fedcba98",
                },
            )
            .await,
        Err(SignTaskError::InvalidOutputs(_))
    ));
    fixture.assert_no_import().await;
    assert_eq!(
        signer
            .complete(&final_claim, SIGNED)
            .await
            .expect("ordinary final signing completion"),
        SignCompletion::Succeeded
    );
    assert_eq!(
        receive_hint(&mut listener).await,
        format!("import:{}", fixture.shard)
    );
    let mut tx = restarted.pool().begin().await.expect("begin final import");
    let [import]: [_; 1] = PgBuildJobs
        .claim_imports(&mut tx, fixture.shard, 10)
        .await
        .expect("claim completed results")
        .try_into()
        .expect("exactly one result, from the final attempt");
    assert_eq!(import.job, retry.job);
    assert_eq!(import.outcome, BuildOutcome::Succeeded);
    assert_eq!(import.manifest, files, "only the final RPM is importable");
    assert_eq!(import.key_fingerprint.as_deref(), Some(FINGERPRINT));
    assert_eq!(import.sign_attempt, Some(final_claim.attempt.number()));
    PgBuildJobs
        .mark_imported(&mut tx, import.job)
        .await
        .expect("settle the final import");
    tx.commit().await.expect("commit final import");
    fixture.assert_no_import().await;

    let mut terminal = handoff;
    terminal.state = FollowupState::Terminal;
    assert_eq!(
        signer
            .complete_for_followup(&source.claim, &fixture.binding, &source.manifest)
            .await
            .expect("exact replay after terminal settlement"),
        terminal,
        "the winning payload and origin survive redispatch and import"
    );
    assert!(matches!(
        readers.acquire_read(&retry, LEASE).await,
        Err(FollowupError::Fenced)
    ));
    assert!(
        referenced(&readers, source_job).await,
        "terminal readers still protect source bytes"
    );

    let mut tx = restarted
        .pool()
        .begin()
        .await
        .expect("begin terminal job purge");
    let cutoff: OffsetDateTime = sqlx::query_scalar("SELECT clock_timestamp() + interval '1 day'")
        .fetch_one(&mut *tx)
        .await
        .expect("choose a cutoff after import");
    assert_eq!(
        PgBuildJobs
            .purge_terminal(&mut tx, cutoff)
            .await
            .expect("purge imported job"),
        1
    );
    tx.commit().await.expect("commit terminal job purge");
    assert!(
        readers
            .get(source_job.id)
            .await
            .expect("read after purge")
            .is_none()
    );
    assert!(
        referenced(&readers, source_job).await,
        "readers survive job deletion"
    );
    readers
        .release_read(read.reader_id)
        .await
        .expect("release first reader");
    assert!(
        referenced(&readers, source_job).await,
        "one release must not clear another reader"
    );
    assert_eq!(
        sqlx::query(
            "UPDATE build_followup_readers SET expires_at = clock_timestamp() - interval '1 second'
             WHERE id = $1"
        )
        .bind(other.reader_id)
        .execute(restarted.pool())
        .await
        .expect("expire the remaining reader without waiting for its TTL")
        .rows_affected(),
        1
    );
    assert!(
        !referenced(&readers, source_job).await,
        "GC can proceed after all readers drain"
    );
    assert_eq!(
        readers
            .purge_expired_reads(10)
            .await
            .expect("purge expired reservations"),
        1
    );
    drop(listener);
    restarted.pool().close().await;
    fixture.test.close().await;
}

struct Source {
    lease: JobLease,
    claim: Claim<SignTask>,
    manifest: FollowupManifest,
}

struct Fixture {
    test: TestDb,
    project: i64,
    repository: i64,
    shard: i64,
    binding: PesignBinding,
}

impl Fixture {
    async fn start() -> Self {
        let test = TestDb::start().await;
        let pool = test.db().pool();
        let (project, repository, shard) = sqlx::query_as::<_, (i64, i64, i64)>(
            "WITH shards AS (
                 INSERT INTO storage_shards (kind, name, internal_url, external_url)
                 VALUES ('src', 'followups', 'http://src.test', 'https://src.test'),
                        ('repo', 'followups', 'http://repo.test', 'https://repo.test')
                 RETURNING id, kind
             ), project AS (
                 INSERT INTO projects (name, src_shard_id, repo_shard_id)
                 SELECT 'Followups', src.id, repo.id FROM shards src, shards repo
                 WHERE src.kind = 'src' AND repo.kind = 'repo' RETURNING id, repo_shard_id
             ), repository AS (
                 INSERT INTO repositories (project_id, name)
                 SELECT id, 'standard' FROM project RETURNING id
             )
             SELECT project.id, repository.id, project.repo_shard_id FROM project, repository",
        )
        .fetch_one(pool)
        .await
        .expect("seed the project and its repository shard");
        let key_id = install_key(pool, Some(project)).await;
        let digest: Vec<u8> = sqlx::query_scalar("SELECT sha256(convert_to('fixture-a', 'UTF8'))")
            .fetch_one(pool)
            .await
            .expect("hash the independently decoded fixture payload");
        Self {
            test,
            project,
            repository,
            shard,
            binding: PesignBinding {
                key_id,
                fingerprint: FINGERPRINT.into(),
                cert_der_sha256: digest.try_into().expect("SHA-256 has 32 bytes"),
            },
        }
    }

    fn pool(&self) -> &PgPool {
        self.test.db().pool()
    }

    fn signer(&self) -> PgSignTaskQueue {
        PgSignTaskQueue::new(self.test.db())
    }

    fn bindings(&self) -> PgPesignBindings {
        PgPesignBindings::new(self.test.db())
    }

    fn followups(&self) -> PgBuildFollowups {
        PgBuildFollowups::new(self.test.db())
    }

    async fn schedule(&self, package: &str, max_attempts: i32) -> JobId {
        let job = sqlx::query_scalar(
            "INSERT INTO build_jobs (repository_id, arch, package_name, repo_shard_id, job_name,
                                     srcmd5, versrel, bcnt, buildinfo, sign, epoch, max_attempts)
             VALUES ($1, 'x86_64', $2, $3, $2, $4, '1-1', 1, '<buildinfo/>', true, 1, $5)
             RETURNING id",
        )
        .bind(self.repository)
        .bind(package)
        .bind(self.shard)
        .bind(MD5)
        .bind(max_attempts)
        .fetch_one(self.pool())
        .await
        .expect("seed a scheduled build");
        JobId::new(job)
    }

    async fn schedule_and_claim(&self, package: &str, max_attempts: i32) -> JobLease {
        let id = self.schedule(package, max_attempts).await;
        let lease = claim_build(&PgBuildJobQueue::new(self.test.db()))
            .await
            .item
            .lease;
        assert_eq!(lease.job.id, id);
        lease
    }

    async fn start_signing(&self, package: &str, max_attempts: i32) -> Source {
        let lease = self.schedule_and_claim(package, max_attempts).await;
        self.commit_source(lease).await
    }

    async fn commit_source(&self, lease: JobLease) -> Source {
        let files = source_files();
        let binding = self
            .bindings()
            .bind(lease, &self.binding)
            .await
            .expect("bind project key");
        assert_eq!(binding, self.binding);
        self.commit_build(lease, &files).await;
        let claim = self.claim_signing("source-signer").await;
        assert_eq!(claim.item.job_id, lease.job.id);
        assert_eq!(claim.item.job_attempt, lease.job.attempt);
        Source {
            lease,
            claim,
            manifest: FollowupManifest {
                version: 1,
                originals: files
                    .into_iter()
                    .map(|file| FollowupFile {
                        volume_ref: format!("original/{}", file.name),
                        name: file.name,
                        size: file.size,
                        sha256: file.sha256,
                    })
                    .collect(),
                signatures: vec![FollowupFile {
                    name: "driver.cpio.rsasign.sig".into(),
                    volume_ref: "sign/winner/driver.cpio.rsasign.sig".into(),
                    size: 12,
                    sha256: DIGEST.parse().expect("valid signature digest"),
                }],
            },
        }
    }

    async fn commit_build(&self, lease: JobLease, files: &[ResultFile]) {
        let mut tx = self.pool().begin().await.expect("begin worker result");
        assert_eq!(
            PgBuildJobs
                .commit_result(&mut tx, lease, &BuildOutcome::Succeeded, files)
                .await
                .expect("accept worker result"),
            CommitStatus::Accepted,
        );
        tx.commit().await.expect("commit worker result");
    }

    async fn claim_signing(&self, owner: &str) -> Claim<SignTask> {
        let [claim]: [_; 1] = self
            .signer()
            .claim(&self.shard, 1, LEASE, owner)
            .await
            .expect("claim signing task")
            .try_into()
            .expect("one signing claim");
        claim
    }

    async fn assert_no_import(&self) {
        let mut tx = self.pool().begin().await.expect("begin import scan");
        assert!(
            PgBuildJobs
                .claim_imports(&mut tx, self.shard, 10)
                .await
                .expect("scan for imports")
                .is_empty(),
            "a source or uncompleted repackage attempt cannot be imported"
        );
        tx.rollback().await.expect("end import scan");
    }

    async fn assert_unsettled(&self, source: &Source) {
        let job = source.lease.job.id;
        assert!(
            self.followups()
                .get(job)
                .await
                .expect("look up handoff")
                .is_none()
        );
        assert_eq!(
            sqlx::query_as::<_, (String, String)>(
                "SELECT j.state, t.state FROM build_jobs j JOIN sign_tasks t ON t.job_id = j.id
                 WHERE j.id = $1 AND t.id = $2"
            )
            .bind(job.get())
            .bind(source.claim.id)
            .fetch_one(self.pool())
            .await
            .expect("read the unsettled source and signing claim"),
            ("signing".into(), "running".into())
        );
    }

    async fn snapshot(&self, source: &Source) -> (Value, Value) {
        sqlx::query_as(
            "SELECT to_jsonb(j), to_jsonb(t) FROM build_jobs j JOIN sign_tasks t ON t.job_id = j.id
             WHERE j.id = $1 AND t.id = $2",
        )
        .bind(source.lease.job.id.get())
        .bind(source.claim.id)
        .fetch_one(self.pool())
        .await
        .expect("read the job and claim before or after a rejected transaction")
    }
}

async fn install_key(pool: &PgPool, owner: Option<i64>) -> i64 {
    let mut tx = pool.begin().await.expect("begin key installation");
    let key = PgSigningKeys
        .create_or_replace(
            &mut tx,
            owner,
            &NewSigningKey {
                fingerprint: FINGERPRINT,
                algorithm: "RSA",
                key_size: 4096,
                user_id: "Build Service",
                public_key: "-----BEGIN PGP PUBLIC KEY BLOCK-----\nfixture\n-----END PGP PUBLIC KEY BLOCK-----",
                ssl_certificate: Some(CERTIFICATE),
                expires_at: None,
            },
            &WrappedSecret::new("fixture-kek".into(), vec![0x13, 0x57, 0x9b, 0xdf]),
        )
        .await
        .expect("install signing key and wrapped secret");
    tx.commit().await.expect("commit signing key");
    key.id
}

fn selector() -> BuildJobSelector {
    let arch: obsr_model::types::Arch = "x86_64".parse().expect("valid build architecture");
    BuildJobSelector {
        worker_incarnation: None,
        host_arch: arch.clone(),
        arch,
        session_id: "followup-test-session".into(),
    }
}

fn result_file(name: &str) -> ResultFile {
    ResultFile {
        name: name.into(),
        size: 7,
        md5: MD5.parse().expect("valid file MD5"),
        sha256: DIGEST.parse().expect("valid file SHA-256"),
    }
}

fn source_files() -> [ResultFile; 3] {
    [
        "driver-unsigned.rpm",
        "driver.cpio.rsasign",
        PESIGN_REPACKAGE_RECIPE,
    ]
    .map(result_file)
}

async fn claim_build(queue: &PgBuildJobQueue) -> Claim<BuildAssignment> {
    let [claim]: [_; 1] = queue
        .claim(&selector(), 1, LEASE, "worker")
        .await
        .expect("claim build job")
        .try_into()
        .expect("exactly one build job");
    claim
}

async fn receive_hint(listener: &mut PgListener) -> String {
    timeout(DEADLINE, listener.recv())
        .await
        .expect("receive dispatch hint before deadline")
        .expect("receive PostgreSQL notification")
        .payload()
        .to_owned()
}

async fn referenced(readers: &PgBuildFollowups, job: JobAttempt) -> bool {
    readers
        .source_is_referenced(job.id, job.attempt)
        .await
        .expect("look up staging retention for the exact source attempt")
}
