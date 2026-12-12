#![cfg(feature = "testing")]

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use obsr_db::build::jobs::{
    BuildJobRepository, BuildJobSelector, CancelMode, JobAttempt, NewBuildJob, PgBuildJobQueue,
    PgBuildJobs,
};
use obsr_db::build::{SchedulerEpoch, Target};
use obsr_db::dispatch::DispatchQueue;
use obsr_db::leader::LeaderElector;
use obsr_db::lease::Claim;
use obsr_db::sign::{
    NewSigningKey, PgSignTaskQueue, PgSigningKeys, PublicSigningKey, SignCompletion, SignOutcome,
    SignTask, SignTaskError, SignTaskState, SigningKeyError, SigningKeyRepository, WrappedSecret,
};
use obsr_db::testing::{TestDb, expire_sign_task_lease};
use obsr_db::wakeup::{PgWakeupBus, Subscription, Topic, Wakeup, WakeupBus};
use obsr_model::types::BuildOutcome;
use sqlx::PgPool;
use time::OffsetDateTime;
use tokio::sync::Barrier;
use tokio::task::JoinSet;
use tokio::time::timeout;

#[path = "common/transitions.rs"]
mod transitions;

const V4: &str = "0123456789abcdef0123456789abcdef01234567";
const V6: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const LEASE: Duration = Duration::from_secs(30);
const DEADLINE: Duration = Duration::from_secs(5);
const SIGNED: SignOutcome<'static> = SignOutcome::Succeeded {
    key_fingerprint: V4,
};
const REFUSED: SignOutcome<'static> = SignOutcome::Failed {
    error: "signing refused",
};

#[tokio::test]
async fn signing_keys_inherit_only_from_live_projects_and_rotate_per_scope() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let src = shard(pool, "src", "sources").await;
    let repo = shard(pool, "repo", "repositories").await;
    let a = project(pool, "A", src, repo).await;
    let b = project(pool, "A:B", src, repo).await;
    let c = project(pool, "A:B:C", src, repo).await;
    let project_name = "A:B:C".parse().expect("valid project name");
    let keys = PgSigningKeys;
    let mut conn = pool.acquire().await.expect("connect for key reads");
    assert!(
        keys.resolve(&mut conn, &project_name)
            .await
            .expect("resolve empty scope")
            .is_none()
    );

    let global = install_key(pool, None, V4).await;
    let key_a = install_key(pool, Some(a), V6).await;
    let key_b = install_key(pool, Some(b), V4).await;
    let key_c = install_key(pool, Some(c), V6).await;

    for key in [&global, &key_b] {
        let duplicate = sqlx::query(
            "INSERT INTO signing_keys (project_id, fingerprint, algorithm, key_size, user_id, public_key)
             SELECT project_id, fingerprint, algorithm, key_size, user_id, public_key
             FROM signing_keys WHERE id = $1",
        )
        .bind(key.id)
        .execute(pool)
        .await
        .expect_err("second active key in a scope must be rejected by PostgreSQL");
        assert_eq!(
            duplicate
                .as_database_error()
                .and_then(|error| error.constraint()),
            Some("signing_keys_active_scope_key"),
        );
    }

    assert_eq!(
        keys.resolve(&mut conn, &project_name)
            .await
            .expect("resolve own key"),
        Some(key_c),
    );

    let expires_at = OffsetDateTime::from_unix_timestamp(2_000_000_000).expect("valid expiration");
    let replacement_armor =
        "-----BEGIN PGP PUBLIC KEY BLOCK-----\nextended\n-----END PGP PUBLIC KEY BLOCK-----";
    let mut tx = pool.begin().await.expect("begin extension");
    let extended = keys
        .extend(&mut tx, key_b.id, replacement_armor, Some(expires_at))
        .await
        .expect("extend active key");
    tx.commit().await.expect("commit extension");
    assert_eq!(extended.fingerprint, key_b.fingerprint);
    assert_eq!(extended.public_key, replacement_armor);
    assert_eq!(extended.expires_at, Some(expires_at));

    // Public lookups must work without touching the table that holds encrypted material.
    let mut private = pool.begin().await.expect("begin private table lock");
    sqlx::query("LOCK TABLE signing_key_secrets IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *private)
        .await
        .expect("lock secret storage");
    assert_eq!(
        timeout(DEADLINE, keys.public_key(&mut conn, extended.id))
            .await
            .expect("public lookup does not wait for secret storage")
            .expect("read public key"),
        Some(extended.clone()),
    );
    archive(pool, c).await;
    assert_eq!(
        timeout(DEADLINE, keys.resolve(&mut conn, &project_name))
            .await
            .expect("public resolution does not wait for secret storage")
            .expect("resolve immediate parent key"),
        Some(extended),
    );
    private.rollback().await.expect("unlock secret storage");

    let secret = keys
        .load_secret(&mut conn, key_b.id)
        .await
        .expect("load secret after extension")
        .expect("the extension preserved the secret");
    assert_eq!(secret.kek_id(), "kek-example");
    assert_eq!(secret.envelope(), &[0x13, 0x57, 0x9b, 0xdf]);
    let other_secret = WrappedSecret::new("another-kek".into(), vec![0x00, 0xff]);
    assert_eq!(
        format!("{secret:?} {secret:#?}"),
        format!("{other_secret:?} {other_secret:#?}"),
        "Debug must not expose wrapped secret contents",
    );

    archive(pool, b).await;
    assert_eq!(
        keys.resolve(&mut conn, &project_name)
            .await
            .expect("resolve root key"),
        Some(key_a),
    );
    archive(pool, a).await;
    assert_eq!(
        keys.resolve(&mut conn, &project_name)
            .await
            .expect("resolve global key"),
        Some(global.clone()),
    );

    let (first, second) = tokio::join!(install_key(pool, None, V6), install_key(pool, None, V4));
    let active = keys
        .resolve(&mut conn, &project_name)
        .await
        .expect("resolve rotated global key")
        .expect("rotations preserved an active key");
    let concurrent_retired = match active.id {
        id if id == first.id => second.id,
        id if id == second.id => first.id,
        id => panic!("unexpected active global key {id} after concurrent rotations"),
    };
    for id in [global.id, concurrent_retired] {
        assert!(
            keys.load_secret(&mut conn, id)
                .await
                .expect("look up previously resolved key after rotation")
                .is_none(),
            "retired key {id} must not expose its envelope"
        );
        assert!(
            keys.public_key(&mut conn, id)
                .await
                .expect("read prior public key")
                .expect("rotation preserves public key history")
                .retired_at
                .is_some(),
        );
        let mut tx = pool.begin().await.expect("begin retired extension");
        assert!(matches!(
            keys.extend(&mut tx, id, replacement_armor, None).await,
            Err(SigningKeyError::ActiveKeyNotFound)
        ));
        tx.rollback().await.expect("discard rejected extension");
    }
    drop(conn);
    test.close().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_signing_claims_skip_locked_rows_and_stay_in_their_shard() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let one = repo_fixture(pool, "One").await;
    let two = repo_fixture(pool, "Two").await;
    let mut expected: HashMap<_, _> = seed_signing_jobs(pool, one, 128)
        .await
        .into_iter()
        .collect();
    let other = seed_signing_jobs(pool, two, 1).await[0];
    let (&locked_id, &locked_job_id) = expected.iter().next().expect("seeded a batch");
    expected.remove(&locked_id);
    let mut lock = pool.begin().await.expect("begin claim contention");
    sqlx::query("SELECT id FROM sign_tasks WHERE id = $1 FOR UPDATE")
        .bind(locked_id)
        .execute(&mut *lock)
        .await
        .expect("lock one pending task");

    let queue = PgSignTaskQueue::new(test.db());
    let barrier = Arc::new(Barrier::new(8));
    let mut workers = JoinSet::new();
    for n in 0..8 {
        let queue = queue.clone();
        let barrier = barrier.clone();
        workers.spawn(async move {
            let owner = format!("signer-{n}");
            barrier.wait().await;
            let mut seen = Vec::new();
            loop {
                let batch = queue
                    .claim(&one.shard, 7, LEASE, &owner)
                    .await
                    .expect("claim batch");
                if batch.is_empty() {
                    return seen;
                }
                seen.extend(batch);
            }
        });
    }
    while let Some(worker) = timeout(DEADLINE, workers.join_next())
        .await
        .expect("claimers must not wait on the locked task")
    {
        for claim in worker.expect("signing claimer") {
            assert_eq!(
                expected.remove(&claim.id),
                Some(claim.item.job_id.get()),
                "duplicate or wrong-shard claim: {claim:?}",
            );
            assert_eq!(claim.item.repo_shard_id, one.shard);
            assert_eq!(claim.item.job_attempt.get(), 3);
            assert_eq!(claim.attempt.number(), 1);
        }
    }
    assert!(
        expected.is_empty(),
        "all unlocked tasks in shard one were claimed"
    );
    lock.rollback().await.expect("unlock pending task");
    let released = claim_one(&queue, one.shard).await;
    assert_eq!(
        (released.id, released.item.job_id.get()),
        (locked_id, locked_job_id)
    );
    let remaining = claim_one(&queue, two.shard).await;
    assert_eq!((remaining.id, remaining.item.job_id.get()), other);
    test.close().await;
}

#[tokio::test]
async fn completion_finishes_live_jobs_and_cancels_tasks_for_cancelled_jobs() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let repo = repo_fixture(pool, "Project").await;
    seed_signing_jobs(pool, repo, 3).await;
    let queue = PgSignTaskQueue::new(test.db());
    let bus = PgWakeupBus::connect(test.db())
        .await
        .expect("start dispatch listener");
    let mut hints = bus
        .subscribe(&[Topic::Dispatch])
        .await
        .expect("subscribe to dispatch");
    assert!(matches!(
        queue.claim(&repo.shard, 3, LEASE, "signer\0other").await,
        Err(SignTaskError::InvalidLeaseOwner)
    ));
    let [success, failed, cancelled]: [_; 3] = queue
        .claim(&repo.shard, 3, LEASE, "signer")
        .await
        .expect("claim pending tasks")
        .try_into()
        .expect("three pending tasks");

    for key_fingerprint in ["invalid", "key\0fingerprint"] {
        assert!(matches!(
            queue
                .complete(&success, SignOutcome::Succeeded { key_fingerprint })
                .await,
            Err(SignTaskError::InvalidFingerprint)
        ));
    }
    let done = SignOutcome::Succeeded {
        key_fingerprint: V6,
    };
    assert_eq!(
        queue
            .complete(&success, done)
            .await
            .expect("complete successful signature"),
        SignCompletion::Succeeded,
    );
    assert_hint(&mut hints, "import", repo.shard).await;
    let stored = settled(pool, success.id).await;
    assert_eq!(stored.task_state, "succeeded");
    assert_eq!(stored.fingerprint.as_deref(), Some(V6));
    assert_eq!(stored.job_state, "finished");
    assert_eq!(stored.result.as_deref(), Some("succeeded"));
    assert_eq!(stored.job_finished_at, seeded_finished_at());
    assert!(matches!(
        queue.complete(&success, done).await,
        Err(SignTaskError::LeaseLost(_))
    ));

    assert!(matches!(
        queue
            .complete(
                &failed,
                SignOutcome::Failed {
                    error: "signing\0refused"
                }
            )
            .await,
        Err(SignTaskError::InvalidDiagnostic)
    ));
    let still_running = settled(pool, failed.id).await;
    assert_eq!(still_running.task_state, "running");
    assert_eq!(still_running.job_state, "signing");
    assert_eq!(
        queue
            .complete(
                &failed,
                SignOutcome::Failed {
                    error: "signing refused"
                }
            )
            .await
            .expect("settle permanent signing failure"),
        SignCompletion::Failed,
    );
    assert_hint(&mut hints, "import", repo.shard).await;
    let stored = settled(pool, failed.id).await;
    assert_eq!(stored.task_state, "failed");
    assert_eq!(stored.task_error.as_deref(), Some("signing refused"));
    assert_eq!(stored.job_state, "finished");
    assert_eq!(stored.result.as_deref(), Some("failed"));
    assert_eq!(stored.failure_reason.as_deref(), Some("signing refused"));

    cancel_job(pool, &cancelled).await;
    assert_eq!(
        queue
            .complete(&cancelled, done)
            .await
            .expect("settle cancelled job's task"),
        SignCompletion::Cancelled,
    );
    let stored = settled(pool, cancelled.id).await;
    assert_eq!(stored.task_state, "cancelled");
    assert_eq!(stored.fingerprint, None);
    assert_eq!(stored.job_state, "cancelled");
    assert_eq!(stored.result, None);
    drop(bus);
    test.close().await;
}

#[tokio::test]
async fn reaper_backs_off_then_finishes_an_exhausted_signing_job() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let repo = repo_fixture(pool, "Project").await;
    let (task_id, job_id) = seed_signing_jobs(pool, repo, 1).await[0];
    sqlx::query("UPDATE sign_tasks SET max_attempts = 2 WHERE id = $1")
        .bind(task_id)
        .execute(pool)
        .await
        .expect("limit retries for this fixture");
    let queue = PgSignTaskQueue::new(test.db());
    let first = claim_one(&queue, repo.shard).await;
    let renewed = queue
        .renew(&first, LEASE * 2)
        .await
        .expect("renew live attempt");
    assert!(renewed > first.lease_expires_at);
    assert_eq!(
        queue
            .requeue_expired(&(), 1)
            .await
            .expect("skip live leases"),
        0
    );

    expire_sign_task_lease(pool, first.id)
        .await
        .expect("expire first signing attempt");
    assert!(matches!(
        queue.renew(&first, LEASE).await,
        Err(SignTaskError::LeaseLost(_))
    ));
    assert!(matches!(
        queue.complete(&first, SIGNED).await,
        Err(SignTaskError::LeaseLost(_))
    ));
    let mut lock = pool.begin().await.expect("begin job contention");
    sqlx::query("SELECT id FROM build_jobs WHERE id = $1 FOR UPDATE")
        .bind(job_id)
        .execute(&mut *lock)
        .await
        .expect("lock signing job");
    assert_eq!(
        timeout(DEADLINE, queue.requeue_expired(&(), 1))
            .await
            .expect("reaper must skip locked job without taking its task lock")
            .expect("run concurrent reaper"),
        0,
    );
    lock.rollback().await.expect("unlock signing job");
    assert_eq!(
        queue
            .requeue_expired(&(), 1)
            .await
            .expect("retry expired task"),
        1
    );
    let stored = settled(pool, first.id).await;
    assert_eq!(stored.task_state, "pending");
    assert_eq!(stored.job_state, "signing");
    let delayed: bool =
        sqlx::query_scalar("SELECT run_at > updated_at FROM sign_tasks WHERE id = $1")
            .bind(first.id)
            .fetch_one(pool)
            .await
            .expect("check the durable backoff");
    assert!(delayed, "an expired attempt must not hot-loop");
    sqlx::query("UPDATE sign_tasks SET run_at = now() WHERE id = $1")
        .bind(first.id)
        .execute(pool)
        .await
        .expect("make retry due without waiting");
    let second = claim_one(&queue, repo.shard).await;
    assert_eq!(second.id, first.id);
    assert_eq!(second.attempt.number(), first.attempt.number() + 1);
    assert!(matches!(
        queue.complete(&first, SIGNED).await,
        Err(SignTaskError::LeaseLost(_))
    ));

    seed_signing_jobs(pool, repo, 1).await;
    let cancelled = claim_one(&queue, repo.shard).await;
    cancel_job(pool, &cancelled).await;
    expire_sign_task_lease(pool, second.id)
        .await
        .expect("expire final signing attempt");
    expire_sign_task_lease(pool, cancelled.id)
        .await
        .expect("expire lease for cancelled job");
    let bus = PgWakeupBus::connect(test.db())
        .await
        .expect("start dispatch listener");
    let mut hints = bus
        .subscribe(&[Topic::Dispatch])
        .await
        .expect("subscribe to dispatch");
    assert_eq!(
        queue
            .requeue_expired(&(), 2)
            .await
            .expect("settle expired batch"),
        2
    );
    assert_hint(&mut hints, "import", repo.shard).await;
    let stored = settled(pool, second.id).await;
    assert_eq!(stored.task_state, "failed");
    assert_eq!(stored.task_error.as_deref(), Some("lease expired"));
    assert_eq!(
        stored.job_state, "finished",
        "exhaustion must not strand the build in signing"
    );
    assert_eq!(stored.result.as_deref(), Some("failed"));
    assert_eq!(stored.failure_reason, stored.task_error);
    let stored = settled(pool, cancelled.id).await;
    assert_eq!(stored.task_state, "cancelled");
    assert_eq!(stored.job_state, "cancelled");
    drop(bus);
    test.close().await;
}

#[tokio::test]
async fn signing_repository_obeys_the_transition_matrix() {
    const CASES: u32 = 6;
    const BUILD: &str = "build_jobs";
    const SIGN: &str = "sign_tasks";

    let test = TestDb::start().await;
    let pool = test.db().pool();
    let repo = repo_fixture(pool, "SigningTransitions").await;
    let arch = "x86_64".parse().expect("valid architecture");
    let leader = LeaderElector::new(test.db())
        .acquire(&SchedulerEpoch::election_name(&arch), "signing-transitions")
        .await
        .expect("elect scheduler")
        .expect("become scheduler");
    let target = Target {
        repository_id: repo.id,
        arch: arch.clone(),
    };
    let epoch = SchedulerEpoch {
        arch: arch.clone(),
        epoch: leader.epoch(),
    };
    let srcmd5 = "0123456789abcdef0123456789abcdef"
        .parse()
        .expect("valid source checksum");
    let mut tx = pool.begin().await.expect("begin scheduling");
    for name in [
        "cancel-pending",
        "success",
        "failure",
        "cancel",
        "cancel-expired",
        "retry",
    ] {
        PgBuildJobs
            .create(
                &mut tx,
                &epoch,
                NewBuildJob {
                    target: &target,
                    package_name: &name.parse().expect("valid package name"),
                    job_name: name,
                    srcmd5: &srcmd5,
                    meta: "",
                    meta_md5: &obsr_db::build::meta::meta_md5(""),
                    verifymd5: None,
                    rev: None,
                    versrel: "1-1",
                    bcnt: 1,
                    reason: None,
                    buildinfo: "<buildinfo/>",
                    constraints: None,
                    sign: true,
                    dispatch_score: 0.0,
                },
            )
            .await
            .expect("schedule build requiring a signature");
    }
    tx.commit().await.expect("commit scheduled builds");
    let builds = PgBuildJobQueue::new(test.db())
        .claim(
            &BuildJobSelector {
                host_arch: arch.clone(),
                arch,
                session_id: "signing-transitions".into(),
            },
            CASES,
            LEASE,
            "worker",
        )
        .await
        .expect("claim builds that require signing");
    let delayed_job = builds
        .iter()
        .find(|build| build.item.job_name == "cancel-pending")
        .expect("claim the build designated for pending cancellation")
        .item
        .lease
        .job;
    let mut trace = transitions::Trace::install(test.db()).await;
    let mut tx = pool.begin().await.expect("begin result submission");
    for build in builds {
        PgBuildJobs
            .commit_result(&mut tx, build.item.lease, &BuildOutcome::Succeeded, &[])
            .await
            .expect("submit result requiring a signature");
    }
    tx.commit().await.expect("commit results and signing tasks");
    trace
        .expect(
            [
                [(BUILD, Some("dispatched"), "signing"); CASES as usize],
                [(SIGN, None, "pending"); CASES as usize],
            ]
            .as_flattened(),
        )
        .await;

    sqlx::query("UPDATE sign_tasks SET run_at = 'infinity' WHERE job_id = $1")
        .bind(delayed_job.id.get())
        .execute(pool)
        .await
        .expect("defer one pending signing task");
    let queue = PgSignTaskQueue::new(test.db());
    let [success, failure, cancelled, cancelled_expiry, retry]: [_; 5] = queue
        .claim(&repo.shard, CASES, LEASE, "signer")
        .await
        .expect("claim only due tasks")
        .try_into()
        .expect("five due tasks");
    trace.expect(&[(SIGN, Some("pending"), "running"); 5]).await;

    let renewed = queue
        .renew(&retry, LEASE * 2)
        .await
        .expect("renew live claim");
    assert!(renewed > retry.lease_expires_at);
    trace.expect(&[]).await;

    let running_jobs = [&cancelled, &cancelled_expiry].map(|claim| JobAttempt {
        id: claim.item.job_id,
        attempt: claim.item.job_attempt,
    });
    discard_signing_jobs(pool, &epoch, &running_jobs).await;
    trace
        .expect(&[(BUILD, Some("signing"), "cancelled"); 2])
        .await;

    for (claim, outcome, completion, expected) in [
        (
            &success,
            SIGNED,
            SignCompletion::Succeeded,
            &[
                (SIGN, Some("running"), "succeeded"),
                (BUILD, Some("signing"), "finished"),
            ][..],
        ),
        (
            &failure,
            REFUSED,
            SignCompletion::Failed,
            &[
                (SIGN, Some("running"), "failed"),
                (BUILD, Some("signing"), "finished"),
            ][..],
        ),
        (
            &cancelled,
            SIGNED,
            SignCompletion::Cancelled,
            &[(SIGN, Some("running"), "cancelled")][..],
        ),
    ] {
        assert_eq!(
            queue
                .complete(claim, outcome)
                .await
                .expect("settle signing attempt"),
            completion,
        );
        trace.expect(expected).await;
    }

    assert!(
        queue
            .claim(&repo.shard, CASES, LEASE, "signer")
            .await
            .expect("skip running, terminal, and delayed tasks")
            .is_empty()
    );
    trace.expect(&[]).await;
    assert_eq!(
        queue
            .requeue_expired(&(), CASES)
            .await
            .expect("skip live, pending, and terminal tasks"),
        0,
    );
    trace.expect(&[]).await;

    discard_signing_jobs(pool, &epoch, &[delayed_job]).await;
    trace
        .expect(&[
            (BUILD, Some("signing"), "cancelled"),
            (SIGN, Some("pending"), "cancelled"),
        ])
        .await;

    for claim in [&retry, &cancelled_expiry] {
        expire_sign_task_lease(pool, claim.id)
            .await
            .expect("expire running signing task");
    }
    assert_signing_lease_lost(&queue, &retry).await;
    assert!(
        queue
            .claim(&repo.shard, CASES, LEASE, "signer")
            .await
            .expect("only the reaper may recover expired running tasks")
            .is_empty()
    );
    trace.expect(&[]).await;
    assert_eq!(
        queue
            .requeue_expired(&(), CASES)
            .await
            .expect("reap expired tasks"),
        2
    );
    trace
        .expect(&[
            (SIGN, Some("running"), "pending"),
            (SIGN, Some("running"), "cancelled"),
        ])
        .await;

    for claim in [&retry, &success, &failure, &cancelled, &cancelled_expiry] {
        assert_signing_lease_lost(&queue, claim).await;
        trace.expect(&[]).await;
    }

    sqlx::query("UPDATE sign_tasks SET max_attempts = 2, run_at = now() WHERE id = $1")
        .bind(retry.id)
        .execute(pool)
        .await
        .expect("make the final retry due without waiting");
    let final_claim = claim_one(&queue, repo.shard).await;
    assert_eq!(final_claim.id, retry.id);
    assert_eq!(final_claim.attempt.number(), retry.attempt.number() + 1);
    trace.expect(&[(SIGN, Some("pending"), "running")]).await;
    assert_signing_lease_lost(&queue, &retry).await;
    trace.expect(&[]).await;

    expire_sign_task_lease(pool, final_claim.id)
        .await
        .expect("expire final signing attempt");
    assert_eq!(
        queue
            .requeue_expired(&(), CASES)
            .await
            .expect("reap final attempt"),
        1
    );
    trace
        .expect(&[
            (SIGN, Some("running"), "failed"),
            (BUILD, Some("signing"), "finished"),
        ])
        .await;
    trace.assert_complete::<SignTaskState>();
    drop(leader);
    test.close().await;
}

async fn discard_signing_jobs(pool: &PgPool, epoch: &SchedulerEpoch, jobs: &[JobAttempt]) {
    let mut tx = pool.begin().await.expect("begin cancelling builds");
    for &job in jobs {
        PgBuildJobs
            .cancel(&mut tx, epoch, job, CancelMode::Discard)
            .await
            .expect("discard build that awaits signing");
    }
    tx.commit().await.expect("commit build cancellations");
}

async fn assert_signing_lease_lost(queue: &PgSignTaskQueue, claim: &Claim<SignTask>) {
    for outcome in [SIGNED, REFUSED] {
        let result = queue.complete(claim, outcome).await;
        assert!(
            matches!(
                result,
                Err(SignTaskError::LeaseLost(lost))
                    if lost.id == claim.id && lost.attempt == claim.attempt
            ),
            "completion must fence {claim:?}, got {result:?}",
        );
    }
    let result = queue.renew(claim, LEASE).await;
    assert!(
        matches!(
            result,
            Err(SignTaskError::LeaseLost(lost))
                if lost.id == claim.id && lost.attempt == claim.attempt
        ),
        "renewal must fence {claim:?}, got {result:?}",
    );
}

async fn install_key(pool: &PgPool, project: Option<i64>, fingerprint: &str) -> PublicSigningKey {
    let mut tx = pool.begin().await.expect("begin rotation");
    let key = NewSigningKey {
        fingerprint,
        algorithm: "RSA",
        key_size: 4096,
        user_id: "Build Service",
        public_key: "-----BEGIN PGP PUBLIC KEY BLOCK-----\nfixture\n-----END PGP PUBLIC KEY BLOCK-----",
        ssl_certificate: None,
        expires_at: None,
    };
    let secret = WrappedSecret::new("kek-example".into(), vec![0x13, 0x57, 0x9b, 0xdf]);
    let installed = PgSigningKeys
        .create_or_replace(&mut tx, project, &key, &secret)
        .await
        .expect("rotate signing key");
    tx.commit().await.expect("commit rotation");
    installed
}

async fn shard(pool: &PgPool, kind: &str, name: &str) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO storage_shards (kind, name, internal_url, external_url)
         VALUES ($1, $2, 'http://internal', 'https://external') RETURNING id",
    )
    .bind(kind)
    .bind(name)
    .fetch_one(pool)
    .await
    .expect("register shard")
}

async fn project(pool: &PgPool, name: &str, src: i64, repo: i64) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO projects (name, src_shard_id, repo_shard_id) VALUES ($1, $2, $3) RETURNING id",
    )
    .bind(name)
    .bind(src)
    .bind(repo)
    .fetch_one(pool)
    .await
    .expect("create project")
}

async fn archive(pool: &PgPool, project_id: i64) {
    sqlx::query("UPDATE projects SET deleted_at = now() WHERE id = $1")
        .bind(project_id)
        .execute(pool)
        .await
        .expect("archive project");
}

#[derive(Clone, Copy)]
struct Repo {
    shard: i64,
    id: i64,
}

async fn repo_fixture(pool: &PgPool, name: &str) -> Repo {
    let src = shard(pool, "src", name).await;
    let repo = shard(pool, "repo", name).await;
    let project = project(pool, name, src, repo).await;
    let id = sqlx::query_scalar(
        "INSERT INTO repositories (project_id, name) VALUES ($1, 'standard') RETURNING id",
    )
    .bind(project)
    .fetch_one(pool)
    .await
    .expect("create repository");
    Repo { shard: repo, id }
}

fn seeded_finished_at() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_700_000_000).expect("valid worker completion time")
}

async fn seed_signing_jobs(pool: &PgPool, repo: Repo, count: i32) -> Vec<(i64, i64)> {
    sqlx::query_as(
        "WITH jobs AS (
             INSERT INTO build_jobs
                 (repository_id, arch, package_name, repo_shard_id, job_name, srcmd5, versrel, bcnt,
                  buildinfo, sign, epoch, state, attempt, result, manifest, manifest_digest,
                  committed_lease_id, committed_at, finished_at)
             SELECT $1, 'x86_64', 'pkg' || n, $2, 'job' || n, repeat('0', 32), '1-1', 1,
                    '<buildinfo/>', true, 1, 'signing', 3, 'succeeded', '[]', sha256('[]'::bytea),
                    nextval('build_job_lease_seq'), $4::timestamptz, $4::timestamptz
             FROM generate_series(1, $3::integer) AS n
             RETURNING id, attempt, repo_shard_id
         )
         INSERT INTO sign_tasks (job_id, job_attempt, repo_shard_id)
         SELECT id, attempt, repo_shard_id FROM jobs RETURNING id, job_id",
    )
    .bind(repo.id)
    .bind(repo.shard)
    .bind(count)
    .bind(seeded_finished_at())
    .fetch_all(pool)
    .await
    .expect("seed committed jobs with pending signing tasks")
}

async fn claim_one(queue: &PgSignTaskQueue, shard: i64) -> Claim<SignTask> {
    let [claim]: [_; 1] = queue
        .claim(&shard, 1, LEASE, "signer")
        .await
        .expect("claim work")
        .try_into()
        .expect("one claim");
    claim
}

async fn cancel_job(pool: &PgPool, claim: &Claim<SignTask>) {
    sqlx::query("UPDATE build_jobs SET state = 'cancelled', result = NULL WHERE id = $1")
        .bind(claim.item.job_id.get())
        .execute(pool)
        .await
        .expect("cancel job after it was claimed for signing");
}

#[derive(sqlx::FromRow)]
struct StoredState {
    task_state: String,
    fingerprint: Option<String>,
    task_error: Option<String>,
    job_state: String,
    result: Option<String>,
    failure_reason: Option<String>,
    job_finished_at: OffsetDateTime,
}

async fn settled(pool: &PgPool, task_id: i64) -> StoredState {
    sqlx::query_as(
        "SELECT t.state AS task_state, t.key_fingerprint AS fingerprint, t.last_error AS task_error,
                j.state AS job_state, j.result, j.failure_reason, j.finished_at AS job_finished_at
         FROM sign_tasks AS t JOIN build_jobs AS j ON j.id = t.job_id
         WHERE t.id = $1",
    )
    .bind(task_id)
    .fetch_one(pool)
    .await
    .expect("read signing task and job together")
}

async fn assert_hint(sub: &mut impl Subscription, kind: &str, shard: i64) {
    assert_eq!(
        timeout(DEADLINE, sub.recv())
            .await
            .expect("receive dispatch notification"),
        Some(Wakeup::Hint {
            topic: Topic::Dispatch,
            hint: format!("{kind}:{shard}")
        }),
    );
}
