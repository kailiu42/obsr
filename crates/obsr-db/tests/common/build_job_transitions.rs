use std::time::Duration;

use obsr_db::build::BuildError;
use obsr_db::build::jobs::{
    BuildAssignment, BuildJobRepository, BuildJobState, CancelMode, CancelOutcome, CommitStatus,
    FailureStage, JobLease, MatchCursor, PgBuildJobs, ResultFile,
};
use obsr_db::dispatch::DispatchQueue;
use obsr_db::lease::Claim;
use obsr_db::sign::{
    FollowupFile, FollowupManifest, PESIGN_REPACKAGE_RECIPE, PesignBinding, PgPesignBindings,
    PgSignTaskQueue, SignCompletion, SignOutcome,
};
use obsr_db::testing::expire_build_job_lease;
use obsr_db::transitions::StateMachine;
use obsr_model::types::{BuildOutcome, JobId, LeaseId};
use sqlx::Acquire as _;

use super::transitions::Trace;
use super::{Fixture, selector, undispatched};
use BuildJobState::{Building, Cancelled, Dispatched, Done, Failed, Finished, Scheduled, Signing};

const LIVE_LEASE: Duration = Duration::from_secs(300);

fn edge(
    from: BuildJobState,
    to: BuildJobState,
) -> (&'static str, Option<&'static str>, &'static str) {
    (BuildJobState::MACHINE, Some(from.as_str()), to.as_str())
}

struct BuildJobTrace {
    transitions: Trace,
    cancellations: usize,
}

impl BuildJobTrace {
    #[track_caller]
    fn expect<'a>(
        &'a mut self,
        expected: &'a [(&str, Option<&str>, &str)],
    ) -> impl Future<Output = ()> + 'a {
        // Trace::expect checks the full multiset against the transition recorder.
        self.cancellations += expected
            .iter()
            .filter(|(machine, from, to)| {
                *machine == BuildJobState::MACHINE && from.is_some() && *to == Cancelled.as_str()
            })
            .count();
        self.transitions.expect(expected)
    }
}

async fn claim_named(fixture: &Fixture, id: JobId) -> Claim<BuildAssignment> {
    fixture
        .queue
        .claim_matching(
            &selector("session"),
            1,
            LIVE_LEASE,
            "worker",
            &mut MatchCursor::default(),
            |candidate| candidate.id == id,
        )
        .await
        .expect("claim the named job")
        .pop()
        .expect("named scheduled job was eligible")
}

async fn schedule(fixture: &Fixture, trace: &mut BuildJobTrace, name: &str, sign: bool) -> JobId {
    let id = fixture.schedule(name, sign).await;
    trace
        .expect(&[(BuildJobState::MACHINE, None, Scheduled.as_str())])
        .await;
    id
}

async fn assign(
    fixture: &Fixture,
    trace: &mut BuildJobTrace,
    name: &str,
    sign: bool,
    source: BuildJobState,
) -> Claim<BuildAssignment> {
    let id = schedule(fixture, trace, &format!("{}-{name}", source.as_str()), sign).await;
    let claim = claim_named(fixture, id).await;
    trace.expect(&[edge(Scheduled, Dispatched)]).await;
    if source == Building {
        let mut tx = fixture.begin().await;
        PgBuildJobs
            .mark_started(&mut tx, claim.item.lease)
            .await
            .expect("start claimed job");
        tx.commit().await.expect("commit start");
        trace.expect(&[edge(Dispatched, Building)]).await;
    }
    claim
}

#[tokio::test]
async fn build_job_writers_record_every_transition_in_the_table() {
    let fixture = Fixture::start().await;
    let mut trace = BuildJobTrace {
        transitions: Trace::install(fixture.test.db()).await,
        cancellations: 0,
    };

    let id = schedule(&fixture, &mut trace, "cancel-scheduled", false).await;
    let mut tx = fixture.begin().await;
    assert_eq!(
        PgBuildJobs
            .cancel(
                &mut tx,
                &fixture.epoch,
                undispatched(id),
                CancelMode::Discard,
            )
            .await
            .expect("cancel a scheduled job"),
        CancelOutcome::Cancelled
    );
    tx.commit().await.expect("commit scheduler cancellation");
    trace.expect(&[edge(Scheduled, Cancelled)]).await;
    fixture
        .assert_cancelled_event(undispatched(id), "cancel-scheduled")
        .await;

    let id = schedule(&fixture, &mut trace, "fail-scheduled", false).await;
    let mut tx = fixture.begin().await;
    PgBuildJobs
        .mark_failed(
            &mut tx,
            undispatched(id),
            FailureStage::Scheduling(&fixture.epoch),
            "could not schedule",
        )
        .await
        .expect("fail a scheduled job");
    tx.commit().await.expect("commit scheduling failure");
    trace.expect(&[edge(Scheduled, Failed)]).await;

    for source in [Dispatched, Building] {
        exercise_result_writes(&fixture, &mut trace, source).await;
        exercise_release_writes(&fixture, &mut trace, source).await;
    }
    exercise_followup(&fixture, &mut trace).await;

    for source in [Dispatched, Building] {
        for (name, cancel) in [("expired", false), ("expired-cancel", true)] {
            let claim = assign(&fixture, &mut trace, name, false, source).await;
            if cancel {
                request_cancellation(&fixture, &mut trace, claim.item.lease).await;
            }
            assert!(
                expire_build_job_lease(fixture.test.db().pool(), claim.item.lease.job.id)
                    .await
                    .expect("expire live job")
            );
            trace.expect(&[]).await;
        }
    }
    assert_eq!(
        fixture
            .requeue_expired(10)
            .await
            .expect("recover expired builds"),
        4
    );
    trace
        .expect(&[
            edge(Dispatched, Scheduled),
            edge(Dispatched, Cancelled),
            edge(Building, Scheduled),
            edge(Building, Cancelled),
        ])
        .await;

    trace.transitions.assert_complete::<BuildJobState>();
    let events: i64 =
        sqlx::query_scalar("SELECT count(*) FROM events WHERE kind = 'build.cancelled'")
            .fetch_one(fixture.test.db().pool())
            .await
            .expect("count cancellation events");
    assert_eq!(
        usize::try_from(events).expect("cancellation count fits usize"),
        trace.cancellations,
        "every recorded entry into cancelled must emit exactly one event"
    );
    fixture.close().await;
}

async fn exercise_followup(fixture: &Fixture, trace: &mut BuildJobTrace) {
    let lease = assign(fixture, trace, "pesign", true, Dispatched)
        .await
        .item
        .lease;
    let db = fixture.test.db();
    let fingerprint = "a".repeat(40);
    let (key_id, digest): (i64, Vec<u8>) = sqlx::query_as(
        "INSERT INTO signing_keys (project_id, fingerprint, algorithm, key_size,
                                   user_id, public_key, ssl_certificate)
         SELECT r.project_id, $2, 'RSA', 2048, 'fixture', 'key',
                E'-----BEGIN CERTIFICATE-----\\nYWJj\\n-----END CERTIFICATE-----\\n'
         FROM build_jobs j JOIN repositories r ON r.id = j.repository_id WHERE j.id = $1
         RETURNING id, sha256('abc'::bytea)",
    )
    .bind(lease.job.id.get())
    .bind(&fingerprint)
    .fetch_one(db.pool())
    .await
    .expect("install project key");
    let binding = PesignBinding {
        key_id,
        fingerprint,
        cert_der_sha256: digest.try_into().expect("32-byte digest"),
    };
    PgPesignBindings::new(db)
        .bind(lease, &binding)
        .await
        .expect("bind the project certificate");
    let originals: Vec<_> = ["kernel.rpm", PESIGN_REPACKAGE_RECIPE, "kernel.cpio.rsasign"]
        .map(|name| ResultFile {
            name: name.into(),
            size: 1,
            sha256: "a".repeat(64).parse().expect("valid SHA-256"),
            md5: "b".repeat(32).parse().expect("valid MD5"),
        })
        .into();
    fixture
        .commit(lease, &BuildOutcome::Succeeded, &originals)
        .await
        .expect("commit the source build");
    trace
        .expect(&[edge(Dispatched, Signing), ("sign_tasks", None, "pending")])
        .await;
    let queue = PgSignTaskQueue::new(db);
    let claim = queue
        .claim(&fixture.shard, 1, LIVE_LEASE, "signer")
        .await
        .expect("claim source signing task")
        .pop()
        .expect("pending pesign task");
    trace
        .expect(&[("sign_tasks", Some("pending"), "running")])
        .await;
    let manifest = FollowupManifest {
        version: 1,
        originals: originals
            .iter()
            .map(|file| FollowupFile {
                name: file.name.clone(),
                volume_ref: format!("source/{}", file.name),
                size: file.size,
                sha256: file.sha256.clone(),
            })
            .collect(),
        signatures: vec![FollowupFile {
            name: "kernel.cpio.rsasign.sig".into(),
            volume_ref: "signed/kernel.cpio.rsasign.sig".into(),
            size: 1,
            sha256: originals[0].sha256.clone(),
        }],
    };
    queue
        .complete_for_followup(&claim, &binding, &manifest)
        .await
        .expect("requeue the source job without marking it finished");
    trace
        .expect(&[
            ("sign_tasks", Some("running"), "succeeded"),
            edge(Signing, Scheduled),
        ])
        .await;
}

async fn exercise_result_writes(
    fixture: &Fixture,
    trace: &mut BuildJobTrace,
    source: BuildJobState,
) {
    for (name, outcome, target) in [
        ("badhost", BuildOutcome::BadHost, Scheduled),
        ("sign", BuildOutcome::Succeeded, Signing),
        ("finish", BuildOutcome::Succeeded, Finished),
    ] {
        let claim = assign(fixture, trace, name, target == Signing, source).await;
        let lease = claim.item.lease;
        assert_eq!(
            fixture
                .commit(lease, &outcome, &[])
                .await
                .expect("settle live lease"),
            CommitStatus::Accepted
        );
        let change = edge(source, target);
        if target == Signing {
            trace
                .expect(&[change, ("sign_tasks", None, "pending")])
                .await;
        } else {
            trace.expect(&[change]).await;
        }
        assert_eq!(
            fixture
                .commit(lease, &outcome, &[])
                .await
                .expect("retry same result"),
            CommitStatus::AlreadyCommitted
        );
        trace.expect(&[]).await;

        match (source, target) {
            (Dispatched, Signing) => {
                // Exercise the one build transition written by the signing queue.
                let signer = PgSignTaskQueue::new(fixture.test.db());
                let task = signer
                    .claim(&fixture.shard, 1, LIVE_LEASE, "signer")
                    .await
                    .expect("claim signature task")
                    .pop()
                    .expect("pending signature");
                assert_eq!(task.item.job_id, lease.job.id);
                trace
                    .expect(&[("sign_tasks", Some("pending"), "running")])
                    .await;
                assert_eq!(
                    signer
                        .complete(
                            &task,
                            SignOutcome::Succeeded {
                                key_fingerprint: "0123456789abcdef0123456789abcdef01234567",
                            }
                        )
                        .await
                        .expect("complete signature task"),
                    SignCompletion::Succeeded
                );
                trace
                    .expect(&[
                        ("sign_tasks", Some("running"), "succeeded"),
                        edge(Signing, Finished),
                    ])
                    .await;
                cancel_result(fixture, trace, lease, Finished, &claim.item.job_name).await;
            }
            (Building, Signing) => {
                cancel_result(fixture, trace, lease, Signing, &claim.item.job_name).await;
            }
            (Dispatched, Finished) => {
                let mut tx = fixture.begin().await;
                PgBuildJobs
                    .mark_imported(&mut tx, lease.job)
                    .await
                    .expect("import result");
                tx.commit().await.expect("commit result import");
                trace.expect(&[edge(Finished, Done)]).await;
            }
            (Building, Finished) => {
                let mut tx = fixture.begin().await;
                PgBuildJobs
                    .mark_failed(&mut tx, lease.job, FailureStage::Import, "could not import")
                    .await
                    .expect("fail result import");
                tx.commit().await.expect("commit import failure");
                trace.expect(&[edge(Finished, Failed)]).await;
            }
            _ => {}
        }
    }
}

async fn cancel_result(
    fixture: &Fixture,
    trace: &mut BuildJobTrace,
    lease: JobLease,
    source: BuildJobState,
    package: &str,
) {
    let mut tx = fixture.begin().await;
    assert_eq!(
        PgBuildJobs
            .cancel_package(
                &mut tx,
                &fixture.epoch,
                &fixture.target,
                &package.parse().expect("valid package"),
                CancelMode::Discard,
            )
            .await
            .expect("look for a runnable job"),
        None,
        "{source:?} jobs must not be matched by cancel_package"
    );
    assert_eq!(
        PgBuildJobs
            .cancel(&mut tx, &fixture.epoch, lease.job, CancelMode::Discard)
            .await
            .expect("cancel a committed result"),
        CancelOutcome::Cancelled
    );
    tx.commit().await.expect("commit result cancellation");
    let change = edge(source, Cancelled);
    if source == Signing {
        trace
            .expect(&[change, ("sign_tasks", Some("pending"), "cancelled")])
            .await;
    } else {
        trace.expect(&[change]).await;
    }
    fixture.assert_cancelled_event(lease.job, package).await;
}

async fn request_cancellation(fixture: &Fixture, trace: &mut BuildJobTrace, lease: JobLease) {
    let mut tx = fixture.begin().await;
    PgBuildJobs
        .cancel(&mut tx, &fixture.epoch, lease.job, CancelMode::Discard)
        .await
        .expect("request cancellation on a live attempt");
    tx.commit().await.expect("commit cancellation request");
    trace.expect(&[]).await;
}

async fn exercise_release_writes(
    fixture: &Fixture,
    trace: &mut BuildJobTrace,
    source: BuildJobState,
) {
    let claim = assign(fixture, trace, "release", false, source).await;
    let renewed = fixture
        .queue
        .renew(&claim, LIVE_LEASE * 2)
        .await
        .expect("renew live lease");
    assert!(renewed.lease_expires_at > claim.lease_expires_at);
    trace.expect(&[]).await;

    let mut tx = fixture.begin().await;
    let next = PgBuildJobs
        .hand_over(&mut tx, claim.item.lease, "next", LIVE_LEASE)
        .await
        .expect("hand over live lease");
    assert_eq!(next.lease.job, claim.item.lease.job);
    assert!(next.lease.lease_id > claim.item.lease.lease_id);
    tx.commit().await.expect("commit handover");
    trace.expect(&[]).await;

    release(fixture, next.lease).await;
    trace.expect(&[edge(source, Scheduled)]).await;

    let claim = assign(fixture, trace, "release-cancel", false, source).await;
    request_cancellation(fixture, trace, claim.item.lease).await;
    release(fixture, claim.item.lease).await;
    trace.expect(&[edge(source, Cancelled)]).await;
}

async fn release(fixture: &Fixture, lease: JobLease) {
    let mut tx = fixture.begin().await;
    PgBuildJobs
        .release(&mut tx, lease)
        .await
        .expect("release live lease");
    tx.commit().await.expect("commit release");
}

#[tokio::test]
async fn build_job_trigger_and_repository_reject_out_of_table_transitions() {
    let fixture = Fixture::start().await;
    let mut samples = Vec::with_capacity(BuildJobState::STATES.len());
    for &state in BuildJobState::STATES {
        let lease = seed_source(&fixture, state).await;
        assert_eq!(fixture.state(lease.job.id).await, state.as_str());
        samples.push((state, lease));
    }

    // Probe the enforcement trigger without the test recorder installed.
    assert_trigger_equivalence(&fixture, &samples).await;

    let mut trace = Trace::install(fixture.test.db()).await;
    for &(state, lease) in &samples {
        assert_rejected_writes(&fixture, &mut trace, state, lease).await;
    }
    exercise_batch_writes(&fixture, &mut trace, &samples).await;
    fixture.close().await;
}

async fn seed_source(fixture: &Fixture, state: BuildJobState) -> JobLease {
    let id = fixture.schedule(state.as_str(), state == Signing).await;
    let lease = claim_named(fixture, id).await.item.lease;
    if matches!(state, Signing | Finished | Done | Failed) {
        fixture
            .commit(lease, &BuildOutcome::Succeeded, &[])
            .await
            .expect("seed committed result");
    }
    let mut tx = fixture.begin().await;
    match state {
        Scheduled => PgBuildJobs
            .release(&mut tx, lease)
            .await
            .expect("requeue seeded job"),
        Dispatched | Signing | Finished => {}
        Building => PgBuildJobs
            .mark_started(&mut tx, lease)
            .await
            .expect("seed started job"),
        Done => PgBuildJobs
            .mark_imported(&mut tx, lease.job)
            .await
            .expect("seed imported result"),
        Cancelled => {
            PgBuildJobs
                .cancel(&mut tx, &fixture.epoch, lease.job, CancelMode::Discard)
                .await
                .expect("request seed job cancellation");
            PgBuildJobs
                .release(&mut tx, lease)
                .await
                .expect("settle cancelled seed job");
        }
        Failed => PgBuildJobs
            .mark_failed(
                &mut tx,
                lease.job,
                FailureStage::Import,
                "fixture import failed",
            )
            .await
            .expect("seed import failure"),
    }
    tx.commit().await.expect("commit seed state");
    lease
}

async fn assert_trigger_equivalence(fixture: &Fixture, samples: &[(BuildJobState, JobLease)]) {
    // The probe fills in valid target-side lease and result fields. Even when the
    // transition is forbidden, no independent CHECK should explain its rejection.
    let change_state = r"
        UPDATE build_jobs SET
            state = $2,
            lease_id = CASE WHEN $2 IN ('dispatched', 'building')
                            THEN coalesce(lease_id, nextval('build_job_lease_seq')) END,
            lease_expires_at = CASE WHEN $2 IN ('dispatched', 'building')
                                    THEN clock_timestamp() + interval '5 minutes' END,
            session_id = CASE WHEN $2 IN ('dispatched', 'building') THEN 'probe' END,
            result = CASE WHEN $2 IN ('signing', 'finished', 'done') THEN 'succeeded' END,
            manifest = CASE WHEN $2 IN ('signing', 'finished', 'done') THEN '[]'::jsonb END,
            manifest_digest = CASE WHEN $2 IN ('signing', 'finished', 'done') THEN sha256(''::bytea) END,
            committed_lease_id = CASE WHEN $2 IN ('signing', 'finished', 'done') THEN 1 END,
            committed_at = CASE WHEN $2 IN ('signing', 'finished', 'done') THEN clock_timestamp() END,
            finished_at = CASE WHEN $2 IN ('signing', 'finished', 'done') THEN clock_timestamp() END
        WHERE id = $1";
    let mut tx = fixture.begin().await;
    for &(from, lease) in samples {
        for &to in BuildJobState::STATES.iter().filter(|&&to| to != from) {
            let mut probe = tx.begin().await.expect("isolate one transition probe");
            let result = sqlx::query(change_state)
                .bind(lease.job.id.get())
                .bind(to.as_str())
                .execute(&mut *probe)
                .await;
            probe.rollback().await.expect("restore probe source state");

            // The generic probe does not create a winning pesign handoff.
            if BuildJobState::allows(from, to) && (from, to) != (Signing, Scheduled) {
                let updated = result.unwrap_or_else(|error| panic!("{from:?} -> {to:?}: {error}"));
                assert_eq!(updated.rows_affected(), 1, "{from:?} -> {to:?}");
            } else {
                let error = result.expect_err("trigger accepted a transition outside the table");
                assert_eq!(
                    error
                        .as_database_error()
                        .and_then(|error| error.constraint()),
                    Some("build_jobs_transition"),
                    "{from:?} -> {to:?}: {error}"
                );
            }
        }
    }
    tx.rollback().await.expect("end trigger probes");
}

async fn assert_rejected_writes(
    fixture: &Fixture,
    trace: &mut Trace,
    state: BuildJobState,
    lease: JobLease,
) {
    let mut tx = fixture.begin().await;
    if state != Dispatched {
        let result = PgBuildJobs.mark_started(&mut tx, lease).await;
        if state == Building {
            assert_invalid(state, "mark_started", result);
        } else {
            assert_fenced(state, "mark_started", result);
        }
    }
    if !matches!(state, Dispatched | Building) {
        assert_fenced(
            state,
            "renew",
            PgBuildJobs.renew(&mut tx, lease, LIVE_LEASE).await,
        );
        assert_fenced(
            state,
            "hand_over",
            PgBuildJobs
                .hand_over(&mut tx, lease, "next", LIVE_LEASE)
                .await,
        );
        assert_fenced(state, "release", PgBuildJobs.release(&mut tx, lease).await);

        // The authentic token of a settled result remains valid for idempotent
        // retries. Probe fencing with a mismatched generation at the same attempt.
        let token = if matches!(state, Signing | Finished | Done | Failed) {
            JobLease {
                lease_id: LeaseId::new(i64::MAX.cast_unsigned()),
                ..lease
            }
        } else {
            lease
        };
        assert_fenced(
            state,
            "commit_result",
            PgBuildJobs
                .commit_result(&mut tx, token, &BuildOutcome::Succeeded, &[])
                .await,
        );
    }
    if state != Finished {
        assert_invalid(
            state,
            "mark_imported",
            PgBuildJobs.mark_imported(&mut tx, lease.job).await,
        );
        assert_invalid(
            state,
            "mark_failed(Import)",
            PgBuildJobs
                .mark_failed(&mut tx, lease.job, FailureStage::Import, "import failed")
                .await,
        );
    }
    if state != Scheduled {
        assert_invalid(
            state,
            "mark_failed(Scheduling)",
            PgBuildJobs
                .mark_failed(
                    &mut tx,
                    lease.job,
                    FailureStage::Scheduling(&fixture.epoch),
                    "scheduling failed",
                )
                .await,
        );
    }
    if matches!(state, Done | Cancelled | Failed) {
        assert_invalid(
            state,
            "cancel",
            PgBuildJobs
                .cancel(&mut tx, &fixture.epoch, lease.job, CancelMode::Discard)
                .await,
        );
    }
    // Commit so the recorder would retain any unintended writes from rejected calls.
    tx.commit().await.expect("commit rejected operations");
    trace.expect(&[]).await;
    assert_eq!(fixture.state(lease.job.id).await, state.as_str());
}

fn assert_fenced<T: std::fmt::Debug>(
    state: BuildJobState,
    operation: &str,
    result: Result<T, BuildError>,
) {
    assert!(
        matches!(result, Err(BuildError::Fenced)),
        "{operation} in {state:?}: {result:?}"
    );
}

fn assert_invalid(
    state: BuildJobState,
    operation: &str,
    result: Result<impl std::fmt::Debug, BuildError>,
) {
    assert!(
        matches!(result, Err(BuildError::InvalidTransition)),
        "{operation} in {state:?}: {result:?}"
    );
}

async fn exercise_batch_writes(
    fixture: &Fixture,
    trace: &mut Trace,
    samples: &[(BuildJobState, JobLease)],
) {
    let job = |state| {
        samples
            .iter()
            .find(|&&(from, _)| from == state)
            .expect("seeded state")
            .1
            .job
    };
    let scheduled = job(Scheduled);
    let finished = job(Finished);

    let mut tx = fixture.begin().await;
    assert_invalid(
        Finished,
        "update_dispatch_scores",
        PgBuildJobs
            .update_dispatch_scores(
                &mut tx,
                &fixture.epoch,
                &[(scheduled.id, 8.0), (finished.id, 9.0)],
            )
            .await,
    );
    tx.commit().await.expect("end rejected score batch");
    trace.expect(&[]).await;
    assert_eq!(
        dispatch_score(fixture, scheduled.id).await,
        0.0,
        "no partial score batch"
    );
    assert_eq!(
        dispatch_score(fixture, finished.id).await,
        0.0,
        "leave finished row unchanged"
    );

    let mut tx = fixture.begin().await;
    PgBuildJobs
        .update_dispatch_scores(&mut tx, &fixture.epoch, &[(scheduled.id, 8.0)])
        .await
        .expect("update a scheduled job's score");
    tx.commit().await.expect("commit score batch");
    trace.expect(&[]).await;
    assert_eq!(dispatch_score(fixture, scheduled.id).await, 8.0);

    assert_eq!(
        fixture
            .requeue_expired(10)
            .await
            .expect("skip fresh leases and unleased jobs"),
        0
    );
    trace.expect(&[]).await;

    let mut tx = fixture.begin().await;
    let imports = PgBuildJobs
        .claim_imports(&mut tx, fixture.shard, 10)
        .await
        .expect("claim finished builds");
    assert_eq!(
        imports.iter().map(|import| import.job).collect::<Vec<_>>(),
        [finished]
    );
    tx.commit().await.expect("release import claims");
    trace.expect(&[]).await;

    let selector = selector("batch");
    let claimed = fixture
        .queue
        .claim(&selector, 10, LIVE_LEASE, "worker")
        .await
        .expect("claim eligible jobs");
    assert_eq!(
        claimed.iter().map(|claim| claim.id).collect::<Vec<_>>(),
        [scheduled.id.get()]
    );
    trace.expect(&[edge(Scheduled, Dispatched)]).await;
    release(fixture, claimed[0].item.lease).await;
    trace.expect(&[edge(Dispatched, Scheduled)]).await;

    let mut visited = Vec::new();
    let claimed = fixture
        .queue
        .claim_matching(
            &selector,
            10,
            LIVE_LEASE,
            "worker",
            &mut MatchCursor::default(),
            |candidate| {
                visited.push(candidate.id);
                true
            },
        )
        .await
        .expect("claim eligible matching jobs");
    assert_eq!(visited, [scheduled.id]);
    assert_eq!(
        claimed.iter().map(|claim| claim.id).collect::<Vec<_>>(),
        [scheduled.id.get()]
    );
    trace.expect(&[edge(Scheduled, Dispatched)]).await;
    release(fixture, claimed[0].item.lease).await;
    trace.expect(&[edge(Dispatched, Scheduled)]).await;

    let mut tx = fixture.begin().await;
    let cutoff = sqlx::query_scalar("SELECT clock_timestamp() + interval '1 minute'")
        .fetch_one(&mut *tx)
        .await
        .expect("choose purge cutoff using the database clock");
    assert_eq!(
        PgBuildJobs
            .purge_terminal(&mut tx, cutoff)
            .await
            .expect("purge terminal rows"),
        3
    );
    tx.commit().await.expect("commit terminal cleanup");
    trace.expect(&[]).await;
    let pool = fixture.test.db().pool();
    let survivors: Vec<i64> = sqlx::query_scalar("SELECT id FROM build_jobs ORDER BY id")
        .fetch_all(pool)
        .await
        .expect("read surviving jobs");
    let expected: Vec<_> = samples
        .iter()
        .filter(|&&(state, _)| !matches!(state, Done | Cancelled | Failed))
        .map(|&(_, lease)| lease.job.id.get())
        .collect();
    assert_eq!(survivors, expected);
}

async fn dispatch_score(fixture: &Fixture, id: JobId) -> f64 {
    sqlx::query_scalar("SELECT dispatch_score FROM build_jobs WHERE id = $1")
        .bind(id.get())
        .fetch_one(fixture.test.db().pool())
        .await
        .expect("read dispatch score")
}
