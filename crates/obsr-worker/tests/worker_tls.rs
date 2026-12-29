//! Black-box worker lifecycle scenarios against loopback TLS peers.

#![cfg(target_os = "linux")]

mod support;

use std::fs;
use std::os::unix::process::ExitStatusExt as _;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::http::Method;
use obsr_model::xml::{self, BuildInfo};
use obsr_proto::RESOURCE_PROTOCOL_REVISION;
use obsr_proto::worker::v1::session_request::Message as FromWorker;
use obsr_proto::worker::v1::session_response::Message as ToWorker;
use obsr_proto::worker::v1::{
    AssignJob, CancelMode, CommitResultStatus, Drain, ExecutionClass, JobFinished, JobOutcome,
    Ready, RejectJob, RejectReason, ResourceGrant, ResourceVector, ResumeJob, SlotState, Sysrq,
    UpgradeRequired,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::oneshot;
use tokio::time::interval;
use tonic::Status;

use support::replay::{self, Scenario};
use support::{
    BINARY, BINARY_MD5, Build, CertificateReply, CommitReply, LOG_END, LOG_START, PatchFault,
    ProjectInputReply, ProjectServices, Published, RECIPE, RECIPE_NAME, ResolveReply, Session,
    Worker, assign, assign_sources, cancel, project_public_key_armor, renew, revision, within,
};

const LEASE: u64 = 11;
const RENEWED: u64 = LEASE + 1;
const SPEC_SUCCESS: &[&str] = &["_buildenv", "_statistics", "demo.rpm", "logfile", "meta"];
const CERTIFICATE: &[u8] = include_bytes!("fixtures/project-certificate.pem");
const CERTIFICATE_RECIPE: &[(&str, &[u8])] = &[(
    RECIPE_NAME,
    b"Name: demo\n \t#\tneedssslcertforbuild \r\nObs: needssslcertforbuild\n",
)];
const PUBLIC_KEY_RECIPE: &[(&str, &[u8])] =
    &[(RECIPE_NAME, b"Name: demo\n# needspubkeyforbuild\n")];
const PUBLIC_KEY_SERVICE: ProjectServices = ProjectServices {
    certificate: false,
    public_key: true,
};
const PUBLIC_KEY_DETAIL: &str = "private-fixture-project-public-key-detail";

fn public_key_assignment(job: u64) -> AssignJob {
    assign_sources(job, LEASE, PUBLIC_KEY_RECIPE)
}

const PESIGN_CAPABILITY: &str = "pesign-followup-v1";
const PESIGN_SOURCES: &[(&str, &[u8])] = &[
    (
        "pesign-repackage.spec",
        b"Name: pesign-repackage\ncat >cert.crt <<EOF\nEOF\n",
    ),
    ("demo.rpm", b"first attempt RPM"),
    ("demo.cpio.rsasign", b"request archive"),
    ("demo.cpio.rsasign.sig", b"signed archive"),
];

fn pesign_assignment(job: u64, sources: &[(&str, &[u8])]) -> AssignJob {
    let mut assign = assign_sources(job, LEASE, sources);
    let xml = String::from_utf8(assign.buildinfo).expect("fixture buildinfo is UTF-8");
    assign.buildinfo = xml
        .replace(
            "</buildinfo>",
            "<followupfile>pesign-repackage.spec</followupfile>\
             <followupsteps>1</followupsteps></buildinfo>",
        )
        .into_bytes();
    assign
}

#[tokio::test]
async fn hello_advertises_worker_build_metadata() {
    mod component {
        include!(concat!(env!("OUT_DIR"), "/component.rs"));
    }

    let mut worker = Worker::start(1, 120).await;
    let session = worker.connect().await;
    assert_eq!(session.hello.worker_version, component::VERSION);
    assert_eq!(session.hello.git_commit, component::GIT_COMMIT);
    let crates: Vec<_> = session
        .hello
        .crates
        .iter()
        .map(|entry| (entry.name.as_str(), entry.version.as_str()))
        .collect();
    assert_eq!(crates, component::CRATES);
}

async fn ready(worker: &mut Worker, slots: u32) -> Session {
    let mut session = worker.connect().await;
    assert_eq!(session.hello.worker_id, "integration-worker");
    assert_eq!(session.hello.pool, "integration");
    assert_eq!(session.hello.slots, slots);
    assert!(
        session.hello.resume.is_empty(),
        "unexpected outstanding job"
    );
    session.welcome().await;
    assert_eq!(
        session.ready().await,
        Ready {
            free_slots: slots,
            free: None
        }
    );
    session
}

async fn begin(worker: &Worker, session: &mut Session, job: u64) -> Build {
    session.send(ToWorker::AssignJob(assign(job, LEASE))).await;
    let started = session.started(job).await;
    assert_eq!(started.attempt, 1);
    worker.wait_build(started.slot).await
}

fn outcome(finished: &JobFinished, expected: JobOutcome, committed: bool) {
    assert_eq!(finished.attempt, 1, "{finished:?}");
    assert_eq!(finished.outcome(), expected, "{finished:?}");
    assert_eq!(finished.committed, committed, "{finished:?}");
}

const TERMINAL_PUBLICATION: &str = "job result not committed";
const RECLASSIFIED_PUBLICATION: &str = "job result fencing reclassified by cancellation";
const SUPERSEDED_PUBLICATION: &str = "retrying job result after superseded RPC";
const INPUT_PREPARATION_FAILURE: &str = "input preparation failed";

fn worker_events(worker: &Worker, message: &str) -> Vec<Value> {
    // The child writes JSON logs to non-terminal stderr.
    worker
        .stderr()
        .lines()
        .filter(|line| line.contains(message))
        .map(|line| {
            let event: Value = serde_json::from_str(line).expect("structured worker log");
            assert_eq!(event["fields"]["message"], message);
            event
        })
        .collect()
}

fn job_event(worker: &Worker, message: &str, job: u64, level: &str) -> Value {
    let mut events = worker_events(worker, message)
        .into_iter()
        .filter(|event| event["fields"]["job_id"] == job);
    let mut event = events
        .next()
        .unwrap_or_else(|| panic!("missing {message:?} for job {job}"));
    assert!(
        events.next().is_none(),
        "duplicate {message:?} for job {job}"
    );
    assert_eq!(event["level"], level, "{event}");
    event["fields"].take()
}

fn assert_terminal_warning(
    worker: &Worker,
    job: u64,
    lease: Option<u64>,
    phase: &str,
    reason: &str,
    outcome: JobOutcome,
    mismatched_count: Option<usize>,
) {
    let mut expected = json!({
        "message": TERMINAL_PUBLICATION,
        "job_id": job,
        "attempt": 1,
        "lease_id": lease.map_or_else(|| json!("none"), |id| json!(id)),
        "phase": phase,
        "reason": reason,
        "outcome": outcome.as_str_name(),
        "committed": false,
    });
    if let Some(count) = mismatched_count {
        expected["mismatched_count"] = json!(count);
    }
    assert_eq!(
        job_event(worker, TERMINAL_PUBLICATION, job, "WARN"),
        expected
    );
}

#[tokio::test]
async fn project_certificate_is_requested_only_for_matching_recipes() {
    for service in [false, true] {
        let mut worker = Worker::with_certificate(&[(RECIPE_NAME, RECIPE)], service).await;
        let mut session = ready(&mut worker, 1).await;
        begin(&worker, &mut session, 1).await.finish();
        outcome(&session.finished(1).await, JobOutcome::Succeeded, true);
        assert!(worker.gateway.certificate_requests().is_empty());
    }

    let mut worker = Worker::with_certificate(CERTIFICATE_RECIPE, true).await;
    worker.expect_build_certificate(CERTIFICATE);
    worker.gateway.project_certificate(CERTIFICATE.to_vec());
    let mut session = ready(&mut worker, 1).await;
    let assignment = assign_sources(1, LEASE, CERTIFICATE_RECIPE);
    let dispatched = xml::from_str(std::str::from_utf8(&assignment.buildinfo).unwrap()).unwrap();
    session.send(ToWorker::AssignJob(assignment)).await;
    let started = session.started(1).await;
    worker.wait_build(started.slot).await.finish();
    outcome(&session.finished(1).await, JobOutcome::Succeeded, true);
    assert_eq!(
        worker.gateway.certificate_requests(),
        [(1, 1, session.access_generation, LEASE)]
    );
    worker.gateway.check_publication(1, 1, |calls| {
        let (document, _) = replay::uploaded_xml(&worker, calls[0], "_buildenv");
        buildenv(&document, &dispatched);
        manifest(calls[0], JobOutcome::Succeeded, SPEC_SUCCESS);
    });
}

async fn check_certificate_failure(worker: &Worker, session: &mut Session, job: u64, reason: &str) {
    session.started(job).await;
    outcome(&session.finished(job).await, JobOutcome::Failed, true);
    let bytes = worker.storage.staged(job, "logfile");
    let log = std::str::from_utf8(&bytes).expect("UTF-8 failure log");
    assert!(log.contains(reason), "{log}");
    assert!(
        !log.contains("private-fixture-detail") && !log.contains(LOG_START),
        "{log}"
    );
    assert!(!worker.output().contains("private-fixture-detail"));
}

#[tokio::test]
async fn project_certificate_errors_fail_closed_without_remote_details() {
    let mut old_worker = Worker::with_certificate(CERTIFICATE_RECIPE, false).await;
    let mut old_session = ready(&mut old_worker, 1).await;
    old_session
        .send(ToWorker::AssignJob(assign_sources(
            1,
            LEASE,
            CERTIFICATE_RECIPE,
        )))
        .await;
    check_certificate_failure(
        &old_worker,
        &mut old_session,
        1,
        "dispatcher does not support project certificates",
    )
    .await;

    let mut worker = Worker::with_certificate(CERTIFICATE_RECIPE, true).await;
    let mut session = ready(&mut worker, 1).await;
    worker.gateway.script_certificate([
        CertificateReply::Immediate(Err(Status::not_found("private-fixture-detail"))),
        CertificateReply::Immediate(Err(Status::internal("private-fixture-detail"))),
        CertificateReply::Immediate(Ok([CERTIFICATE, b"private-fixture-detail"].concat())),
        CertificateReply::Immediate(Ok(vec![
            b'x';
            obsr_proto::MAX_PROJECT_CERTIFICATE_PEM_BYTES + 1
        ])),
    ]);
    for (job, reason) in [
        (1, "effective project signing key or certificate is missing"),
        (
            2,
            "effective project signing key has expired or its certificate is invalid",
        ),
        (3, "certificate"),
        (4, "project certificate response exceeds its size limit"),
    ] {
        session
            .send(ToWorker::AssignJob(assign_sources(
                job,
                LEASE,
                CERTIFICATE_RECIPE,
            )))
            .await;
        check_certificate_failure(&worker, &mut session, job, reason).await;
    }

    const CONFLICT: &[(&str, &[u8])] = &[
        CERTIFICATE_RECIPE[0],
        ("_projectcert.crt", b"tracked source file"),
    ];
    let mut worker = Worker::with_certificate(CONFLICT, true).await;
    let mut session = ready(&mut worker, 1).await;
    session
        .send(ToWorker::AssignJob(assign_sources(1, LEASE, CONFLICT)))
        .await;
    check_certificate_failure(
        &worker,
        &mut session,
        1,
        "source file collides with _projectcert.crt",
    )
    .await;
    assert!(worker.gateway.certificate_requests().is_empty());
}

#[tokio::test]
async fn project_certificate_rpc_uses_the_current_lease_and_stops_on_fencing_or_cancellation() {
    let mut worker = Worker::with_certificate(CERTIFICATE_RECIPE, true).await;
    worker.expect_build_certificate(CERTIFICATE);
    let mut session = ready(&mut worker, 1).await;
    let (entered, pending) = oneshot::channel();
    let (reply, held) = oneshot::channel();
    worker.gateway.script_certificate([CertificateReply::Held {
        entered,
        reply: held,
    }]);
    worker.gateway.project_certificate(CERTIFICATE.to_vec());
    session
        .send(ToWorker::AssignJob(assign_sources(
            1,
            LEASE,
            CERTIFICATE_RECIPE,
        )))
        .await;
    let started = session.started(1).await;
    within("certificate RPC on original lease", pending)
        .await
        .unwrap();
    session
        .send(ToWorker::LeaseRenewed(renew(1, RENEWED)))
        .await;
    session.barrier().await;
    reply.send(Ok(b"stale response".to_vec())).unwrap();
    worker.wait_build(started.slot).await.finish();
    outcome(&session.finished(1).await, JobOutcome::Succeeded, true);
    assert_eq!(
        worker.gateway.certificate_requests(),
        [
            (1, 1, session.access_generation, LEASE),
            (1, 1, session.access_generation, RENEWED),
        ]
    );

    worker
        .gateway
        .script_certificate([CertificateReply::Immediate(Err(
            Status::failed_precondition("lease superseded"),
        ))]);
    session
        .send(ToWorker::AssignJob(assign_sources(
            2,
            LEASE,
            CERTIFICATE_RECIPE,
        )))
        .await;
    session.started(2).await;
    outcome(&session.finished(2).await, JobOutcome::Failed, false);
    worker.gateway.check_publication(2, 0, |_| {});

    let (entered, pending) = oneshot::channel();
    let (reply, held) = oneshot::channel();
    worker.gateway.script_certificate([CertificateReply::Held {
        entered,
        reply: held,
    }]);
    session
        .send(ToWorker::AssignJob(assign_sources(
            3,
            LEASE,
            CERTIFICATE_RECIPE,
        )))
        .await;
    session.started(3).await;
    within("certificate RPC before cancellation", pending)
        .await
        .unwrap();
    session
        .send(ToWorker::CancelJob(cancel(3, CancelMode::Discard)))
        .await;
    assert!(!session.finished(3).await.committed);
    // Completion must not wait for the blocked RPC, launch a build, or publish.
    let _ = reply.send(Ok(CERTIFICATE.to_vec()));
    worker.gateway.check_publication(3, 0, |_| {});
    assert!(!String::from_utf8_lossy(&worker.gateway.live_log(3)).contains(LOG_START));
}

#[tokio::test]
async fn project_public_key_is_not_requested_without_a_standalone_directive() {
    const SOURCES: &[(&str, &[u8])] = &[(
        RECIPE_NAME,
        b"Name: demo\n# needspubkeyforbuild extra\nObs: needspubkeyforbuild\n",
    )];
    for services in [ProjectServices::default(), PUBLIC_KEY_SERVICE] {
        let mut worker = Worker::with_project_inputs(SOURCES, services).await;
        let mut session = ready(&mut worker, 1).await;
        session
            .send(ToWorker::AssignJob(assign_sources(1, LEASE, SOURCES)))
            .await;
        let started = session.started(1).await;
        worker.wait_build(started.slot).await.finish();
        outcome(&session.finished(1).await, JobOutcome::Succeeded, true);
        assert!(worker.gateway.public_key_requests().is_empty());
        worker.gateway.check_publication(1, 1, |calls| {
            manifest(calls[0], JobOutcome::Succeeded, SPEC_SUCCESS);
        });
    }
}

#[tokio::test]
async fn duplicate_project_public_key_directives_fetch_once_and_keep_both_inputs_byte_exact() {
    const SOURCES: &[(&str, &[u8])] = &[(
        RECIPE_NAME,
        b"Name: demo\n \t#\tneedspubkeyforbuild \r\n# needssslcertforbuild\n# needspubkeyforbuild\n",
    )];
    let mut worker = Worker::with_project_inputs(
        SOURCES,
        ProjectServices {
            certificate: true,
            public_key: true,
        },
    )
    .await;
    let armor = project_public_key_armor();
    worker.expect_build_public_key(armor);
    worker.expect_build_certificate(CERTIFICATE);
    worker.gateway.project_public_key(armor.to_vec());
    worker.gateway.project_certificate(CERTIFICATE.to_vec());
    let mut session = ready(&mut worker, 1).await;
    let assignment = assign_sources(1, LEASE, SOURCES);
    let dispatched = xml::from_str(std::str::from_utf8(&assignment.buildinfo).unwrap()).unwrap();
    session.send(ToWorker::AssignJob(assignment)).await;
    let started = session.started(1).await;
    worker.wait_build(started.slot).await.finish();
    outcome(&session.finished(1).await, JobOutcome::Succeeded, true);
    let expected = [(1, 1, session.access_generation, LEASE)];
    assert_eq!(worker.gateway.public_key_requests(), expected);
    assert_eq!(worker.gateway.certificate_requests(), expected);
    worker.gateway.check_publication(1, 1, |calls| {
        let (document, _) = replay::uploaded_xml(&worker, calls[0], "_buildenv");
        buildenv(&document, &dispatched);
        manifest(calls[0], JobOutcome::Succeeded, SPEC_SUCCESS);
    });
    let log = worker.storage.staged(1, "logfile");
    assert_input_details_hidden(
        &worker,
        1,
        "-----BEGIN PGP PUBLIC KEY BLOCK-----",
        Some(&log),
    );
}

async fn check_public_key_failure(worker: &Worker, session: &mut Session, job: u64, reason: &str) {
    session.started(job).await;
    outcome(&session.finished(job).await, JobOutcome::Failed, true);
    worker.gateway.check_publication(job, 1, |calls| {
        manifest(calls[0], JobOutcome::Failed, &["logfile", "meta"]);
    });
    let bytes = worker.storage.staged(job, "logfile");
    let log = std::str::from_utf8(&bytes).expect("UTF-8 failure log");
    assert!(
        log.contains(reason),
        "missing fixed project public key diagnostic: {reason}"
    );
    assert!(
        !log.contains(LOG_START),
        "build ran without a valid public key"
    );
    assert_input_details_hidden(worker, job, PUBLIC_KEY_DETAIL, Some(&bytes));
}

#[tokio::test]
async fn project_public_key_errors_fail_closed_without_remote_details() {
    {
        let mut worker =
            Worker::with_project_inputs(PUBLIC_KEY_RECIPE, ProjectServices::default()).await;
        let mut session = ready(&mut worker, 1).await;
        session
            .send(ToWorker::AssignJob(public_key_assignment(1)))
            .await;
        check_public_key_failure(
            &worker,
            &mut session,
            1,
            "dispatcher does not support project public keys",
        )
        .await;
    }

    let mut worker = Worker::with_project_inputs(PUBLIC_KEY_RECIPE, PUBLIC_KEY_SERVICE).await;
    let mut session = ready(&mut worker, 1).await;
    let mut oversized = PUBLIC_KEY_DETAIL.as_bytes().to_vec();
    oversized.resize(obsr_proto::MAX_PROJECT_PUBLIC_KEY_ARMORED_BYTES + 1, b'X');
    for (job, reply, reason) in [
        (
            1,
            Err(Status::not_found(PUBLIC_KEY_DETAIL)),
            "effective project signing key is missing",
        ),
        (
            2,
            Err(Status::internal(PUBLIC_KEY_DETAIL)),
            "effective project signing key is expired or invalid",
        ),
        (
            3,
            Ok([project_public_key_armor(), PUBLIC_KEY_DETAIL.as_bytes()].concat()),
            "invalid project OpenPGP public key",
        ),
        (
            4,
            Ok(oversized),
            "project public key response exceeds its size limit",
        ),
        (5, Ok(Vec::new()), "invalid project OpenPGP public key"),
    ] {
        worker
            .gateway
            .script_public_key([ProjectInputReply::Immediate(reply)]);
        session
            .send(ToWorker::AssignJob(public_key_assignment(job)))
            .await;
        check_public_key_failure(&worker, &mut session, job, reason).await;
    }
    assert_eq!(
        worker.gateway.public_key_requests(),
        [1, 2, 3, 4, 5].map(|job| (job, 1, session.access_generation, LEASE))
    );
}

#[tokio::test]
async fn project_public_key_rejects_raw_and_service_qualified_source_collisions_before_rpc() {
    const COLLISIONS: &[&[(&str, &[u8])]] = &[
        &[PUBLIC_KEY_RECIPE[0], ("_pubkey", b"tracked source file")],
        &[
            PUBLIC_KEY_RECIPE[0],
            ("_service:replay:_pubkey", b"tracked service source file"),
        ],
    ];
    for &sources in COLLISIONS {
        let mut worker = Worker::with_project_inputs(sources, PUBLIC_KEY_SERVICE).await;
        let mut session = ready(&mut worker, 1).await;
        session
            .send(ToWorker::AssignJob(assign_sources(1, LEASE, sources)))
            .await;
        check_public_key_failure(
            &worker,
            &mut session,
            1,
            "source file collides with _pubkey",
        )
        .await;
        assert!(worker.gateway.public_key_requests().is_empty());
    }
}

#[tokio::test]
async fn project_public_key_rpc_uses_the_current_lease_and_stops_on_fencing_or_cancellation() {
    let mut worker = Worker::with_project_inputs(PUBLIC_KEY_RECIPE, PUBLIC_KEY_SERVICE).await;
    let mut session = ready(&mut worker, 1).await;
    let armor = project_public_key_armor();
    worker.expect_build_public_key(armor);
    let (entered, pending) = oneshot::channel();
    let (reply, held) = oneshot::channel();
    worker.gateway.script_public_key([
        ProjectInputReply::Held {
            entered,
            reply: held,
        },
        ProjectInputReply::Immediate(Ok(armor.to_vec())),
        ProjectInputReply::Immediate(Err(Status::failed_precondition(PUBLIC_KEY_DETAIL))),
    ]);
    session
        .send(ToWorker::AssignJob(public_key_assignment(1)))
        .await;
    let started = session.started(1).await;
    within("project public key RPC on the original lease", pending)
        .await
        .expect("held public key RPC arrived");
    session
        .send(ToWorker::LeaseRenewed(renew(1, RENEWED)))
        .await;
    session.barrier().await;
    // A stale successful RPC must not be parsed, whether it is dropped or received.
    let _ = reply.send(Ok(PUBLIC_KEY_DETAIL.as_bytes().to_vec()));
    worker.wait_build(started.slot).await.finish();
    outcome(&session.finished(1).await, JobOutcome::Succeeded, true);
    worker.gateway.check_publication(1, 1, |calls| {
        assert_eq!(calls[0].request.lease_id, RENEWED);
        manifest(calls[0], JobOutcome::Succeeded, SPEC_SUCCESS);
    });
    let log = worker.storage.staged(1, "logfile");
    assert_input_details_hidden(&worker, 1, PUBLIC_KEY_DETAIL, Some(&log));

    session
        .send(ToWorker::AssignJob(public_key_assignment(2)))
        .await;
    session.started(2).await;
    outcome(&session.finished(2).await, JobOutcome::Failed, false);
    let event = input_warning(&worker, 2, "project_public_key", "fenced");
    assert_eq!(event["reason"], "project public key request fenced");
    assert_eq!(event["grpc_code"], "FailedPrecondition");

    let (entered, pending) = oneshot::channel();
    let (reply, held) = oneshot::channel();
    worker.gateway.script_public_key([ProjectInputReply::Held {
        entered,
        reply: held,
    }]);
    session
        .send(ToWorker::AssignJob(public_key_assignment(3)))
        .await;
    session.started(3).await;
    within("project public key RPC before cancellation", pending)
        .await
        .expect("held public key RPC arrived");
    session
        .send(ToWorker::CancelJob(cancel(3, CancelMode::Discard)))
        .await;
    // Do not release the RPC until completion, even if the transport drops it.
    outcome(&session.finished(3).await, JobOutcome::Failed, false);
    let _ = reply.send(Ok(armor.to_vec()));

    for job in [2, 3] {
        assert!(worker.storage.staged_names(job).is_empty());
        worker.gateway.check_publication(job, 0, |_| {});
        assert!(!String::from_utf8_lossy(&worker.gateway.live_log(job)).contains(LOG_START));
        assert_input_details_hidden(&worker, job, PUBLIC_KEY_DETAIL, None);
    }
    assert_eq!(worker.gateway.begin_count(), 1);
    assert_eq!(
        worker.gateway.public_key_requests(),
        [
            (1, 1, session.access_generation, LEASE),
            (1, 1, session.access_generation, RENEWED),
            (2, 1, session.access_generation, LEASE),
            (3, 1, session.access_generation, LEASE),
        ]
    );
}

#[tokio::test]
async fn pesign_is_rejected_by_a_legacy_session_before_download() {
    let mut worker = Worker::with_certificate(PESIGN_SOURCES, true).await;
    let mut session = ready(&mut worker, 1).await;
    session
        .send(ToWorker::AssignJob(pesign_assignment(1, PESIGN_SOURCES)))
        .await;
    session.started(1).await;
    outcome(&session.finished(1).await, JobOutcome::Failed, true);
    assert_eq!(worker.storage.source_fetches(), 0);
    assert!(worker.gateway.certificate_requests().is_empty());
    worker.gateway.check_publication(1, 1, |calls| {
        manifest(calls[0], JobOutcome::Failed, &["logfile", "meta"]);
    });
}

async fn wait_pesign_build(worker: &Worker, session: &mut Session, job: u64) -> Build {
    let slot = session.started(job).await.slot;
    tokio::select! {
        build = worker.wait_build(slot) => build,
        finished = session.finished(job) => panic!(
            "pesign job finished before launching: {finished:?}\n{}\n{}",
            worker.output(),
            String::from_utf8_lossy(&worker.gateway.live_log(job)),
        ),
    }
}

#[tokio::test]
#[ignore = "requires an accessible KVM device and legacy KVM host prerequisites"]
async fn pesign_uses_the_lease_certificate_and_never_commits_after_fencing() {
    let mut worker = Worker::with_certificate(PESIGN_SOURCES, true).await;
    worker.expect_build_certificate(CERTIFICATE);
    worker.gateway.project_certificate(CERTIFICATE.to_vec());
    let mut session = worker.connect().await;
    assert!(
        session
            .hello
            .capabilities
            .iter()
            .any(|cap| cap == PESIGN_CAPABILITY)
    );
    session.welcome_revision(RESOURCE_PROTOCOL_REVISION).await;
    session.ready().await;

    session
        .send(ToWorker::AssignJob(pesign_assignment(1, PESIGN_SOURCES)))
        .await;
    wait_pesign_build(&worker, &mut session, 1).await.finish();
    outcome(&session.finished(1).await, JobOutcome::Succeeded, true);
    worker.gateway.check_publication(1, 1, |calls| {
        manifest(calls[0], JobOutcome::Succeeded, SPEC_SUCCESS);
    });
    assert_eq!(
        worker.gateway.certificate_requests(),
        [(1, 1, session.access_generation, LEASE)]
    );
    session.ready().await;

    let (entered, pending) = oneshot::channel();
    let (_reply, held) = oneshot::channel();
    worker.gateway.script_certificate([CertificateReply::Held {
        entered,
        reply: held,
    }]);
    session
        .send(ToWorker::AssignJob(pesign_assignment(2, PESIGN_SOURCES)))
        .await;
    session.started(2).await;
    within("follow-up certificate RPC", pending).await.unwrap();
    session
        .send(ToWorker::CancelJob(cancel(2, CancelMode::Discard)))
        .await;
    outcome(&session.finished(2).await, JobOutcome::Failed, false);
    worker.gateway.check_publication(2, 0, |_| {});
    assert!(!String::from_utf8_lossy(&worker.gateway.live_log(2)).contains(LOG_START));
    session.ready().await;

    worker.gateway.project_certificate(CERTIFICATE.to_vec());
    session
        .send(ToWorker::AssignJob(pesign_assignment(3, PESIGN_SOURCES)))
        .await;
    let build = wait_pesign_build(&worker, &mut session, 3).await;
    session.cut().await;
    let mut session = worker.connect().await;
    session.welcome().await;
    assert_eq!(session.ready().await.free_slots, 0);
    session
        .send(ToWorker::LeaseRenewed(renew(3, RENEWED)))
        .await;
    build.finish();
    assert!(!session.finished(3).await.committed);
    worker.gateway.check_publication(3, 0, |_| {});
}

fn manifest(commit: &Published, expected_outcome: JobOutcome, names: &[&str]) {
    assert_eq!(commit.request.attempt, 1);
    assert_eq!(commit.request.outcome(), expected_outcome);
    let mut actual: Vec<_> = commit
        .request
        .files
        .iter()
        .map(|file| file.name.as_str())
        .collect();
    actual.sort_unstable();
    assert_eq!(actual, names, "job {} publication", commit.request.job_id);
}

fn buildenv(document: &str, dispatched: &BuildInfo) -> BuildInfo {
    let published: BuildInfo = xml::from_str_strict(document).expect("decode uploaded _buildenv");
    assert_eq!(published.project, dispatched.project);
    assert_eq!(published.repository, dispatched.repository);
    assert_eq!(published.package, dispatched.package);
    assert_eq!(published.arch, dispatched.arch);
    assert_eq!(published.srcmd5, dispatched.srcmd5);
    assert_eq!(published.verifymd5, dispatched.verifymd5);
    assert_eq!(published.release, dispatched.release);
    assert_eq!(
        published.config, dispatched.config,
        "effective build config"
    );
    assert!(
        !document.contains("https://") && !document.contains("obsrcap.fixture-"),
        "build environment exposed a dispatch or download credential"
    );
    published
}

#[derive(Deserialize)]
struct BuildStatistics {
    disk: Option<Resource>,
    memory: Option<Resource>,
    times: StatisticsTimes,
    info: StatisticsInfo,
}

#[derive(Deserialize)]
struct Resource {
    usage: ResourceUsage,
}

#[derive(Deserialize)]
struct ResourceUsage {
    size: Measurement,
    io_requests: Option<u64>,
    io_sectors: Option<u64>,
}

#[derive(Deserialize)]
struct StatisticsTimes {
    total: Phase,
    preinstall: Option<Phase>,
    main: Option<Phase>,
}

#[derive(Deserialize)]
struct Phase {
    time: Measurement,
}

#[derive(Deserialize)]
struct Measurement {
    #[serde(rename = "@unit")]
    unit: String,
    #[serde(rename = "$text")]
    value: u64,
}

#[derive(Deserialize)]
struct StatisticsInfo {
    hostarch: String,
    starttime: u64,
    endtime: u64,
    jobid: u64,
    workerid: String,
    file: String,
    buildtype: String,
}

fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("fixture clock is after the Unix epoch")
        .as_secs()
}

struct BuildObservation {
    unix: u64,
    monotonic: Instant,
}

impl BuildObservation {
    fn start() -> Self {
        Self {
            unix: unix_seconds(),
            monotonic: Instant::now(),
        }
    }

    fn statistics(&self, document: &str, job: u64) -> BuildStatistics {
        assert!(
            document.contains("<buildstatistics>"),
            "missing OBS buildstatistics root"
        );
        let stats: BuildStatistics = xml::from_str(document).expect("decode uploaded _statistics");
        let info = &stats.info;
        assert_eq!(info.hostarch, "x86_64");
        assert_eq!(info.workerid, "integration-worker");
        assert_eq!(info.jobid, job);
        assert!(
            (self.unix..=info.endtime).contains(&info.starttime) && info.endtime <= unix_seconds(),
            "unexpected job {job} timestamps: {}–{}",
            info.starttime,
            info.endtime,
        );
        assert_eq!(stats.times.total.time.unit, "s");
        assert!(
            stats.times.total.time.value <= self.monotonic.elapsed().as_secs(),
            "job {job} reported more elapsed seconds than the whole assignment took"
        );
        stats
    }
}

#[tokio::test]
#[ignore = "requires pinned obs-build and locked root packages in a disposable x86_64 worker image container with nested Podman"]
async fn real_obs_build_debian_dsc() {
    real_obs_build(Scenario::Dsc).await;
}

#[tokio::test]
#[ignore = "requires pinned obs-build and locked root packages in a disposable x86_64 worker image container with nested Podman"]
async fn real_obs_build_debian_control() {
    real_obs_build(Scenario::Control).await;
}

#[tokio::test]
#[ignore = "requires pinned obs-build and locked root packages in a disposable x86_64 worker image container with nested Podman"]
async fn real_obs_build_arch_split() {
    real_obs_build(Scenario::Arch).await;
}

#[tokio::test]
#[ignore = "requires pinned obs-build and locked root packages in a disposable x86_64 worker image container with nested Podman"]
async fn real_obs_build_alpine_split() {
    real_obs_build(Scenario::Apk).await;
}

fn check_alpine_log(channel: &str, bytes: &[u8]) {
    assert!(!bytes.is_empty(), "Alpine {channel} build log is empty");
    for marker in [
        "fixture-access-",
        "obsrcap.fixture-",
        "initial-test-secret",
        "PRIVATE KEY-----",
        "https://127.0.0.1:",
        "not-for-builds",
    ] {
        assert!(
            !bytes
                .windows(marker.len())
                .any(|window| window == marker.as_bytes()),
            "Alpine {channel} build log contains a sensitive marker ({} bytes)",
            bytes.len()
        );
    }
}

#[test]
fn alpine_replay_log_checks_report_only_the_channel_and_length() {
    fn rejected(channel: &str, log: &[u8], expected: &str) {
        let panic = std::panic::catch_unwind(|| check_alpine_log(channel, log))
            .expect_err("Alpine log check accepted an invalid fixture");
        let message = panic
            .downcast_ref::<String>()
            .expect("Alpine log check should report a diagnostic");
        assert!(
            message == expected,
            "Alpine log diagnostic was not redacted"
        );
    }

    rejected("live", b"", "Alpine live build log is empty");
    for channel in ["live", "staged"] {
        check_alpine_log(channel, b"checking local source\n");
        for fixture in [
            b"fixture-access-REDACTION_SENTINEL".as_slice(),
            b"obsrcap.fixture-REDACTION_SENTINEL",
            b"initial-test-secret REDACTION_SENTINEL",
            b"PRIVATE KEY-----\nREDACTION_SENTINEL",
            b"https://127.0.0.1:4321/REDACTION_SENTINEL",
            b"not-for-builds REDACTION_SENTINEL",
        ] {
            rejected(
                channel,
                fixture,
                &format!(
                    "Alpine {channel} build log contains a sensitive marker ({} bytes)",
                    fixture.len()
                ),
            );
        }
    }

    let chunks = [
        b"line\nPRIVATE ".as_slice(),
        b"KEY-----\nREDACTION_SENTINEL",
    ];
    let received = chunks.concat();
    rejected(
        "live",
        &received,
        &format!(
            "Alpine live build log contains a sensitive marker ({} bytes)",
            received.len()
        ),
    );
}

async fn real_obs_build(scenario: Scenario) {
    let job = 1;
    let (mut worker, mut job_assignment) = scenario.launch(job, LEASE).await;
    let mut session = worker.connect().await;
    assert_eq!(session.hello.execution_class(), ExecutionClass::Container);
    session.welcome_revision(RESOURCE_PROTOCOL_REVISION).await;
    let available = session.ready().await;
    assert_eq!(available.free_slots, 1);
    let free = available
        .free
        .expect("ready capacity from delegated Podman");
    assert!(free.memory_bytes >= 1536 * 1024 * 1024);
    job_assignment.grant = Some(ResourceGrant {
        charged: Some(ResourceVector {
            cpu_millis: 1000,
            memory_bytes: 1536 * 1024 * 1024,
            disk_bytes: 2048 * 1024 * 1024,
        }),
        jobs: 2,
        cpu_limit_millis: 2000,
    });
    let dispatched: BuildInfo = xml::from_str(
        str::from_utf8(&job_assignment.buildinfo).expect("replay buildinfo is UTF-8"),
    )
    .expect("decode dispatched replay buildinfo");
    let observation = BuildObservation::start();
    session.send(ToWorker::AssignJob(job_assignment)).await;
    assert_eq!(session.started(job).await.attempt, 1);
    let finished = session.finished_within(job, replay::DEADLINE).await;
    let alpine = matches!(scenario, Scenario::Apk);
    let succeeded = finished.outcome() == JobOutcome::Succeeded && finished.committed;
    if alpine {
        assert!(
            succeeded,
            "Alpine build did not succeed and commit: outcome={:?}, committed={}",
            finished.outcome(),
            finished.committed
        );
        // Read before check_publication takes the journal lock. The live log
        // is best-effort and need not match the staged log.
        check_alpine_log("live", &worker.gateway.live_log(job));
    } else {
        assert!(
            succeeded,
            "{finished:?}\n{}\nbuild log:\n{}",
            worker.output(),
            String::from_utf8_lossy(&worker.gateway.live_log(job))
        );
    }
    let names = scenario.expected_results();
    worker.gateway.check_publication(job, 1, |calls| {
        let commit = calls[0];
        let usage = commit.request.telemetry.as_ref().expect("resource telemetry");
        assert!(usage.oom_kills.is_some(), "missing Podman cgroup OOM counter");
        assert!(usage.setup_cpu_ms.is_some(), "missing Podman CPU usage");
        assert!(usage.disk_peak_bytes.is_some_and(|bytes| bytes > 0));
        manifest(commit, JobOutcome::Succeeded, names);
        let buildtype = match scenario {
            Scenario::Dsc | Scenario::Control => Some("dsc"),
            Scenario::Arch => None,
            Scenario::Apk => Some("apk"),
        };
        if let Some(buildtype) = buildtype {
            let (document, file) = replay::uploaded_xml(&worker, commit, "_buildenv");
            let env = buildenv(&document, &dispatched);
            assert_eq!(env.build_dependencies, dispatched.build_dependencies);
            let package = env.package.as_ref().expect("replay package identity");
            println!(
                "{package} _buildenv: {} bytes, SHA-256 {}, project={}, repository={}, arch={}, srcmd5={}, config_bytes={}, dependencies={}",
                file.size,
                file.sha256,
                env.project.as_ref().expect("replay project identity"),
                env.repository.as_ref().expect("replay repository identity"),
                env.arch.as_ref().expect("replay build arch").as_str(),
                env.srcmd5.as_ref().expect("replay source digest").as_str(),
                env.config.as_ref().expect("replay project config").len(),
                env.build_dependencies.len(),
            );
            let (document, file) = replay::uploaded_xml(&worker, commit, "_statistics");
            let stats = observation.statistics(&document, job);
            assert_eq!(Some(stats.info.file.as_str()), dispatched.file.as_deref());
            assert_eq!(stats.info.buildtype, buildtype);
            println!(
                "{package} _statistics: {} bytes, SHA-256 {}, recipe={}, hostarch={}, workerid={}, jobid={}, starttime={}, endtime={}, total={}s",
                file.size,
                file.sha256,
                stats.info.file,
                stats.info.hostarch,
                stats.info.workerid,
                stats.info.jobid,
                stats.info.starttime,
                stats.info.endtime,
                stats.times.total.time.value,
            );
        }
        if alpine {
            let (bytes, _) = replay::verified_upload(&worker, commit, "logfile");
            check_alpine_log("staged", &bytes);
            let log = String::from_utf8_lossy(&bytes);
            assert!(
                log.contains("OBSR Alpine replay checked the local source"),
                "APKBUILD check output missing from staged log"
            );
            let (bytes, _) = replay::verified_upload(&worker, commit, "meta");
            let meta = str::from_utf8(&bytes).expect("uploaded Alpine meta is UTF-8");
            let digest = dispatched
                .verifymd5
                .as_ref()
                .expect("dispatched source digest");
            assert_eq!(
                meta.lines().next().expect("Alpine meta source line"),
                format!("{}  obsr-replay-apk", digest.as_str()),
                "Alpine meta source entry"
            );
        }
        scenario.check_packages(&worker, commit);
    });
    assert_eq!(worker.storage.staged_names(job), names);
    worker.terminate();
    let status = worker.exited().await;
    if alpine {
        assert!(
            status.success(),
            "Alpine replay worker exited with {status}"
        );
    } else {
        assert!(status.success(), "{}", worker.output());
    }
}

/// W3: accepted staging manifest precedes JobFinished; the log is live.
#[tokio::test]
async fn mtls_handshake_heartbeat_and_successful_publication() {
    // KVM supports Sysrq and guest statistics.
    let mut worker = Worker::with_sandbox(1, 120, "kvm").await;
    worker.gateway.expire_next_upload();
    let mut session = ready(&mut worker, 1).await;
    let heartbeat = session.heartbeat().await;
    let [slot] = heartbeat.slots.as_slice() else {
        panic!("expected exactly one slot in idle heartbeat: {heartbeat:?}");
    };
    assert_eq!(
        (slot.slot, slot.state(), slot.job_id, slot.attempt),
        (0, SlotState::Idle, 0, 0)
    );

    let job = 1;
    let observation = BuildObservation::start();
    let build = begin(&worker, &mut session, job).await;
    let heartbeat = session.heartbeat().await;
    let [slot] = heartbeat.slots.as_slice() else {
        panic!("expected exactly one slot in busy heartbeat: {heartbeat:?}");
    };
    assert_eq!(
        (slot.slot, slot.state(), slot.job_id, slot.attempt),
        (0, SlotState::Busy, job, 1)
    );
    session
        .send(ToWorker::Sysrq(Sysrq {
            job_id: job,
            attempt: 1,
            key: "t".into(),
        }))
        .await;
    within("first log bytes while the build is still running", async {
        let mut tick = interval(Duration::from_millis(20));
        loop {
            let bytes = worker.gateway.live_log(job);
            let log = String::from_utf8_lossy(&bytes);
            if log.contains(LOG_START) && log.contains("fixture sysrq: t") {
                break;
            }
            tick.tick().await;
        }
    })
    .await;
    // Ensure a whole second elapses while the fixture is still running.
    tokio::time::sleep(Duration::from_secs(1)).await;
    build.finish();
    outcome(&session.finished(job).await, JobOutcome::Succeeded, true);
    worker.gateway.check_publication(job, 1, |calls| {
        manifest(calls[0], JobOutcome::Succeeded, SPEC_SUCCESS);
        assert_eq!(calls[0].request.telemetry, None);
        let (document, _) = replay::uploaded_xml(&worker, calls[0], "_statistics");
        let stats = observation.statistics(&document, job);
        assert!(
            stats.times.total.time.value >= 1,
            "worker elapsed time omitted a whole second held in the build gate"
        );
        let main = stats.times.main.expect("VM main build time");
        assert_eq!(main.time.unit, "s");
        assert_eq!(main.time.value, 7);
        let disk = stats.disk.expect("VM disk statistics").usage;
        assert_eq!(disk.size.unit, "M");
        assert_eq!(disk.size.value, 17);
        assert_eq!(disk.io_requests, Some(24));
        assert_eq!(disk.io_sectors, Some(44));
        let memory = stats.memory.expect("VM memory statistics").usage;
        assert_eq!(memory.size.unit, "M");
        assert_eq!(memory.size.value, 42);
        assert!(stats.times.preinstall.is_none(), "invalid VM duration");
        assert!(
            !document.contains("guest-ignored"),
            "unrecognized guest statistics were copied"
        );
    });
    assert_eq!(
        worker.gateway.begin_count(),
        2,
        "an expired upload must be reacquired"
    );
    assert_eq!(
        worker.storage.staged(job, "demo.rpm"),
        b"fake rpm contents\n"
    );
    let log = worker.storage.staged(job, "logfile");
    let log = String::from_utf8_lossy(&log);
    assert!(log.contains(LOG_START) && log.contains(LOG_END), "{log}");
    assert_eq!(
        worker.storage.staged(job, "meta"),
        format!("{}  demo\n{BINARY_MD5}  toolchain\n", revision()).as_bytes(),
    );
    assert!(worker_events(&worker, TERMINAL_PUBLICATION).is_empty());
}

#[tokio::test]
async fn result_metadata_is_worker_owned_and_follows_final_outcome() {
    let mut worker = Worker::start(1, 120).await;
    let mut session = ready(&mut worker, 1).await;
    for (job, fixture_result, expected, names) in [
        (1, "success", JobOutcome::Succeeded, SPEC_SUCCESS),
        (
            2,
            "unchanged",
            JobOutcome::Unchanged,
            &["_statistics", "logfile", "meta"][..],
        ),
        (3, "failed", JobOutcome::Failed, &["logfile", "meta"][..]),
        (
            4,
            "genbuildreqs",
            JobOutcome::Genbuildreqs,
            &["_generated_buildreqs", "logfile", "meta"][..],
        ),
    ] {
        let mut assignment = assign(job, LEASE);
        let mut dispatched: BuildInfo = xml::from_str(
            str::from_utf8(&assignment.buildinfo).expect("fixture buildinfo is UTF-8"),
        )
        .expect("decode fixture buildinfo");
        dispatched.config = Some(format!(
            "Type: spec\n# Preserve two  spaces & <markup>\n# fixture-result: {fixture_result}"
        ));
        dispatched.srcserver = Some("https://dispatch.invalid/source".into());
        dispatched.reposerver = Some("https://dispatch.invalid/binaries".into());
        dispatched.downloadurl = Some("https://dispatch.invalid/download".into());
        let dep = &mut dispatched.build_dependencies[0];
        dep.binary = None;
        dep.repoarch = None;
        dep.preinstall = Some(true);
        dep.vminstall = Some(true);
        dep.runscripts = Some(true);
        assignment.buildinfo = xml::to_string(&dispatched)
            .expect("encode fixture buildinfo")
            .into_bytes();

        let observation = BuildObservation::start();
        session.send(ToWorker::AssignJob(assignment)).await;
        let started = session.started(job).await;
        worker.wait_build(started.slot).await.finish();
        outcome(&session.finished(job).await, expected, true);
        worker.gateway.check_publication(job, 1, |calls| {
            let commit = calls[0];
            manifest(commit, expected, names);
            if expected == JobOutcome::Succeeded {
                let (document, _) = replay::uploaded_xml(&worker, commit, "_buildenv");
                let env = buildenv(&document, &dispatched);
                let mut resolved = dispatched.build_dependencies[0].clone();
                resolved.binary = Some("toolchain.rpm".parse().expect("resolved binary name"));
                resolved.repoarch = Some("x86_64".parse().expect("resolved repository arch"));
                resolved.package = Some("toolchain:bootstrap".parse().expect("resolved producer"));
                assert_eq!(env.build_dependencies, [resolved]);
            }
            if matches!(expected, JobOutcome::Succeeded | JobOutcome::Unchanged) {
                let (document, _) = replay::uploaded_xml(&worker, commit, "_statistics");
                let stats = observation.statistics(&document, job);
                assert!(
                    stats.disk.is_none() && stats.memory.is_none(),
                    "Podman statistics included host disk or memory usage"
                );
                assert_eq!(
                    stats.times.main.expect("Podman main build time").time.value,
                    7
                );
            }
        });
        assert_eq!(worker.storage.staged_names(job), names);
        if expected == JobOutcome::Genbuildreqs {
            assert_eq!(
                worker.storage.staged(job, "_generated_buildreqs"),
                b"fixture-generated-build-requirements\n"
            );
        }
    }
}

fn vector(cpu_millis: u64, memory_mib: u64, disk_mib: u64) -> ResourceVector {
    const MIB: u64 = 1024 * 1024;
    ResourceVector {
        cpu_millis,
        memory_bytes: memory_mib * MIB,
        disk_bytes: disk_mib * MIB,
    }
}

fn sized_assignment(job: u64, lease: u64, charged: ResourceVector) -> AssignJob {
    AssignJob {
        grant: Some(ResourceGrant {
            charged: Some(charged),
            jobs: 1,
            cpu_limit_millis: 1_000,
        }),
        ..assign(job, lease)
    }
}

async fn control_frame(session: &mut Session) -> FromWorker {
    within("non-heartbeat control frame", async {
        loop {
            let frame = session.next().await;
            if !matches!(frame, FromWorker::Heartbeat(_)) {
                return frame;
            }
        }
    })
    .await
}

async fn assert_started(session: &mut Session, job: u64) -> u32 {
    let frame = control_frame(session).await;
    let FromWorker::JobStarted(started) = frame else {
        panic!("expected JobStarted for {job} before Ready, got {frame:?}");
    };
    assert_eq!(started.job_id, job);
    assert_eq!(started.attempt, 1);
    started.slot
}

async fn assert_free(session: &mut Session, slots: u32, free: ResourceVector) {
    assert_eq!(
        control_frame(session).await,
        FromWorker::Ready(Ready {
            free_slots: slots,
            free: Some(free)
        })
    );
}

async fn assert_rejected(session: &mut Session, job_id: u64, reason: RejectReason) {
    assert_eq!(
        control_frame(session).await,
        FromWorker::RejectJob(RejectJob {
            job_id,
            attempt: 1,
            lease_id: LEASE,
            reason: reason.into(),
        })
    );
}

async fn assert_completion(
    session: &mut Session,
    job_id: u64,
    result: JobOutcome,
    committed: bool,
) {
    assert_eq!(
        control_frame(session).await,
        FromWorker::JobFinished(JobFinished {
            job_id,
            attempt: 1,
            outcome: result.into(),
            committed,
        })
    );
}

async fn assert_rev1_withdrawal(session: &mut Session) {
    assert_eq!(
        control_frame(session).await,
        FromWorker::Ready(Ready {
            free_slots: 0,
            free: None,
        })
    );
}

async fn send_drain(session: &Session, reason: &str) {
    session
        .send(ToWorker::Drain(Drain {
            reason: reason.into(),
        }))
        .await;
}

async fn assert_drain_exit(worker: &mut Worker, session: &mut Session, success: bool) {
    within("worker request EOF after draining", async {
        while let Some(frame) = session.next_or_eof().await {
            assert!(
                matches!(frame, FromWorker::Heartbeat(_)),
                "unexpected frame after drain completion: {frame:?}"
            );
        }
    })
    .await;
    let exit = worker.exited().await;
    assert_eq!(exit.signal(), None, "drain should be an orderly exit");
    assert_eq!(exit.success(), success, "{exit}: {}", worker.output());
    if !success {
        assert!(
            worker
                .stderr()
                .contains("worker drained after a host fault")
        );
    }
}

#[tokio::test]
async fn rev2_advertises_capacity_after_each_start_until_draining() {
    let mut worker = Worker::with_resources(2, "30s").await;
    let mut session = worker.connect().await;
    assert_eq!(session.hello.execution_class(), ExecutionClass::Kvm);
    session.welcome_revision(RESOURCE_PROTOCOL_REVISION).await;
    assert_free(&mut session, 2, vector(1_000, 120, 124)).await;

    let charge = vector(400, 40, 40);
    session
        .send(ToWorker::AssignJob(sized_assignment(1, LEASE, charge)))
        .await;
    let first_slot = assert_started(&mut session, 1).await;
    // Each active KVM job also consumes 8 MiB of memory and 4 MiB of disk.
    assert_free(&mut session, 1, vector(600, 72, 80)).await;

    session
        .send(ToWorker::AssignJob(sized_assignment(2, LEASE, charge)))
        .await;
    let second_slot = assert_started(&mut session, 2).await;
    assert_free(&mut session, 0, vector(200, 24, 36)).await;
    let first = worker.wait_build(first_slot).await;
    let second = worker.wait_build(second_slot).await;

    send_drain(&session, "fixture drain").await;
    assert_free(&mut session, 0, vector(0, 0, 0)).await;
    session
        .send(ToWorker::AssignJob(sized_assignment(3, LEASE, charge)))
        .await;
    assert_completion(&mut session, 3, JobOutcome::Badhost, false).await;
    first.finish();
    assert_completion(&mut session, 1, JobOutcome::Succeeded, true).await;
    // A slot and enough resources are now free, but withdrawal is permanent.
    session
        .send(ToWorker::AssignJob(sized_assignment(4, LEASE, charge)))
        .await;
    assert_completion(&mut session, 4, JobOutcome::Badhost, false).await;
    second.finish();
    assert_completion(&mut session, 2, JobOutcome::Succeeded, true).await;
    assert_drain_exit(&mut worker, &mut session, true).await;
    for job in [1, 2] {
        worker.gateway.check_publication(job, 1, |calls| {
            manifest(calls[0], JobOutcome::Succeeded, SPEC_SUCCESS);
        });
    }
    for job in [3, 4] {
        worker.gateway.check_publication(job, 0, |_| {});
    }
}

#[tokio::test]
async fn rev2_grants_hold_capacity_through_cancellation_reconnect_and_restart() {
    let mut worker = Worker::with_resources(2, "30s").await;
    let mut session = worker.connect().await;
    let incarnation = session
        .hello
        .incarnation
        .clone()
        .filter(|id| !id.is_empty())
        .expect("worker advertises a process incarnation");
    let capacity = vector(1_000, 120, 124);
    let occupied = vector(600, 32, 40);
    let charge = vector(400, 80, 80);
    assert_eq!(session.hello.protocol_revision, 2);
    assert_eq!(session.hello.capacity, Some(capacity));
    assert_eq!(session.hello.execution_class(), ExecutionClass::Kvm);
    assert_eq!(
        session
            .hello
            .capabilities
            .iter()
            .filter(|cap| cap.as_str() != PESIGN_CAPABILITY)
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["fixture-resource"]
    );
    session.welcome_revision(2).await;
    assert_free(&mut session, 2, capacity).await;

    session
        .send(ToWorker::AssignJob(sized_assignment(1, LEASE, charge)))
        .await;
    session
        .send(ToWorker::AssignJob(sized_assignment(2, LEASE, charge)))
        .await;
    let slot = assert_started(&mut session, 1).await;
    assert_free(&mut session, 1, occupied).await;
    assert_rejected(&mut session, 2, RejectReason::InsufficientResources).await;
    assert_free(&mut session, 1, occupied).await;
    let build = worker.wait_build(slot).await;
    session.cut().await;

    let mut session = worker.connect().await;
    assert_eq!(
        session.hello.incarnation.as_deref(),
        Some(incarnation.as_str())
    );
    assert_eq!(
        session.hello.resume,
        [ResumeJob {
            job_id: 1,
            attempt: 1,
            lease_id: LEASE
        }]
    );
    session.welcome_revision(2).await;
    assert_free(&mut session, 1, occupied).await;
    // The replacement lease does not re-admit the job or adjust its charge.
    let mut resume = sized_assignment(1, RENEWED, charge);
    resume.grant = Some(ResourceGrant::default());
    session.send(ToWorker::AssignJob(resume)).await;
    worker.hold_kills();
    session
        .send(ToWorker::CancelJob(cancel(1, CancelMode::Kill)))
        .await;
    build.wait_for_kill().await;
    session
        .send(ToWorker::AssignJob(sized_assignment(3, LEASE, charge)))
        .await;
    assert_rejected(&mut session, 3, RejectReason::InsufficientResources).await;
    assert_free(&mut session, 1, occupied).await;
    build.release_kill();
    outcome(&session.finished(1).await, JobOutcome::Failed, true);
    worker.gateway.check_publication(1, 1, |calls| {
        assert_eq!(calls[0].request.lease_id, RENEWED);
        assert_eq!(calls[0].request.telemetry, None);
    });
    assert_free(&mut session, 2, capacity).await;

    session
        .send(ToWorker::AssignJob(sized_assignment(4, LEASE, charge)))
        .await;
    let started = session.started(4).await;
    worker.wait_build(started.slot).await;
    // Startup must be able to kill the stale fixture without its normal gate.
    worker.allow_kills();
    worker.restart().await;
    let mut session = worker.connect().await;
    let restarted = session
        .hello
        .incarnation
        .as_deref()
        .filter(|id| !id.is_empty())
        .expect("restarted worker advertises a process incarnation");
    assert_ne!(restarted, incarnation);
    assert!(session.hello.resume.is_empty());
    session.welcome_revision(2).await;
    assert_free(&mut session, 2, capacity).await;
}

#[tokio::test]
async fn rev2_fields_follow_the_resumed_lease_across_revision_changes() {
    let mut worker = Worker::with_resources(1, "30s").await;
    let mut session = worker.connect().await;
    let capacity = vector(1_000, 120, 124);
    session.welcome_revision(2).await;
    assert_free(&mut session, 1, capacity).await;
    let charge = vector(400, 80, 80);
    session
        .send(ToWorker::AssignJob(sized_assignment(1, LEASE, charge)))
        .await;
    let started = session.started(1).await;
    let build = worker.wait_build(started.slot).await;
    session.cut().await;

    let mut session = worker.connect().await;
    session.welcome().await;
    assert_eq!(
        control_frame(&mut session).await,
        FromWorker::Ready(Ready {
            free_slots: 0,
            free: None,
        })
    );
    session
        .send(ToWorker::LeaseRenewed(renew(1, RENEWED)))
        .await;
    build.finish();
    outcome(&session.finished(1).await, JobOutcome::Succeeded, true);
    worker.gateway.check_publication(1, 1, |calls| {
        assert_eq!(calls[0].request.lease_id, RENEWED);
        assert_eq!(calls[0].request.telemetry, None);
    });
    assert_eq!(
        session.ready().await,
        Ready {
            free_slots: 1,
            free: None
        }
    );

    // The invalid grant is ignored on rev1, even though Hello advertised rev2.
    let mut failed = assign(2, LEASE);
    failed.grant = Some(ResourceGrant::default());
    let mut xml = String::from_utf8(failed.buildinfo).expect("fixture UTF-8");
    xml = xml.replace("Type: spec", "Type: spec\n# fixture-result: failed");
    failed.buildinfo = xml.into_bytes();
    session.send(ToWorker::AssignJob(failed)).await;
    let started = session.started(2).await;
    let build = worker.wait_build(started.slot).await;
    session.cut().await;

    let mut session = worker.connect().await;
    session.welcome_revision(2).await;
    assert_free(&mut session, 0, vector(0, 96, 88)).await;
    session
        .send(ToWorker::LeaseRenewed(renew(2, RENEWED)))
        .await;
    build.finish();
    outcome(&session.finished(2).await, JobOutcome::Failed, true);
    worker.gateway.check_publication(2, 1, |calls| {
        let commit = calls[0];
        assert_eq!(commit.request.lease_id, RENEWED);
        assert_eq!(commit.capability_generation, RENEWED);
        assert!(
            commit.request.telemetry.is_some(),
            "ordinary failure lost its telemetry"
        );
    });
    assert_free(&mut session, 1, capacity).await;
    let invalid = AssignJob {
        grant: Some(ResourceGrant::default()),
        ..assign(3, LEASE)
    };
    session.send(ToWorker::AssignJob(invalid)).await;
    assert_rejected(&mut session, 3, RejectReason::InvalidGrant).await;
    assert_free(&mut session, 1, capacity).await;
}

#[tokio::test]
async fn rev2_timeout_commit_omits_resource_telemetry() {
    let mut worker = Worker::with_resources(1, "3s").await;
    let mut session = worker.connect().await;
    session.welcome_revision(2).await;
    assert_free(&mut session, 1, vector(1_000, 120, 124)).await;
    let charge = vector(400, 80, 80);
    session
        .send(ToWorker::AssignJob(sized_assignment(1, LEASE, charge)))
        .await;
    let started = session.started(1).await;
    let _build = worker.wait_build(started.slot).await;
    outcome(&session.finished(1).await, JobOutcome::Failed, true);
    worker
        .gateway
        .check_publication(1, 1, |calls| assert_eq!(calls[0].request.telemetry, None));
}

/// W4: every cancellation mode has its own publication contract.
#[tokio::test]
async fn cancel_modes_limit_which_results_can_be_published() {
    check_cancel_modes(Worker::start(1, 120).await, assign).await;
}

#[tokio::test]
async fn alpine_cancel_modes_never_publish_partial_apks() {
    check_cancel_modes(
        replay::apk_cancel_fixture().await,
        replay::apk_cancel_assignment,
    )
    .await;
}

async fn check_cancel_modes(mut worker: Worker, assignment: impl Fn(u64, u64) -> AssignJob) {
    let mut session = ready(&mut worker, 1).await;
    for (job, mode, result, names) in [
        (
            1,
            CancelMode::Kill,
            JobOutcome::Failed,
            &["logfile", "meta"][..],
        ),
        (
            2,
            CancelMode::Badhost,
            JobOutcome::Badhost,
            &["logfile"][..],
        ),
        (3, CancelMode::Discard, JobOutcome::Failed, &[][..]),
    ] {
        session
            .send(ToWorker::AssignJob(assignment(job, LEASE)))
            .await;
        let started = session.started(job).await;
        assert_eq!(started.attempt, 1);
        let build = worker.wait_build(started.slot).await;
        session.send(ToWorker::CancelJob(cancel(job, mode))).await;
        outcome(
            &session.finished(job).await,
            result,
            mode != CancelMode::Discard,
        );
        if mode == CancelMode::Discard {
            worker.gateway.check_publication(job, 0, |_| {});
            assert_terminal_warning(&worker, job, None, "publication", "discard", result, None);
        } else {
            worker
                .gateway
                .check_publication(job, 1, |calls| manifest(calls[0], result, names));
            let log = worker.storage.staged(job, "logfile");
            let log = String::from_utf8_lossy(&log);
            assert!(log.contains(LOG_START) && !log.contains(LOG_END), "{log}");
        }
        assert_eq!(worker.storage.staged_names(job), names);
        build.wait_for_kill().await;
    }
    assert_eq!(worker_events(&worker, TERMINAL_PUBLICATION).len(), 1);
}

/// W4: no arrival order permits KILL to supersede DISCARD.
#[tokio::test]
async fn discard_wins_against_kill_in_both_delivery_orders() {
    let mut worker = Worker::start(1, 120).await;
    worker.hold_kills();
    let mut session = ready(&mut worker, 1).await;
    for (job, first, second) in [
        (1, CancelMode::Kill, CancelMode::Discard),
        (2, CancelMode::Discard, CancelMode::Kill),
    ] {
        let build = begin(&worker, &mut session, job).await;
        session.send(ToWorker::CancelJob(cancel(job, first))).await;
        build.wait_for_kill().await;
        session.send(ToWorker::CancelJob(cancel(job, second))).await;
        session.barrier().await;
        build.release_kill();
        assert!(
            !session.finished(job).await.committed,
            "{first:?} followed by {second:?}"
        );
        worker.gateway.check_publication(job, 0, |_| {});
    }
}

/// W1/W2: only a higher lease confirms resume, and lease replacement does not rebuild.
#[tokio::test]
async fn disconnected_jobs_resume_on_renewal_or_reassignment() {
    let mut worker = Worker::start(1, 120).await;
    let mut session = ready(&mut worker, 1).await;
    for (job, reassigned) in [(1, false), (2, true)] {
        let build = begin(&worker, &mut session, job).await;
        session.cut().await;
        session = worker.connect().await;
        assert_eq!(
            session.hello.resume,
            [ResumeJob {
                job_id: job,
                attempt: 1,
                lease_id: LEASE
            }]
        );
        session.welcome().await;
        let update = if reassigned {
            ToWorker::AssignJob(assign(job, RENEWED))
        } else {
            ToWorker::LeaseRenewed(renew(job, RENEWED))
        };
        session.send(update).await;
        session.barrier().await;
        build.finish();
        outcome(&session.finished(job).await, JobOutcome::Succeeded, true);
        assert_eq!(
            worker.gateway.starts(job),
            1,
            "resume started a duplicate build"
        );
        worker.gateway.check_publication(job, 1, |calls| {
            assert_eq!(calls[0].request.lease_id, RENEWED);
            assert_eq!(calls[0].capability_generation, RENEWED);
        });
    }
}

/// W2: rejected and unconfirmed assignments are stopped without publication.
#[tokio::test]
async fn discarded_or_unconfirmed_resume_never_commits() {
    let mut worker = Worker::start(1, 120).await;
    let mut session = ready(&mut worker, 1).await;
    for (job, explicit) in [(1, true), (2, false)] {
        let build = begin(&worker, &mut session, job).await;
        session.cut().await;
        session = worker.connect().await;
        assert_eq!(
            session.hello.resume,
            [ResumeJob {
                job_id: job,
                attempt: 1,
                lease_id: LEASE
            }]
        );
        session.welcome().await;
        let update = if explicit {
            ToWorker::CancelJob(cancel(job, CancelMode::Discard))
        } else {
            // A delayed renewal from the previous session is not confirmation.
            ToWorker::LeaseRenewed(renew(job, LEASE))
        };
        session.send(update).await;
        assert!(
            !session.finished(job).await.committed,
            "lost attempt must be released"
        );
        worker.gateway.check_publication(job, 0, |_| {});
        build.wait_for_kill().await;
    }
}

/// W5/W8: gRPC and storage fencing, plus publication mismatch, release failed attempts.
#[tokio::test]
async fn fenced_and_mismatched_results_are_not_committed() {
    const FENCE_DETAIL: &str = "fixture-current-lease-rejection-detail";
    const INTERNAL_DETAIL: &str = "fixture-commit-internal-error-detail";
    const BEGIN_DETAIL: &str = "fixture-begin-upload-rejection-detail";
    const MISMATCH_NAMES: [&str; 2] = ["fixture-mismatch-file-a", "fixture-mismatch-file-b"];

    let mut worker = Worker::start(1, 120).await;
    let mut session = ready(&mut worker, 1).await;

    for (job, reply, reason, result, mismatched) in [
        (
            1,
            CommitReply::Error(Status::failed_precondition(FENCE_DETAIL)),
            "fenced",
            JobOutcome::Succeeded,
            None,
        ),
        (
            2,
            CommitReply::Mismatch(Vec::new()),
            "mismatch",
            JobOutcome::Badhost,
            Some(0),
        ),
        (
            3,
            CommitReply::Mismatch(MISMATCH_NAMES.map(str::to_owned).into()),
            "mismatch",
            JobOutcome::Badhost,
            Some(MISMATCH_NAMES.len()),
        ),
        (
            4,
            CommitReply::Error(Status::internal(INTERNAL_DETAIL)),
            "outcome",
            JobOutcome::Failed,
            None,
        ),
    ] {
        let begins = worker.gateway.begin_count();
        worker.gateway.script([reply]);
        begin(&worker, &mut session, job).await.finish();
        outcome(&session.finished(job).await, result, false);
        worker.gateway.check_publication(job, 1, |calls| {
            assert_eq!(calls[0].request.lease_id, LEASE);
            manifest(calls[0], JobOutcome::Succeeded, SPEC_SUCCESS);
        });
        assert_eq!(
            worker.gateway.begin_count(),
            begins + 1,
            "job {job} must not re-stage after {reason}"
        );
        assert_terminal_warning(
            &worker,
            job,
            Some(LEASE),
            "commit",
            reason,
            result,
            mismatched,
        );
    }

    let job = 5;
    worker.storage.patch_faults([PatchFault::Fenced]);
    begin(&worker, &mut session, job).await.finish();
    outcome(&session.finished(job).await, JobOutcome::Succeeded, false);
    worker.gateway.check_publication(job, 0, |_| {});
    assert_terminal_warning(
        &worker,
        job,
        None,
        "upload_file",
        "fenced",
        JobOutcome::Succeeded,
        None,
    );

    let job = 6;
    worker
        .gateway
        .fail_next_begin_upload(Status::failed_precondition(BEGIN_DETAIL));
    begin(&worker, &mut session, job).await.finish();
    outcome(&session.finished(job).await, JobOutcome::Succeeded, false);
    worker.gateway.check_publication(job, 0, |_| {});
    assert_terminal_warning(
        &worker,
        job,
        Some(LEASE),
        "begin_upload",
        "fenced",
        JobOutcome::Succeeded,
        None,
    );

    let job = 7;
    let (enter, entered) = oneshot::channel();
    let (send, reply) = oneshot::channel();
    worker.gateway.script([CommitReply::Held {
        entered: enter,
        reply,
    }]);
    begin(&worker, &mut session, job).await.finish();
    within("commit before replacing the lease", entered)
        .await
        .expect("held commit arrived");
    session
        .send(ToWorker::LeaseRenewed(renew(job, RENEWED)))
        .await;
    session.barrier().await;
    send.send(Ok(CommitResultStatus::Unspecified))
        .expect("return unspecified commit response");
    outcome(&session.finished(job).await, JobOutcome::Succeeded, false);
    worker.gateway.check_publication(job, 1, |calls| {
        assert_eq!(calls[0].request.lease_id, LEASE);
    });
    assert_terminal_warning(
        &worker,
        job,
        Some(LEASE),
        "commit",
        "fenced",
        JobOutcome::Succeeded,
        None,
    );
    assert!(worker_events(&worker, SUPERSEDED_PUBLICATION).is_empty());
    assert_eq!(worker_events(&worker, TERMINAL_PUBLICATION).len(), 7);
    let output = worker.output();
    for private in [
        "obsrcap.fixture-",
        "fixture-access-",
        "initial-test-secret",
        "Name: demo",
        "fake rpm contents",
        LOG_START,
        FENCE_DETAIL,
        INTERNAL_DETAIL,
        BEGIN_DETAIL,
        MISMATCH_NAMES[0],
        MISMATCH_NAMES[1],
    ] {
        assert!(
            !output.contains(private),
            "daemon emitted private fixture data"
        );
    }
}

/// W5: an authoritative cancellation changes the allowed manifest after a failed fence check.
#[tokio::test]
async fn fencing_reclassifies_a_racing_kill_without_losing_immutable_results() {
    let mut worker = Worker::start(1, 120).await;
    let mut session = ready(&mut worker, 1).await;
    let (enter, entered) = oneshot::channel();
    let (send, reply) = oneshot::channel();
    worker.gateway.script([CommitReply::Held {
        entered: enter,
        reply,
    }]);
    let job = 1;
    begin(&worker, &mut session, job).await.finish();
    within("first commit request", entered)
        .await
        .expect("held commit arrived");
    session
        .send(ToWorker::CancelJob(cancel(job, CancelMode::Kill)))
        .await;
    session.barrier().await;
    send.send(Err(Status::failed_precondition(
        "fixture disallows successful result after kill",
    )))
    .expect("return cancellation fence to client");
    outcome(&session.finished(job).await, JobOutcome::Failed, true);
    worker.gateway.check_publication(job, 2, |calls| {
        manifest(calls[0], JobOutcome::Succeeded, SPEC_SUCCESS);
        manifest(calls[1], JobOutcome::Failed, &["logfile", "meta"]);
        for file in &calls[1].request.files {
            assert!(
                calls[0].request.files.contains(file),
                "reclassification changed {file:?}"
            );
        }
    });
    assert!(worker_events(&worker, TERMINAL_PUBLICATION).is_empty());
    assert_eq!(
        job_event(&worker, RECLASSIFIED_PUBLICATION, job, "WARN"),
        json!({
            "message": RECLASSIFIED_PUBLICATION,
            "job_id": job,
            "attempt": 1,
            "lease_id": LEASE,
            "phase": "commit",
            "reason": "fenced",
            "outcome": JobOutcome::Failed.as_str_name(),
            "action": "cancel",
        }),
    );
}

/// W6: both overflow and malformed capability must be rejected before JobStarted.
#[tokio::test]
async fn unavailable_slots_and_malformed_capabilities_are_rejected() {
    let mut worker = Worker::start(1, 120).await;
    let mut session = ready(&mut worker, 1).await;
    let mut malformed = assign(1, LEASE);
    malformed.capability_token = "not-a-capability".into();
    session.send(ToWorker::AssignJob(malformed)).await;
    outcome(&session.finished(1).await, JobOutcome::Badhost, false);

    let build = begin(&worker, &mut session, 2).await;
    session.send(ToWorker::AssignJob(assign(3, LEASE))).await;
    outcome(&session.finished(3).await, JobOutcome::Badhost, false);
    worker.gateway.check_publication(1, 0, |_| {});
    worker.gateway.check_publication(3, 0, |_| {});
    build.finish();
    outcome(&session.finished(2).await, JobOutcome::Succeeded, true);
}

#[tokio::test]
async fn legacy_worker_refuses_recipe_check_disable_and_invalid_policy_before_start() {
    let mut worker = Worker::start(1, 120).await;
    let mut session = ready(&mut worker, 1).await;
    assert!(
        !session
            .hello
            .capabilities
            .iter()
            .any(|cap| obsr_proto::recipe_check::RecipeCheckFormat::from_capability(cap).is_some())
    );
    for (job, value) in [(1, "0"), (2, "invalid")] {
        let mut message = assign(job, LEASE);
        let xml = String::from_utf8(message.buildinfo).unwrap();
        message.buildinfo = xml
            .replace(
                "</buildinfo>",
                &format!("<check>{value}</check></buildinfo>"),
            )
            .into_bytes();
        session.send(ToWorker::AssignJob(message)).await;
        let frame = control_frame(&mut session).await;
        let FromWorker::JobFinished(finished) = frame else {
            panic!("unsupported policy reached execution: {frame:?}");
        };
        assert_eq!(finished.job_id, job);
        outcome(&finished, JobOutcome::Badhost, false);
        worker.gateway.check_publication(job, 0, |_| {});
        assert_eq!(session.ready().await.free_slots, 1);
    }
    begin(&worker, &mut session, 3).await.finish();
    outcome(&session.finished(3).await, JobOutcome::Succeeded, true);
}

#[tokio::test]
async fn inherited_build_pipes_do_not_drain_the_worker() {
    let mut worker = Worker::start(1, 120).await;
    let mut session = ready(&mut worker, 1).await;
    let build = begin(&worker, &mut session, 1).await;
    build.hold_pipes();
    build.finish();
    outcome(&session.finished(1).await, JobOutcome::Succeeded, true);
    assert!(build.held_pipes());
    assert_eq!(session.ready().await.free_slots, 1);
    begin(&worker, &mut session, 2).await.finish();
    outcome(&session.finished(2).await, JobOutcome::Succeeded, true);
}

#[tokio::test]
async fn completed_build_survives_a_prolonged_dispatcher_failover() {
    let mut worker = Worker::start(1, 120).await;
    let mut session = ready(&mut worker, 1).await;
    // The tenth UNAVAILABLE arrives after 11.25 seconds of accumulated backoff.
    worker
        .gateway
        .script((0..10).map(|_| CommitReply::Unavailable));
    begin(&worker, &mut session, 1).await.finish();
    let finished = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if let FromWorker::JobFinished(report) = session.next().await {
                break report;
            }
        }
    })
    .await
    .expect("commit after dispatcher recovery");
    outcome(&finished, JobOutcome::Succeeded, true);
    worker.gateway.check_publication(1, 11, |calls| {
        assert!(calls.iter().all(|call| call.request == calls[0].request));
    });
    assert_eq!(worker.gateway.starts(1), 1);
}

/// W7: an RPC error on a superseded lease retries the same manifest with the new lease.
#[tokio::test]
async fn superseded_commit_retries_with_renewed_lease() {
    let mut worker = Worker::start(1, 120).await;
    let mut session = ready(&mut worker, 1).await;
    for (job, status, acknowledgment) in [
        (
            1,
            Status::unavailable("fixture lost the first commit response"),
            CommitResultStatus::AlreadyCommitted,
        ),
        (
            2,
            Status::failed_precondition("fixture rejected the old lease"),
            CommitResultStatus::Accepted,
        ),
    ] {
        let (enter, entered) = oneshot::channel();
        let (send, reply) = oneshot::channel();
        worker.gateway.script([
            CommitReply::Held {
                entered: enter,
                reply,
            },
            CommitReply::Status(acknowledgment),
        ]);
        begin(&worker, &mut session, job).await.finish();
        within("first commit request", entered)
            .await
            .expect("held commit arrived");
        session
            .send(ToWorker::LeaseRenewed(renew(job, RENEWED)))
            .await;
        session.barrier().await;
        send.send(Err(status))
            .expect("return superseded commit error");
        outcome(&session.finished(job).await, JobOutcome::Succeeded, true);
        worker.gateway.check_publication(job, 2, |calls| {
            assert_eq!(calls[0].request.lease_id, LEASE);
            assert_eq!(calls[1].request.lease_id, RENEWED);
            assert_eq!(calls[1].capability_generation, RENEWED);
            assert_eq!(calls[0].request.files, calls[1].request.files);
        });
        assert_eq!(
            job_event(&worker, SUPERSEDED_PUBLICATION, job, "DEBUG"),
            json!({
                "message": SUPERSEDED_PUBLICATION,
                "job_id": job,
                "attempt": 1,
                "lease_id": LEASE,
                "phase": "commit",
                "reason": "superseded_rpc",
                "outcome": JobOutcome::Succeeded.as_str_name(),
            }),
        );
    }
    assert!(worker_events(&worker, TERMINAL_PUBLICATION).is_empty());
}

fn input_warning(worker: &Worker, job: u64, phase: &str, outcome: &str) -> Value {
    let event = job_event(worker, INPUT_PREPARATION_FAILURE, job, "WARN");
    assert_eq!(event["attempt"], 1);
    assert_eq!(event["mode"], "normal");
    assert_eq!(event["phase"], phase);
    assert_eq!(event["outcome"], outcome);
    event
}

fn assert_input_details_hidden(worker: &Worker, job: u64, detail: &str, staged: Option<&[u8]>) {
    let output = worker.output();
    let live = worker.gateway.live_log(job);
    for (channel, bytes) in [
        ("daemon", Some(output.as_bytes())),
        ("live", Some(live.as_slice())),
        ("uploaded", staged),
    ] {
        if let Some(bytes) = bytes {
            let text = String::from_utf8_lossy(bytes);
            assert!(!text.contains(detail), "remote details in {channel} log");
            assert!(
                !text.contains("obsrcap.fixture-") && !text.contains("fixture-access-"),
                "credentials in {channel} log"
            );
        }
    }
}

#[tokio::test]
async fn resolve_inputs_rejection_and_exhaustion_publish_only_a_safe_failure_log() {
    const DETAIL: &str = "private-fixture-resolve-status";
    let mut worker = Worker::start(1, 120).await;
    let mut session = ready(&mut worker, 1).await;

    for (job, expected, reason_excerpt, code, requests) in [
        (1, JobOutcome::Failed, "dispatcher rejected", "Internal", 1),
        (
            2,
            JobOutcome::Badhost,
            "retries exhausted",
            "Unavailable",
            5,
        ),
    ] {
        if requests == 1 {
            worker
                .gateway
                .script_resolve([ResolveReply::Error(Status::internal(DETAIL))]);
        } else {
            worker
                .gateway
                .script_resolve([ResolveReply::Error(Status::deadline_exceeded(DETAIL))]);
            worker.gateway.script_resolve(
                (1..requests).map(|_| ResolveReply::Error(Status::unavailable(DETAIL))),
            );
        }
        let prior_requests = worker.gateway.resolve_requests().len();
        session.send(ToWorker::AssignJob(assign(job, LEASE))).await;
        session.started(job).await;
        outcome(&session.finished(job).await, expected, true);

        let seen = worker.gateway.resolve_requests();
        let calls = &seen[prior_requests..];
        assert_eq!(calls.len(), requests);
        assert!(
            calls
                .iter()
                .all(|&call| call == (job, 1, session.access_generation, LEASE)),
            "ResolveInputs retries changed credentials or job identity: {calls:?}"
        );
        assert_eq!(worker.storage.source_fetches(), 0);
        assert_eq!(worker.storage.binary_fetches(), 0);
        worker.gateway.check_publication(job, 1, |calls| {
            let names: &[_] = if expected == JobOutcome::Badhost {
                &["logfile"]
            } else {
                &["logfile", "meta"]
            };
            manifest(calls[0], expected, names);
        });
        let event = input_warning(&worker, job, "resolve_inputs", expected.as_str_name());
        assert_eq!(event["grpc_code"], code);
        let reason = event["reason"].as_str().expect("diagnostic reason");
        assert!(reason.contains(reason_excerpt));
        if requests > 1 {
            assert_eq!(event["retries"], 4);
        }
        let bytes = worker.storage.staged(job, "logfile");
        let log = std::str::from_utf8(&bytes).expect("UTF-8 failure log");
        let note = format!("obsr-worker: input preparation failed: {reason} (gRPC {code})");
        assert!(
            log.lines().any(|line| line == note),
            "missing diagnostic build note for {code}"
        );
        assert!(!log.contains(LOG_START), "build ran without inputs");
        assert_input_details_hidden(&worker, job, DETAIL, Some(&bytes));
    }
}

#[tokio::test]
async fn resolve_inputs_recovers_from_retry_and_a_superseded_fence() {
    const DETAIL: &str = "private-fixture-superseded-resolve-status";
    let mut worker = Worker::start(1, 120).await;
    let mut session = ready(&mut worker, 1).await;
    let (entered, pending) = oneshot::channel();
    let (reply, held) = oneshot::channel();
    worker.gateway.script_resolve([
        ResolveReply::Error(Status::unavailable(DETAIL)),
        ResolveReply::Held {
            entered,
            reply: held,
        },
    ]);

    let job = 1;
    session.send(ToWorker::AssignJob(assign(job, LEASE))).await;
    let started = session.started(job).await;
    within("ResolveInputs retry on original lease", pending)
        .await
        .expect("held ResolveInputs RPC arrived");
    session
        .send(ToWorker::LeaseRenewed(renew(job, RENEWED)))
        .await;
    session.barrier().await;
    reply
        .send(Status::failed_precondition(DETAIL))
        .expect("return fence for superseded ResolveInputs RPC");

    worker.wait_build(started.slot).await.finish();
    outcome(&session.finished(job).await, JobOutcome::Succeeded, true);
    assert_eq!(
        worker.gateway.resolve_requests(),
        [
            (job, 1, session.access_generation, LEASE),
            (job, 1, session.access_generation, LEASE),
            (job, 1, session.access_generation, RENEWED),
        ]
    );
    assert_eq!(worker.storage.source_leases(), [RENEWED]);
    worker.gateway.check_publication(job, 1, |calls| {
        assert_eq!(calls[0].request.lease_id, RENEWED);
        manifest(calls[0], JobOutcome::Succeeded, SPEC_SUCCESS);
    });
    assert!(worker_events(&worker, INPUT_PREPARATION_FAILURE).is_empty());
    let log = worker.storage.staged(job, "logfile");
    assert_input_details_hidden(&worker, job, DETAIL, Some(&log));
}

#[tokio::test]
async fn resolve_inputs_fencing_does_not_stage_or_commit() {
    const DETAIL: &str = "private-fixture-current-resolve-fence";
    let mut worker = Worker::start(1, 120).await;
    let mut session = ready(&mut worker, 1).await;

    for (job, status) in [
        (1, Status::failed_precondition(DETAIL)),
        (2, Status::permission_denied(DETAIL)),
    ] {
        let code = format!("{:?}", status.code());
        worker.gateway.script_resolve([ResolveReply::Error(status)]);
        session.send(ToWorker::AssignJob(assign(job, LEASE))).await;
        session.started(job).await;
        outcome(&session.finished(job).await, JobOutcome::Failed, false);
        assert!(worker.storage.staged_names(job).is_empty());
        worker.gateway.check_publication(job, 0, |_| {});
        let event = input_warning(&worker, job, "resolve_inputs", "fenced");
        assert_eq!(event["grpc_code"], code);
        assert!(event["reason"].as_str().unwrap().contains("fenced"));
        assert_input_details_hidden(&worker, job, DETAIL, None);
    }
    assert_eq!(
        worker.gateway.resolve_requests(),
        [
            (1, 1, session.access_generation, LEASE),
            (2, 1, session.access_generation, LEASE)
        ]
    );
    assert_eq!(worker.storage.source_fetches(), 0);
    assert_eq!(worker.storage.binary_fetches(), 0);
    assert_eq!(worker.gateway.begin_count(), 0);
}

#[tokio::test]
async fn input_download_recovers_with_renewed_capability_and_fences_repeated_401s() {
    const DETAIL: &str = "private-fixture-storage-401-body";
    let mut worker = Worker::start(1, 120).await;
    let mut session = ready(&mut worker, 1).await;

    for (job, recovered) in [(1, true), (2, false)] {
        let prior_sources = worker.storage.source_fetches();
        let prior_begins = worker.gateway.begin_count();
        let (entered, release) = worker.storage.expire_next_source(DETAIL);
        session.send(ToWorker::AssignJob(assign(job, LEASE))).await;
        let started = session.started(job).await;
        within("source GET with original capability", entered)
            .await
            .expect("held source GET arrived");

        // Rotate while the first request is in flight. The storage client
        // retries that GET before the worker receives a staging error.
        let (entered, second_release) = worker.storage.expire_next_source(DETAIL);
        session
            .send(ToWorker::LeaseRenewed(renew(job, RENEWED)))
            .await;
        session.barrier().await;
        release
            .send(())
            .expect("return 401 for original capability");
        within("storage client retry with refreshed capability", entered)
            .await
            .expect("held retried source GET arrived");

        // A second rejection forces the worker to retry staging, not just
        // repeat the individual request inside the storage client.
        let third = (!recovered).then(|| worker.storage.expire_next_source(DETAIL));
        second_release
            .send(())
            .expect("return 401 for refreshed capability");
        if let Some((entered, release)) = third {
            within("source GET after staging restarted", entered)
                .await
                .expect("held restarted source GET arrived");
            release.send(()).expect("return terminal 401");
            outcome(&session.finished(job).await, JobOutcome::Failed, false);
            assert_eq!(worker.gateway.begin_count(), prior_begins);
            assert!(worker.storage.staged_names(job).is_empty());
            worker.gateway.check_publication(job, 0, |_| {});
            let event = input_warning(&worker, job, "input_staging", "fenced");
            assert_eq!(event["http_status"], 401);
            assert_eq!(event["reason"], "storage capability rejected");
        } else {
            worker.wait_build(started.slot).await.finish();
            outcome(&session.finished(job).await, JobOutcome::Succeeded, true);
            worker.gateway.check_publication(job, 1, |calls| {
                assert_eq!(calls[0].capability_generation, RENEWED);
                manifest(calls[0], JobOutcome::Succeeded, SPEC_SUCCESS);
            });
            assert!(worker_events(&worker, INPUT_PREPARATION_FAILURE).is_empty());
        }
        assert_eq!(
            &worker.storage.source_leases()[prior_sources..],
            &[LEASE, RENEWED, RENEWED]
        );
        let log = recovered.then(|| worker.storage.staged(job, "logfile"));
        assert_input_details_hidden(&worker, job, DETAIL, log.as_deref());
    }
    assert_eq!(
        worker.gateway.resolve_requests(),
        [
            (1, 1, session.access_generation, LEASE),
            (2, 1, session.access_generation, LEASE),
        ],
        "only staging should retry after a storage 401"
    );
}

#[tokio::test]
async fn upload_resumes_after_disconnect_offset_conflict_and_capability_rotation() {
    let mut worker = Worker::start(1, 120).await;
    let mut session = ready(&mut worker, 1).await;
    let (enter, entered) = oneshot::channel();
    let (release, released) = oneshot::channel();
    worker.storage.patch_faults([
        PatchFault::Disconnect(4),
        PatchFault::OffsetMismatch(3),
        PatchFault::Unauthorized {
            entered: enter,
            release: released,
        },
    ]);
    let job = 1;
    begin(&worker, &mut session, job).await.finish();
    within("old-capability PATCH after both offset recoveries", entered)
        .await
        .expect("fixture upload reached unauthorized gate");
    session
        .send(ToWorker::LeaseRenewed(renew(job, RENEWED)))
        .await;
    session.barrier().await;
    worker.storage.require_lease(RENEWED);
    release.send(()).expect("reply 401 to old-capability PATCH");
    outcome(&session.finished(job).await, JobOutcome::Succeeded, true);
    worker.gateway.check_publication(job, 1, |calls| {
        assert_eq!(calls[0].capability_generation, RENEWED);
    });

    let seen = worker.storage.take_seen();
    let [head, cut, reconcile, conflict, expired, renewed, ..] = seen.as_slice() else {
        panic!("missing resumable upload requests: {seen:?}");
    };
    assert_eq!(head.method, Method::HEAD);
    assert_eq!(cut.method, Method::PATCH);
    assert_eq!(cut.offset, Some(0));
    assert_eq!(reconcile.method, Method::HEAD);
    assert_eq!(
        conflict.offset,
        Some(4),
        "resume at retained prefix after disconnect"
    );
    assert_eq!((expired.lease, expired.offset), (LEASE, Some(7)));
    assert_eq!((renewed.lease, renewed.offset), (RENEWED, Some(7)));
    assert_eq!(
        cut.name, renewed.name,
        "resume the affected file, not a new file"
    );
    assert_eq!(
        worker.storage.staged(job, "demo.rpm"),
        b"fake rpm contents\n"
    );
}

#[tokio::test]
async fn concurrent_slots_share_verified_download_and_later_job_hits_cache() {
    let mut worker = Worker::start(2, 120).await;
    let mut session = ready(&mut worker, 2).await;
    let (entered, release) = worker.storage.hold_binary();
    session.send(ToWorker::AssignJob(assign(1, LEASE))).await;
    let first = session.started(1).await;
    within("first slot's binary GET", entered)
        .await
        .expect("binary transfer entered gate");
    session.send(ToWorker::AssignJob(assign(2, LEASE))).await;
    let second = session.started(2).await;
    assert_ne!(
        first.slot, second.slot,
        "two concurrent assignments shared one slot"
    );
    within(
        "second slot to begin input retrieval while the first GET is pending",
        async {
            let mut tick = interval(Duration::from_millis(10));
            while worker.storage.source_fetches() < 2 {
                tick.tick().await;
            }
        },
    )
    .await;
    release.send(()).expect("unblock first binary GET");
    let first = worker.wait_build(first.slot).await;
    let second = worker.wait_build(second.slot).await;
    assert_eq!(
        worker.storage.binary_fetches(),
        1,
        "duplicate GET on overlapping builds"
    );
    assert_eq!(
        fs::read(worker.cache_file()).expect("verified cache entry"),
        BINARY
    );
    first.finish();
    second.finish();
    within("both jobs to finish", async {
        let mut seen = [false; 2];
        while seen.contains(&false) {
            if let FromWorker::JobFinished(finished) = session.next().await {
                outcome(&finished, JobOutcome::Succeeded, true);
                let index = usize::try_from(finished.job_id - 1).expect("fixture job fits usize");
                assert!(
                    !std::mem::replace(&mut seen[index], true),
                    "duplicate JobFinished: {finished:?}"
                );
            }
        }
    })
    .await;

    begin(&worker, &mut session, 3).await.finish();
    outcome(&session.finished(3).await, JobOutcome::Succeeded, true);
    assert_eq!(
        worker.storage.binary_fetches(),
        1,
        "cache hit sent a new binary GET"
    );
}

#[tokio::test]
async fn failed_binary_download_leaves_no_cache_payload() {
    let mut worker = Worker::start(1, 120).await;
    worker.storage.corrupt_binary();
    let mut session = ready(&mut worker, 1).await;
    session.send(ToWorker::AssignJob(assign(1, LEASE))).await;
    session.started(1).await;
    outcome(&session.finished(1).await, JobOutcome::Badhost, true);
    worker.gateway.check_publication(1, 1, |calls| {
        manifest(calls[0], JobOutcome::Badhost, &["logfile"]);
    });
    assert_eq!(
        worker.storage.binary_fetches(),
        1,
        "digest failure must be terminal"
    );
    assert!(
        !worker.cache_file().exists(),
        "unverified payload became a cache hit"
    );
    assert!(
        worker.cache_temp_is_empty(),
        "failed download left scratch files behind"
    );
}

#[tokio::test]
async fn untrusted_input_never_receives_attempt_credentials() {
    let mut worker = Worker::start(1, 120).await;
    worker.use_untrusted_input();
    let mut session = ready(&mut worker, 1).await;
    session.send(ToWorker::AssignJob(assign(1, LEASE))).await;
    session.started(1).await;
    outcome(&session.finished(1).await, JobOutcome::Badhost, true);
    assert_eq!(
        worker.untrusted_input_gets(),
        0,
        "worker contacted an untrusted HTTPS origin"
    );
}

#[tokio::test]
async fn idp_outage_during_early_refresh_preserves_the_valid_token() {
    // The 60-second refresh margin opens after one second. The first
    // heartbeat occurs at least one second after the handshake.
    let mut worker = Worker::start(1, 61).await;
    let mut session = ready(&mut worker, 1).await;
    worker.interrupt_idp();
    session.heartbeat().await;
    begin(&worker, &mut session, 1).await.finish();
    outcome(&session.finished(1).await, JobOutcome::Succeeded, true);
    assert!(worker.refresh_failures() > 0);
    worker.gateway.check_publication(1, 1, |calls| {
        assert_eq!(calls[0].access_generation, session.access_generation);
    });
    let log = worker.output();
    assert!(log.contains("HTTP status 503"));
    assert!(!log.contains("never-log-this-body"));
    assert!(!log.contains("fixture-access-"));
    assert!(!log.contains("initial-test-secret"));
}

#[tokio::test]
async fn oidc_refresh_reads_rotated_secret_and_resumes_active_build() {
    let mut worker = Worker::start(1, 2).await;
    let mut session = ready(&mut worker, 1).await;
    let job = 1;
    let build = begin(&worker, &mut session, job).await;
    let original = session.access_generation;
    let incarnation = session.hello.incarnation.clone();
    worker.rotate_secret();
    session = worker.connect().await;
    assert!(
        session.access_generation > original,
        "reconnected with original OIDC token"
    );
    assert_eq!(session.hello.incarnation, incarnation);
    assert_eq!(
        session.hello.resume,
        [ResumeJob {
            job_id: job,
            attempt: 1,
            lease_id: LEASE
        }]
    );
    session.welcome().await;
    session
        .send(ToWorker::LeaseRenewed(renew(job, RENEWED)))
        .await;
    session.barrier().await;
    build.finish();
    outcome(&session.finished(job).await, JobOutcome::Succeeded, true);
    worker.gateway.check_publication(job, 1, |calls| {
        assert!(
            calls[0].access_generation > original,
            "commit used the original OIDC token"
        );
    });
    assert_eq!(
        worker.gateway.starts(job),
        1,
        "refresh started a duplicate build"
    );
    let output = worker.output();
    for secret in [
        "fixture-access-",
        "obsrcap.fixture-",
        "initial-test-secret",
        "rotated-test-secret",
    ] {
        assert!(
            !output.contains(secret),
            "daemon output contained a credential"
        );
    }
}

const ENTERED_DRAIN: &str = "worker entered drain";
const REQUESTED_HOST_DRAIN: &str = "worker requested host drain";

fn assert_drain_events(worker: &Worker, expected: &[Value]) {
    let fields: Vec<_> = worker_events(worker, ENTERED_DRAIN)
        .into_iter()
        .map(|mut event| {
            assert_eq!(event["level"], "WARN", "{event}");
            event["fields"].take()
        })
        .collect();
    assert_eq!(fields.as_slice(), expected);
}

fn server_drain_event(reason: &str) -> Value {
    json!({"message": ENTERED_DRAIN, "source": "server", "reason": reason})
}

fn host_drain_event(reason: &str, slot: u32, job_id: u64) -> Value {
    json!({
        "message": ENTERED_DRAIN,
        "source": "host",
        "reason": reason,
        "slot": slot,
        "job_id": job_id,
        "attempt": 1,
    })
}

fn assert_host_drain_request(worker: &Worker, reason: &str, slot: u32, job_id: u64) {
    let fields = job_event(worker, REQUESTED_HOST_DRAIN, job_id, "WARN");
    assert_eq!(fields["reason"], reason);
    assert_eq!(fields["slot"], slot);
    assert_eq!(fields["attempt"], 1);
}

struct HeldCommit {
    entered: oneshot::Receiver<()>,
    reply: oneshot::Sender<Result<CommitResultStatus, Status>>,
}

impl HeldCommit {
    fn arm(worker: &Worker) -> Self {
        let (enter, entered) = oneshot::channel();
        let (reply, receive) = oneshot::channel();
        worker.gateway.script([CommitReply::Held {
            entered: enter,
            reply: receive,
        }]);
        Self { entered, reply }
    }

    async fn wait(&mut self) {
        within("draining job to start publication", &mut self.entered)
            .await
            .expect("held commit arrived");
    }

    fn accept(self) {
        self.reply
            .send(Ok(CommitResultStatus::Accepted))
            .expect("accept held publication");
    }
}

/// W9: draining withdraws capacity, rejects assignments and waits for publication.
#[tokio::test]
async fn rev1_drain_withdraws_capacity_and_waits_for_active_publication() {
    let mut worker = Worker::start(2, 120).await;
    let mut session = ready(&mut worker, 2).await;
    let build = begin(&worker, &mut session, 1).await;
    send_drain(&session, "fixture drain").await;
    assert_rev1_withdrawal(&mut session).await;
    let mut commit = HeldCommit::arm(&worker);
    build.finish();
    commit.wait().await;

    // The first reason wins among planned requests. A rejection while CommitResult
    // is blocked also proves the worker has neither exited nor reported completion.
    send_drain(&session, "duplicate server drain").await;
    session.send(ToWorker::AssignJob(assign(2, LEASE))).await;
    assert_completion(&mut session, 2, JobOutcome::Badhost, false).await;
    commit.accept();
    assert_completion(&mut session, 1, JobOutcome::Succeeded, true).await;
    assert_drain_exit(&mut worker, &mut session, true).await;
    worker.gateway.check_publication(1, 1, |calls| {
        manifest(calls[0], JobOutcome::Succeeded, SPEC_SUCCESS);
    });
    worker.gateway.check_publication(2, 0, |_| {});
    assert_drain_events(&worker, &[server_drain_event("fixture drain")]);
}

#[tokio::test]
async fn idle_server_drain_withdraws_capacity_before_request_eof() {
    let mut worker = Worker::start(1, 120).await;
    let mut session = ready(&mut worker, 1).await;
    send_drain(&session, "fixture\n idle \u{1b}drain").await;
    assert_rev1_withdrawal(&mut session).await;
    assert_drain_exit(&mut worker, &mut session, true).await;
    assert_drain_events(&worker, &[server_drain_event("fixture idle drain")]);
}

#[tokio::test]
async fn reconnect_preserves_drain_and_allows_active_publication() {
    let mut worker = Worker::start(2, 120).await;
    let mut session = ready(&mut worker, 2).await;
    let build = begin(&worker, &mut session, 1).await;
    send_drain(&session, "fixture drain").await;
    assert_rev1_withdrawal(&mut session).await;
    session.cut().await;

    let mut session = worker.connect().await;
    assert_eq!(
        session.hello.resume,
        [ResumeJob {
            job_id: 1,
            attempt: 1,
            lease_id: LEASE,
        }]
    );
    session.welcome().await;
    assert_rev1_withdrawal(&mut session).await;
    session
        .send(ToWorker::LeaseRenewed(renew(1, RENEWED)))
        .await;
    session.send(ToWorker::AssignJob(assign(2, LEASE))).await;
    assert_completion(&mut session, 2, JobOutcome::Badhost, false).await;
    build.finish();
    assert_completion(&mut session, 1, JobOutcome::Succeeded, true).await;
    assert_drain_exit(&mut worker, &mut session, true).await;
    worker.gateway.check_publication(1, 1, |calls| {
        assert_eq!(calls[0].request.lease_id, RENEWED);
        manifest(calls[0], JobOutcome::Succeeded, SPEC_SUCCESS);
    });
    worker.gateway.check_publication(2, 0, |_| {});
    assert_eq!(worker.gateway.starts(1), 1);
    assert_drain_events(&worker, &[server_drain_event("fixture drain")]);
}

#[tokio::test]
async fn host_drain_withdraws_capacity_and_a_later_server_drain_cannot_override_it() {
    let mut worker = Worker::start(2, 120).await;
    let mut session = ready(&mut worker, 2).await;
    let (active_slot, build) = start_drain_job(&worker, &mut session, 1).await;
    let blocked_slot = 1 - active_slot;
    worker.block_slot_initialization(blocked_slot);
    session.send(ToWorker::AssignJob(assign(2, LEASE))).await;
    assert_eq!(assert_started(&mut session, 2).await, blocked_slot);
    assert_rev1_withdrawal(&mut session).await;
    assert_completion(&mut session, 2, JobOutcome::Badhost, false).await;

    send_drain(&session, "late server drain").await;
    session.send(ToWorker::AssignJob(assign(3, LEASE))).await;
    assert_completion(&mut session, 3, JobOutcome::Badhost, false).await;
    build.finish();
    assert_completion(&mut session, 1, JobOutcome::Succeeded, true).await;
    assert_drain_exit(&mut worker, &mut session, false).await;
    worker.gateway.check_publication(1, 1, |_| {});
    worker.gateway.check_publication(2, 0, |_| {});
    worker.gateway.check_publication(3, 0, |_| {});
    assert_host_drain_request(&worker, "job_directory", blocked_slot, 2);
    assert_drain_events(
        &worker,
        &[host_drain_event("job_directory", blocked_slot, 2)],
    );
}

async fn start_drain_job(worker: &Worker, session: &mut Session, job: u64) -> (u32, Build) {
    session.send(ToWorker::AssignJob(assign(job, LEASE))).await;
    let slot = assert_started(session, job).await;
    (slot, worker.wait_build(slot).await)
}

#[tokio::test]
async fn first_host_fault_escalates_server_drain_and_duplicate_fault_preserves_it() {
    let mut worker = Worker::start(2, 120).await;
    let mut session = ready(&mut worker, 2).await;
    let (first_slot, first) = start_drain_job(&worker, &mut session, 1).await;
    let (second_slot, second) = start_drain_job(&worker, &mut session, 2).await;
    send_drain(&session, "fixture drain").await;
    assert_rev1_withdrawal(&mut session).await;

    for (job, slot, build) in [(1, first_slot, first), (2, second_slot, second)] {
        let mut commit = HeldCommit::arm(&worker);
        build.finish();
        commit.wait().await;
        // The manifest has already been staged. Only the subsequent removal
        // of the disposable directory should fail.
        worker.block_slot_cleanup(slot);
        commit.accept();
        assert_completion(&mut session, job, JobOutcome::Succeeded, true).await;
        worker.gateway.check_publication(job, 1, |calls| {
            manifest(calls[0], JobOutcome::Succeeded, SPEC_SUCCESS);
        });
        assert_host_drain_request(&worker, "slot_cleanup", slot, job);
    }
    assert_drain_exit(&mut worker, &mut session, false).await;
    assert_drain_events(&worker, &[server_drain_event("fixture drain")]);
}

#[tokio::test]
async fn upgrade_exits_and_reports_minimum_version_after_active_publication() {
    let mut worker = Worker::start(1, 120).await;
    let mut session = ready(&mut worker, 1).await;
    let build = begin(&worker, &mut session, 1).await;
    session
        .send(ToWorker::UpgradeRequired(UpgradeRequired {
            minimum_worker_version: "99.0.0".into(),
            message: "fixture upgrade".into(),
        }))
        .await;
    session.barrier().await;
    build.finish();
    within("attempt to finish during upgrade drain", async {
        loop {
            match session.next().await {
                FromWorker::Ready(_) => panic!("draining reported available build capacity"),
                FromWorker::JobFinished(finished) if finished.job_id == 1 => {
                    outcome(&finished, JobOutcome::Succeeded, true);
                    break;
                }
                _ => {}
            }
        }
    })
    .await;
    worker.gateway.check_publication(1, 1, |_| {});
    let exit = worker.exited().await;
    assert_eq!(exit.signal(), None, "upgrade should be an orderly exit");
    assert!(!exit.success(), "upgrade-required exit must be nonzero");
    assert!(
        worker.stderr().contains("99.0.0"),
        "minimum worker version absent from stderr"
    );
}

#[tokio::test]
async fn sigterm_drain_timeout_commits_only_badhost_log() {
    let mut worker = Worker::start(1, 120).await;
    let mut session = ready(&mut worker, 1).await;
    let build = begin(&worker, &mut session, 1).await;
    worker.terminate();
    outcome(&session.finished(1).await, JobOutcome::Badhost, true);
    build.wait_for_kill().await;
    worker.gateway.check_publication(1, 1, |calls| {
        manifest(calls[0], JobOutcome::Badhost, &["logfile"]);
    });
    assert!(
        worker.exited().await.success(),
        "SIGTERM should drain successfully"
    );
}
