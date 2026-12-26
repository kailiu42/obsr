#![cfg(feature = "testing")]

mod common;

use common::{DEADLINE, Fixture, assign, failed_result, heartbeat, reply, resume};
use obsr_db::build::jobs::{BuildJobState, NewYoctoBuildJob, PgBuildJobs};
use obsr_dispatcher::testing::{WORKER_BEARER, hello, rpc_request};
use obsr_model::yocto::{YoctoJobMode, YoctoJobSpec, YoctoSchemaVersion};
use obsr_proto::worker::v1::session_request::Message as Request;
use obsr_proto::worker::v1::session_response::Message as Reply;
use obsr_proto::worker::v1::{
    AssignJob, CancelMode, ExecutionClass, JobProgress, JobStarted, ResumeJob, YoctoBuildOutput,
};
use obsr_proto::{RESOURCE_PROTOCOL_REVISION, YOCTO_CAPABILITY, YOCTO_PROTOCOL_REVISION};
use tokio::time::timeout;
use tonic::Code;

#[tokio::test]
async fn progress_requires_both_negotiated_revision_three_and_the_exact_capability()
-> anyhow::Result<()> {
    let fixture = Fixture::start().await;
    let replica = fixture.replica(None).await;
    fixture.enqueue("package").await;
    for revision in [1, RESOURCE_PROTOCOL_REVISION, YOCTO_PROTOCOL_REVISION] {
        for (index, capability) in [None, Some("Yocto"), Some(YOCTO_CAPABILITY)]
            .into_iter()
            .enumerate()
        {
            let mut profile = hello(&format!("yocto-negotiation-{revision}-{index}"), 1);
            profile.protocol_revision = revision;
            profile.execution_class = ExecutionClass::Kvm.into();
            profile.capabilities = capability.into_iter().map(str::to_owned).collect();
            let (mut worker, welcome) = replica.connect(WORKER_BEARER, profile).await;
            assert_eq!(welcome.protocol_revision, revision);
            worker
                .send(Request::JobProgress(JobProgress {
                    job_id: 123,
                    attempt: 1,
                    lease_id: 2,
                    unit: "unassigned".into(),
                    sequence: 1,
                    completed: 1,
                    total: 2,
                }))
                .await?;
            if revision == YOCTO_PROTOCOL_REVISION && capability == Some(YOCTO_CAPABILITY) {
                // This frame is understood, but has no live assignment to update.
                assert_eq!(assign(&mut worker).await.job_name, "package");
            } else {
                assert_eq!(
                    timeout(DEADLINE, worker.recv())
                        .await?
                        .expect_err("worker must not send JobProgress without negotiation")
                        .code(),
                    Code::InvalidArgument,
                    "revision {revision}, capability {capability:?}"
                );
            }
        }
    }
    drop(replica);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn typed_jobs_cannot_enter_package_dispatch_or_resume_and_progress_cannot_renew()
-> anyhow::Result<()> {
    let fixture = Fixture::start().await;
    let mut tx = fixture.db().pool().begin().await?;
    let plan_digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".parse()?;
    let typed_id = PgBuildJobs
        .create_yocto(
            &mut tx,
            &fixture.jobs.epoch,
            NewYoctoBuildJob {
                target: &fixture.jobs.target,
                slot: 0,
                job_name: "yocto-batch",
                plan_digest: &plan_digest,
                task_spec: &YoctoJobSpec {
                    version: YoctoSchemaVersion::V1,
                    plan_id: 1,
                    mode: YoctoJobMode::Batch,
                    execution: Some(obsr_db::testing::yocto_execution()),
                    inputs: Vec::new(),
                    ignore_sstate: Vec::new(),
                },
                dispatch_score: 100.0,
            },
        )
        .await?;
    tx.commit().await?;
    let typed_id_wire = u64::try_from(typed_id.get())?;
    let package = fixture.enqueue("package").await;
    let replica = fixture.replica(None).await;
    let mut profile = hello("yocto", 2);
    profile.protocol_revision = YOCTO_PROTOCOL_REVISION + 1;
    profile.capabilities.push(YOCTO_CAPABILITY.into());
    profile.execution_class = ExecutionClass::Kvm.into();
    let (mut worker, welcome) = replica.connect(WORKER_BEARER, profile.clone()).await;
    assert_eq!(welcome.protocol_revision, YOCTO_PROTOCOL_REVISION);
    let original = assign(&mut worker).await;
    assert_eq!(original.job_id, u64::try_from(package.get())?);
    assert!(original.yocto_task.is_none());
    assert!(!original.buildinfo.is_empty());
    let forged_result = rpc_request(
        obsr_proto::worker::v1::CommitResultRequest {
            yocto_output: Some(YoctoBuildOutput {
                schema_version: 1,
                ..Default::default()
            }),
            ..failed_result(&original)
        },
        WORKER_BEARER,
        Some(&original.capability_token),
    )?;
    assert_eq!(
        timeout(DEADLINE, replica.rpc().commit_result(forged_result))
            .await?
            .expect_err("a package commit must not ignore a Yocto manifest")
            .code(),
        Code::PermissionDenied
    );
    // Even a capable worker cannot present a typed job with another live
    // lease and turn it into a resume.
    profile.resume = vec![
        ResumeJob {
            job_id: typed_id_wire,
            attempt: original.attempt,
            lease_id: original.lease_id,
        },
        resume(&original),
    ];
    let (mut successor, _) = replica.connect(WORKER_BEARER, profile).await;
    let Reply::CancelJob(discarded) = reply(&mut successor).await else {
        panic!("the gateway must discard the typed resume");
    };
    assert_eq!(discarded.job_id, typed_id_wire);
    assert_eq!(discarded.mode, i32::from(CancelMode::Discard));
    let Reply::LeaseRenewed(replaced) = reply(&mut successor).await else {
        panic!("the gateway must hand over the ordinary lease");
    };
    assert_eq!(replaced.job_id, original.job_id);
    assert_ne!(replaced.lease_id, original.lease_id);
    let current = AssignJob {
        lease_id: replaced.lease_id,
        lease_expires_at: replaced.lease_expires_at,
        ..original.clone()
    };
    successor
        .send(Request::JobStarted(JobStarted {
            job_id: current.job_id,
            attempt: current.attempt,
            slot: 0,
        }))
        .await?;
    fixture.advance_to_renewal(&current);
    for (job_id, lease_id) in [
        (typed_id_wire, original.lease_id),
        (original.job_id, original.lease_id),
        (current.job_id, current.lease_id),
    ] {
        successor
            .send(Request::JobProgress(JobProgress {
                job_id,
                attempt: current.attempt,
                lease_id,
                unit: "package".into(),
                sequence: 1,
                completed: 1,
                total: 2,
            }))
            .await?;
    }
    let next = fixture.enqueue("next-package").await;
    // Ready is processed after all progress frames. A progress-triggered
    // renewal or cancel would arrive ahead of this next assignment.
    assert_eq!(
        assign(&mut successor).await.job_id,
        u64::try_from(next.get())?
    );
    successor.send(heartbeat(&current)).await?;
    let Reply::LeaseRenewed(renewed) = reply(&mut successor).await else {
        panic!("the heartbeat, not the progress, must renew the live lease");
    };
    assert_eq!(renewed.lease_id, current.lease_id);

    let mut conn = fixture.db().pool().acquire().await?;
    let typed = PgBuildJobs
        .yocto_job(&mut conn, typed_id)
        .await?
        .expect("scheduled typed job still exists");
    assert_eq!(typed.state, BuildJobState::Scheduled);
    assert!(typed.lease_id.is_none());
    drop((conn, worker, successor, replica));
    fixture.close().await;
    Ok(())
}
