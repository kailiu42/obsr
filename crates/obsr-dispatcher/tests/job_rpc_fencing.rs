#![cfg(feature = "testing")]

mod common;

use common::{Fixture, Replica, assign, commit, reply, resume};
use obsr_db::build::jobs::{BuildJobRepository, BuildJobState, CancelMode, JobLease, PgBuildJobs};
use obsr_db::source::packages::{PackageRepository, PgPackages};
use obsr_db::source::projects::{PgProjects, ProjectRepository};
use obsr_db::source::revisions::{PgSources, SourceRepository};
use obsr_db::testing::{TestRedis, expire_build_job_lease};
use obsr_dispatcher::reaper;
use obsr_dispatcher::testing::{WORKER_BEARER, hello, rpc_request};
use obsr_model::xml::{self, BuildInfo};
use obsr_proto::worker::v1::session_response::Message;
use obsr_proto::worker::v1::{
    AssignJob, BeginUploadRequest, BeginUploadResponse, CommitResultStatus,
    ProjectCertificateGetRequest, ProjectCertificateGetResponse, ProjectPublicKeyGetRequest,
    ProjectPublicKeyGetResponse, ResolveInputsRequest, ResolveInputsResponse, StreamLogRequest,
};
use tonic::{Code, Request, Response, Status};

fn request<T>(body: T, token: &str) -> Request<T> {
    rpc_request(body, WORKER_BEARER, Some(token)).expect("valid worker RPC metadata")
}

async fn begin_upload(
    replica: &Replica,
    job: &AssignJob,
    token: &str,
) -> Result<Response<BeginUploadResponse>, Status> {
    replica
        .rpc()
        .begin_upload(request(
            BeginUploadRequest {
                job_id: job.job_id,
                attempt: job.attempt,
            },
            token,
        ))
        .await
}

async fn resolve_inputs(
    replica: &Replica,
    job: &AssignJob,
    token: &str,
) -> Result<Response<ResolveInputsResponse>, Status> {
    replica
        .rpc()
        .resolve_inputs(request(
            ResolveInputsRequest {
                job_id: job.job_id,
                attempt: job.attempt,
            },
            token,
        ))
        .await
}

async fn project_certificate(
    replica: &Replica,
    job: &AssignJob,
    token: &str,
) -> Result<Response<ProjectCertificateGetResponse>, Status> {
    replica
        .certificates()
        .get(request(
            ProjectCertificateGetRequest {
                job_id: job.job_id,
                attempt: job.attempt,
            },
            token,
        ))
        .await
}

async fn project_public_key(
    replica: &Replica,
    job: &AssignJob,
    token: &str,
) -> Result<Response<ProjectPublicKeyGetResponse>, Status> {
    replica
        .project_public_key()
        .get(request(
            ProjectPublicKeyGetRequest {
                job_id: job.job_id,
                attempt: job.attempt,
            },
            token,
        ))
        .await
}

async fn store_source_tree(fixture: &Fixture, job: &AssignJob) -> anyhow::Result<()> {
    let info: BuildInfo = xml::from_str(std::str::from_utf8(&job.buildinfo)?)?;
    let mut tx = fixture.db().pool().begin().await?;
    let project = PgProjects
        .get_by_name(
            &mut tx,
            info.project.as_ref().expect("fixture buildinfo project"),
        )
        .await?
        .expect("fixture project exists");
    let package = PgPackages
        .create(&mut tx, project.id, &job.job_name.parse()?)
        .await?;
    PgSources
        .put_tree(
            &mut tx,
            package.id,
            info.srcmd5.as_ref().expect("fixture buildinfo revision"),
            &[],
        )
        .await?;
    tx.commit().await?;
    Ok(())
}

#[tokio::test]
async fn reaping_fences_all_live_rpcs_before_redispatch() {
    let fixture = Fixture::start().await;
    let redis = TestRedis::start().await;
    let replica = fixture.replica(Some(redis.redis().clone())).await;
    let id = fixture.enqueue("reaped").await;
    let mut worker = replica.worker("reaped-worker", 1).await;
    let job = assign(&mut worker).await;
    let token = &job.capability_token;
    begin_upload(&replica, &job, token)
        .await
        .expect("a dispatched attempt may begin uploading");

    drop(worker);
    assert!(
        expire_build_job_lease(fixture.db().pool(), id)
            .await
            .expect("expire the assigned lease"),
        "the assignment must have a lease to expire",
    );
    let (leader, fence) = fixture.elect_reaper("reaper").await;
    reaper::tick(&replica.gateway, &fence)
        .await
        .expect("recover the expired assignment");
    let location = fixture.location(id).await;
    assert_eq!(location.state, BuildJobState::Scheduled);
    assert_eq!(location.job.attempt.get(), job.attempt);

    let inputs = resolve_inputs(&replica, &job, token)
        .await
        .expect_err("a reaped attempt must not resolve inputs");
    assert_eq!(inputs.code(), Code::FailedPrecondition);
    let certificate = project_certificate(&replica, &job, token)
        .await
        .expect_err("a reaped attempt must not resolve the project certificate");
    assert_eq!(certificate.code(), Code::FailedPrecondition);
    let key = project_public_key(&replica, &job, token)
        .await
        .expect_err("a reaped attempt must not resolve the project public key");
    assert_eq!(key.code(), Code::FailedPrecondition);
    let upload = begin_upload(&replica, &job, token)
        .await
        .expect_err("a reaped attempt must not begin an upload");
    assert_eq!(upload.code(), Code::FailedPrecondition);
    let chunk = StreamLogRequest {
        job_id: job.job_id,
        attempt: job.attempt,
        offset: 0,
        data: b"stale log".to_vec(),
    };
    let log = replica
        .rpc()
        .stream_log(request(tokio_stream::iter([chunk]), token))
        .await
        .expect_err("a reaped attempt must not open a log stream");
    assert_eq!(log.code(), Code::FailedPrecondition);

    let mut successor = replica.worker("redispatched-worker", 1).await;
    let replacement = assign(&mut successor).await;
    assert_eq!(replacement.job_id, job.job_id);
    assert!(replacement.attempt > job.attempt);
    let stale = project_certificate(&replica, &job, token)
        .await
        .expect_err("a superseded attempt must not resolve the project certificate");
    assert_eq!(stale.code(), Code::FailedPrecondition);
    assert_eq!(stale.message(), "job attempt is no longer current");
    let stale = project_public_key(&replica, &job, token)
        .await
        .expect_err("a superseded attempt must not resolve the project public key");
    assert_eq!(stale.code(), Code::FailedPrecondition);
    assert_eq!(stale.message(), "job attempt is no longer current");

    drop((successor, leader, replica));
    redis.close().await;
    fixture.close().await;
}

#[tokio::test]
async fn resuming_fences_the_old_lease_but_accepts_the_replacement() -> anyhow::Result<()> {
    let fixture = Fixture::start().await;
    let first = fixture.replica(None).await;
    let second = fixture.replica(None).await;
    fixture.enqueue("resumed").await;
    let mut worker = first.worker("resumed-worker", 1).await;
    let job = assign(&mut worker).await;
    store_source_tree(&fixture, &job).await?;

    let mut reconnecting = hello("resumed-worker", 1);
    reconnecting.resume.push(resume(&job));
    let (mut successor, _) = second.connect(WORKER_BEARER, reconnecting).await;
    let Message::LeaseRenewed(replacement) = reply(&mut successor).await else {
        panic!("the returning worker must receive a replacement lease");
    };
    assert_eq!(
        (replacement.job_id, replacement.attempt),
        (job.job_id, job.attempt)
    );
    assert_ne!(replacement.lease_id, job.lease_id);

    let upload = begin_upload(&first, &job, &job.capability_token)
        .await
        .expect_err("the superseded lease must not begin an upload");
    assert_eq!(upload.code(), Code::FailedPrecondition);
    let inputs = resolve_inputs(&first, &job, &job.capability_token)
        .await
        .expect_err("the superseded lease must not resolve inputs");
    assert_eq!(inputs.code(), Code::FailedPrecondition);
    let certificate = project_certificate(&first, &job, &job.capability_token)
        .await
        .expect_err("the superseded lease must not resolve the project certificate");
    assert_eq!(certificate.code(), Code::FailedPrecondition);
    let key = project_public_key(&first, &job, &job.capability_token)
        .await
        .expect_err("the superseded lease must not resolve the project public key");
    assert_eq!(key.code(), Code::FailedPrecondition);

    begin_upload(&second, &job, &replacement.capability_token)
        .await
        .expect("the replacement lease may begin uploading");
    resolve_inputs(&second, &job, &replacement.capability_token)
        .await
        .expect("the replacement lease may resolve inputs");
    let missing = project_certificate(&second, &job, &replacement.capability_token)
        .await
        .expect_err(
            "the replacement lease reaches the certificate lookup, but no key is installed",
        );
    assert_eq!(missing.code(), Code::NotFound);
    let missing = project_public_key(&second, &job, &replacement.capability_token)
        .await
        .expect_err("the replacement lease reaches the empty public key lookup");
    assert_eq!(missing.code(), Code::NotFound);

    drop((successor, worker, first, second));
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn kill_allows_log_upload_and_the_failed_result_can_be_retried() -> anyhow::Result<()> {
    let fixture = Fixture::start().await;
    let replica = fixture.replica(None).await;
    let id = fixture.enqueue("killed").await;
    let mut worker = replica.worker("killed-worker", 1).await;
    let job = assign(&mut worker).await;
    let lease = JobLease::from_wire(job.job_id, job.attempt, job.lease_id)?;
    let mut tx = fixture.db().pool().begin().await?;
    PgBuildJobs.mark_started(&mut tx, lease).await?;
    tx.commit().await?;

    fixture.cancel(&job, CancelMode::Kill).await;
    let location = fixture.location(id).await;
    assert_eq!(location.state, BuildJobState::Building);
    assert_eq!(location.cancel_mode, Some(CancelMode::Kill));
    begin_upload(&replica, &job, &job.capability_token)
        .await
        .expect("the cancelled worker may upload its final logfile");
    let missing = project_public_key(&replica, &job, &job.capability_token)
        .await
        .expect_err("the cancelled but live lease reaches the empty public key lookup");
    assert_eq!(missing.code(), Code::NotFound);

    let result = commit(&replica, &job)
        .await
        .expect("the cancelled worker may publish a failed result");
    assert_eq!(result.status, CommitResultStatus::Accepted as i32);
    let key = project_public_key(&replica, &job, &job.capability_token)
        .await
        .expect_err("a completed attempt must not resolve the project public key");
    assert_eq!(key.code(), Code::FailedPrecondition);
    let retry = commit(&replica, &job)
        .await
        .expect("an identical commit may retry after the job loses its lease");
    assert_eq!(retry.status, CommitResultStatus::AlreadyCommitted as i32);

    drop((worker, replica));
    fixture.close().await;
    Ok(())
}
