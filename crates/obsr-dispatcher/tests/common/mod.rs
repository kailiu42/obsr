#![allow(
    dead_code,
    reason = "integration binaries use different parts of the shared fixture"
)]

use std::sync::Arc;
use std::time::Duration;

use obsr_config::components::DispatcherSettings;
use obsr_db::build::ReaperEpoch;
use obsr_db::build::jobs::{BuildJobRepository, CancelMode, JobLease, JobLocation, PgBuildJobs};
use obsr_db::leader::{LeaderElector, Leadership};
use obsr_db::pool::Db;
use obsr_db::redis::Redis;
use obsr_db::testing::TestDb;
use obsr_dispatcher::liveness::RedisLiveness;
use obsr_dispatcher::testing::{
    FakeWorker, JobFixture, Loopback, WORKER_BEARER, gateway, hello, rpc_request, settings,
};
use obsr_dispatcher::{Clock, Gateway, ManualClock};
use obsr_model::types::JobId;
use obsr_proto::worker::v1::project_certificate_client::ProjectCertificateClient;
use obsr_proto::worker::v1::project_public_key_client::ProjectPublicKeyClient;
use obsr_proto::worker::v1::session_request::Message as WorkerMessage;
use obsr_proto::worker::v1::session_response::Message as Reply;
use obsr_proto::worker::v1::worker_gateway_client::WorkerGatewayClient;
use obsr_proto::worker::v1::{
    AssignJob, CommitResultRequest, CommitResultResponse, Heartbeat, Hello, JobOutcome, Ready,
    ResumeJob, SlotState, SlotStatus, Welcome,
};
use time::OffsetDateTime;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use tonic::Status;
use tonic::transport::Channel;

pub const DEADLINE: Duration = Duration::from_secs(5);

pub struct Fixture {
    pub test: TestDb,
    pub jobs: JobFixture,
    pub clock: Arc<ManualClock>,
}

impl Fixture {
    pub async fn start() -> Self {
        let test = TestDb::start().await;
        let jobs = JobFixture::seed(test.db())
            .await
            .expect("seed dispatcher project");
        let clock = Arc::new(ManualClock::new(OffsetDateTime::now_utc()));
        Self { test, jobs, clock }
    }

    pub fn db(&self) -> &Db {
        self.test.db()
    }

    pub async fn enqueue(&self, package: &str) -> JobId {
        self.jobs
            .enqueue(package, false)
            .await
            .expect("schedule test job")
    }

    pub async fn replica(&self, redis: Option<Redis>) -> Replica {
        self.start_replica(self.db().clone(), settings(), redis)
            .await
    }

    pub async fn replica_with(&self, db: Db, settings: DispatcherSettings) -> Replica {
        self.start_replica(db, settings, None).await
    }

    pub async fn start_replica(
        &self,
        db: Db,
        settings: DispatcherSettings,
        redis: Option<Redis>,
    ) -> Replica {
        let live = Arc::new(RedisLiveness::new(redis.clone()));
        let gateway = gateway(
            db,
            redis,
            settings,
            self.clock.clone(),
            live,
            CancellationToken::new(),
        )
        .await
        .expect("connect the dispatcher replica to PostgreSQL");
        let loopback = Loopback::start(gateway.clone())
            .await
            .expect("serve the loopback gateway");
        Replica { gateway, loopback }
    }

    pub async fn location(&self, id: JobId) -> JobLocation {
        let mut conn = self
            .db()
            .pool()
            .acquire()
            .await
            .expect("acquire PostgreSQL connection");
        PgBuildJobs
            .locate(&mut conn, id)
            .await
            .expect("locate test job")
            .expect("test job exists")
    }

    pub async fn cancel(&self, assignment: &AssignJob, mode: CancelMode) {
        let lease = JobLease::from_wire(assignment.job_id, assignment.attempt, assignment.lease_id)
            .expect("valid assigned lease");
        let mut tx = self
            .db()
            .pool()
            .begin()
            .await
            .expect("start cancellation transaction");
        PgBuildJobs
            .cancel(&mut tx, &self.jobs.epoch, lease.job, mode)
            .await
            .expect("cancel test job");
        tx.commit().await.expect("commit cancellation");
    }

    pub async fn elect_reaper(&self, name: &str) -> (Leadership, ReaperEpoch) {
        let leader = LeaderElector::new(self.db())
            .acquire(ReaperEpoch::ELECTION_NAME, name)
            .await
            .expect("elect reaper")
            .expect("the previous reaper released the election");
        let fence = ReaperEpoch {
            epoch: leader.epoch(),
        };
        (leader, fence)
    }

    pub fn advance_to_renewal(&self, assignment: &AssignJob) {
        let deadline = OffsetDateTime::from_unix_timestamp(
            i64::try_from(assignment.lease_expires_at).expect("valid lease deadline"),
        )
        .expect("lease deadline is representable");
        let halfway = time::Duration::try_from(settings().lease_duration.as_std() / 2)
            .expect("valid half-lease duration");
        let advance = (deadline - halfway - self.clock.now())
            .try_into()
            .unwrap_or_default();
        self.clock.advance(advance);
    }

    pub fn advance_past_heartbeat_ttl(&self) {
        self.clock
            .advance(settings().heartbeat_ttl.as_std() + Duration::from_secs(1));
    }

    pub async fn close(self) {
        drop(self.jobs);
        self.test.close().await;
    }
}

pub struct Replica {
    pub gateway: Gateway,
    loopback: Loopback,
}

impl Replica {
    pub fn rpc(&self) -> WorkerGatewayClient<Channel> {
        self.loopback.client()
    }

    pub fn certificates(&self) -> ProjectCertificateClient<Channel> {
        self.loopback.certificates()
    }

    pub fn project_public_key(&self) -> ProjectPublicKeyClient<Channel> {
        self.loopback.project_public_key()
    }

    pub async fn worker(&self, worker: &str, slots: u32) -> FakeWorker {
        self.connect(WORKER_BEARER, hello(worker, slots)).await.0
    }

    pub async fn connect(&self, bearer: &str, hello: Hello) -> (FakeWorker, Welcome) {
        let mut worker = timeout(
            DEADLINE,
            FakeWorker::connect(&mut self.rpc(), bearer, hello),
        )
        .await
        .expect("gateway responded to Hello in time")
        .expect("gateway accepted worker session");
        let Reply::Welcome(welcome) = reply(&mut worker).await else {
            panic!("the gateway must send Welcome before any other control message");
        };
        (worker, welcome)
    }
}

pub async fn reply(worker: &mut FakeWorker) -> Reply {
    timeout(DEADLINE, worker.recv())
        .await
        .expect("gateway responded in time")
        .expect("worker session remains open")
        .expect("gateway sent a control message")
}

pub async fn assign(worker: &mut FakeWorker) -> AssignJob {
    worker
        .send(WorkerMessage::Ready(Ready {
            free_slots: 1,
            free: None,
        }))
        .await
        .expect("send Ready");
    assigned(worker).await
}

pub async fn assigned(worker: &mut FakeWorker) -> AssignJob {
    let Reply::AssignJob(assignment) = reply(worker).await else {
        panic!("expected the gateway to assign a job");
    };
    assignment
}

pub fn resume(assignment: &AssignJob) -> ResumeJob {
    ResumeJob {
        job_id: assignment.job_id,
        attempt: assignment.attempt,
        lease_id: assignment.lease_id,
    }
}

pub fn heartbeat(assignment: &AssignJob) -> WorkerMessage {
    WorkerMessage::Heartbeat(Heartbeat {
        slots: vec![SlotStatus {
            slot: 0,
            state: SlotState::Busy as i32,
            job_id: assignment.job_id,
            attempt: assignment.attempt,
        }],
    })
}

pub fn failed_result(assignment: &AssignJob) -> CommitResultRequest {
    CommitResultRequest {
        job_id: assignment.job_id,
        attempt: assignment.attempt,
        lease_id: assignment.lease_id,
        outcome: JobOutcome::Failed as i32,
        files: Vec::new(),
        telemetry: None,
        boot_failure: None,
        yocto_output: None,
    }
}

pub async fn commit(
    replica: &Replica,
    assignment: &AssignJob,
) -> Result<CommitResultResponse, Status> {
    let request = rpc_request(
        failed_result(assignment),
        WORKER_BEARER,
        Some(&assignment.capability_token),
    )
    .expect("valid commit metadata");
    timeout(DEADLINE, replica.rpc().commit_result(request))
        .await
        .expect("commit RPC responded in time")
        .map(tonic::Response::into_inner)
}
