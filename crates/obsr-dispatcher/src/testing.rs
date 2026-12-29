//! Real database and loopback gRPC fixtures for dispatcher tests.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::net::Ipv4Addr;
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context;
use obsr_config::components::DispatcherSettings;
use obsr_db::auth::users::{OidcIdentity, PgUsers, UserProfile, UserRepository};
use obsr_db::build::jobs::{
    BuildJobRepository, CommitStatus, JobAttempt, JobLease, NewBuildJob, PgBuildJobs, ResultFile,
    YoctoCommit,
};
use obsr_db::build::{BuildError, ReaperEpoch, SchedulerEpoch, Target, policies, resolve_target};
use obsr_db::leader::{LeaderElector, Leadership};
use obsr_db::pool::Db;
use obsr_db::redis::Redis;
use obsr_db::source::meta::{ProjectMetaChildren, RepositorySpec};
use obsr_db::source::packages::{PackageRepository, PgPackages};
use obsr_db::source::projects::{PgProjects, ProjectMetaSpec, ProjectRepository};
use obsr_db::storage::{
    NewStorageShard, PgStorageShards, ShardDefault, ShardKind, StorageShardRepository,
};
use obsr_model::scc::ArtifactRef;
use obsr_model::types::{
    Arch, FileName, JobId, Md5, MultibuildName, ProjectName, Prpa, RepoName, ResourcePolicy,
};
use obsr_proto::MAX_MESSAGE_BYTES;
use obsr_proto::capability::CAPABILITY_METADATA_KEY;
use obsr_proto::worker::v1::project_certificate_client::ProjectCertificateClient;
use obsr_proto::worker::v1::project_public_key_client::ProjectPublicKeyClient;
use obsr_proto::worker::v1::worker_gateway_client::WorkerGatewayClient;
use obsr_proto::worker::v1::{
    Hardware, Hello, SessionRequest, SessionResponse, session_request, session_response,
};
use obsr_storage_client::ShardId;
use obsr_storage_client::scc::FixedInput;
use obsr_storage_client::v1::{CommitRequest, CommitResponse};
use tokio::net::TcpListener;
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::sync::CancellationToken;
use tonic::metadata::{MetadataMap, errors::InvalidMetadataValue};
use tonic::transport::{Channel, Endpoint};
use tonic::{Request, Status, Streaming};

use crate::auth::{Authenticator, Identity};
use crate::liveness::{Heartbeat, HeartbeatDocument, Liveness, Readiness};
use crate::upload::ResultCommitter;
use crate::{Clock, Gateway, GatewayDependencies, capability, server, unavailable};

const ARCH: &str = "x86_64";
const PROJECT: &str = "Test";
const REPOSITORY: &str = "standard";
const SRCMD5: &str = "0123456789abcdef0123456789abcdef";
const META_MD5: &str = "900150983cd24fb0d6963f7d28e17f72";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Bearer for the primary test worker pool.
pub const WORKER_BEARER: &str = "fixture-worker";
/// Bearer with the worker role, but from a different OIDC subject.
pub const OTHER_WORKER_BEARER: &str = "fixture-other-worker";
/// Valid fixture bearer without the worker role.
pub const ROLELESS_BEARER: &str = "fixture-roleless";

/// Deterministic authentication for loopback tests.
pub struct StaticAuthenticator {
    clock: Arc<dyn Clock>,
}

impl StaticAuthenticator {
    /// Issues fixture identities relative to this clock.
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self { clock }
    }
}

impl fmt::Debug for StaticAuthenticator {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StaticAuthenticator")
            .finish_non_exhaustive()
    }
}

#[tonic::async_trait]
impl Authenticator for StaticAuthenticator {
    async fn authenticate(&self, metadata: &MetadataMap) -> Result<Identity, Status> {
        let bearer = metadata
            .get("authorization")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "));
        let subject = match bearer {
            Some(WORKER_BEARER) => "fixture-primary-pool",
            Some(OTHER_WORKER_BEARER) => "fixture-other-pool",
            Some(ROLELESS_BEARER) => return Err(Status::permission_denied("worker role required")),
            _ => return Err(Status::unauthenticated("invalid worker bearer")),
        };
        Ok(Identity {
            subject: subject.into(),
            expires_at: self.clock.now() + time::Duration::hours(1),
        })
    }
}

/// Commits to the authoritative job repository without a staging volume.
#[derive(Debug, Clone)]
pub struct PgDirectCommitter(Db);

impl PgDirectCommitter {
    /// Uses the same PostgreSQL commit as the repository storage service.
    pub fn new(db: Db) -> Self {
        Self(db)
    }
}

#[tonic::async_trait]
impl ResultCommitter for PgDirectCommitter {
    async fn scc_inputs(
        &self,
        _shard: ShardId,
        _actual: &ArtifactRef,
    ) -> Result<Vec<FixedInput>, Status> {
        Err(Status::unavailable("no repository storage is configured"))
    }

    async fn followup_metadata(
        &self,
        _shard: ShardId,
        _job: JobAttempt,
        _capability: &str,
    ) -> Result<BTreeMap<FileName, Md5>, Status> {
        Err(Status::unavailable("no staging volume is configured"))
    }

    async fn commit_result(
        &self,
        shard: ShardId,
        job: JobAttempt,
        result: &CommitRequest,
    ) -> Result<CommitResponse, Status> {
        let manifest: Vec<_> = result
            .files
            .iter()
            .map(|file| ResultFile {
                name: file.name.clone(),
                size: file.size,
                sha256: file.sha256.clone(),
                md5: file.md5.clone(),
            })
            .collect();
        let mut tx = self.0.pool().begin().await.map_err(unavailable)?;
        let lease = JobLease {
            job,
            lease_id: result.lease_id,
        };
        let typed = PgBuildJobs
            .yocto_job(&mut tx, job.id)
            .await
            .map_err(unavailable)?
            .is_some();
        let status = if typed {
            PgBuildJobs
                .commit_yocto_result(
                    &mut tx,
                    shard.0,
                    lease,
                    YoctoCommit {
                        outcome: &result.outcome,
                        manifest: &manifest,
                        output: result.yocto_output.as_ref(),
                        telemetry: result.telemetry.clone(),
                        resolution: result.resolution.clone(),
                    },
                )
                .await
        } else {
            PgBuildJobs
                .commit_result_with_telemetry(
                    &mut tx,
                    lease,
                    &result.outcome,
                    &manifest,
                    result.telemetry.clone(),
                    result.resolution.clone(),
                )
                .await
        }
        .map_err(|error| match error {
            BuildError::Fenced | BuildError::Conflict => {
                Status::failed_precondition("attempt or lease no longer accepts this result")
            }
            BuildError::InvalidInput if typed => {
                Status::invalid_argument("invalid Yocto result manifest")
            }
            error => unavailable(error),
        })?;
        tx.commit().await.map_err(unavailable)?;
        Ok(match status {
            CommitStatus::Accepted => CommitResponse::Accepted,
            CommitStatus::Requeued => CommitResponse::Requeued,
            CommitStatus::AlreadyCommitted => CommitResponse::AlreadyCommitted,
        })
    }
}

/// In-memory heartbeat store with injectable service loss.
#[derive(Debug)]
pub struct FaultLiveness {
    // None represents an outage and discards all previously recorded heartbeats.
    documents: Mutex<Option<HashMap<String, HeartbeatDocument>>>,
}

impl Default for FaultLiveness {
    fn default() -> Self {
        Self::new()
    }
}

impl FaultLiveness {
    /// Starts with an empty, available heartbeat store.
    pub fn new() -> Self {
        Self {
            documents: Mutex::new(Some(HashMap::new())),
        }
    }

    /// Drops all heartbeats and makes the store unavailable.
    pub fn lose(&self) {
        *self.documents.lock().expect("fixture heartbeat lock") = None;
    }

    /// Brings the store back without restoring lost heartbeats.
    pub fn recover(&self) {
        self.documents
            .lock()
            .expect("fixture heartbeat lock")
            .get_or_insert_with(HashMap::new);
    }
}

#[tonic::async_trait]
impl Liveness for FaultLiveness {
    async fn record(
        &self,
        worker: &str,
        readiness: Readiness<'_>,
        assignments: &[(JobLease, i64)],
    ) {
        if let Some(documents) = self
            .documents
            .lock()
            .expect("fixture heartbeat lock")
            .as_mut()
        {
            documents.insert(
                worker.into(),
                HeartbeatDocument::new(readiness, assignments),
            );
        }
    }

    async fn heartbeat(&self, worker: &str) -> Heartbeat {
        let documents = self.documents.lock().expect("fixture heartbeat lock");
        match documents.as_ref() {
            Some(documents) => documents
                .get(worker)
                .cloned()
                .map_or(Heartbeat::Missing, Heartbeat::Present),
            None => Heartbeat::Unavailable,
        }
    }
}

/// Builds a gateway without a background reaper, so tests can drive its ticks.
pub async fn gateway(
    db: Db,
    redis: Option<Redis>,
    settings: DispatcherSettings,
    clock: Arc<dyn Clock>,
    live: Arc<dyn Liveness>,
    shutdown: CancellationToken,
) -> anyhow::Result<Gateway> {
    let (signer, keys) = capability::test_keys();
    let dependencies = GatewayDependencies {
        auth: Arc::new(StaticAuthenticator::new(clock.clone())),
        signer,
        keys,
        committer: Arc::new(PgDirectCommitter::new(db.clone())),
        clock,
        live,
    };
    Gateway::new(settings, db, redis, dependencies, shutdown).await
}

/// Runs one leader reservation pass without waiting for its timer.
///
/// # Errors
/// Returns a repository error or a fenced leadership token.
pub async fn maintain_reservations(
    gateway: &Gateway,
    fence: &ReaperEpoch,
) -> Result<(), BuildError> {
    crate::reservations::maintain(gateway, fence, Duration::from_secs(15)).await
}

/// Drops cancel notifications on a fixture without changing the database or heartbeat path.
pub fn suppress_cancel_hints(gateway: &Gateway) {
    gateway.0.claims.suppress_cancel_hints();
}

/// Returns the gates and counters for this replica's claim coordinators.
pub fn lane_hooks(gateway: &Gateway) -> &LaneHooks {
    &gateway.0.claims.test_hooks
}

/// Coordinates a single test driver with the replica's claim lanes.
#[derive(Debug, Default)]
pub struct LaneHooks {
    before_batch: Gate,
    after_claim: Gate,
    requests: AtomicUsize,
    batches: AtomicUsize,
    scans: AtomicUsize,
    claimability_checks: AtomicUsize,
    changed: Notify,
}

impl LaneHooks {
    /// Stops the next batch before collecting the other pending requests.
    ///
    /// # Panics
    /// Panics if a gate is already armed at this point.
    pub fn hold_next_batch(&self) -> LaneHold {
        self.before_batch.arm()
    }

    /// Stops the next successful claim after commit but before replying to the session.
    ///
    /// # Panics
    /// Panics if a gate is already armed at this point.
    pub fn hold_next_claim(&self) -> LaneHold {
        self.after_claim.arm()
    }

    /// Waits until the sessions have enqueued at least this many lane requests.
    pub async fn wait_for_requests(&self, count: usize) {
        self.wait_for(&self.requests, count).await;
    }

    /// Waits until the lanes have answered at least this many batches.
    pub async fn wait_for_batches(&self, count: usize) {
        self.wait_for(&self.batches, count).await;
    }

    /// Returns the counts of claim scans and claimability checks, respectively.
    pub fn scan_counts(&self) -> (usize, usize) {
        (
            self.scans.load(Ordering::Relaxed),
            self.claimability_checks.load(Ordering::Relaxed),
        )
    }

    /// Returns the counts of queued requests and completed batches, respectively.
    pub fn batch_counts(&self) -> (usize, usize) {
        (
            self.requests.load(Ordering::Acquire),
            self.batches.load(Ordering::Acquire),
        )
    }

    async fn wait_for(&self, counter: &AtomicUsize, count: usize) {
        while counter.load(Ordering::Acquire) < count {
            self.changed.notified().await;
        }
    }

    pub(crate) async fn before_batch(&self) {
        self.before_batch.hit().await;
    }

    pub(crate) async fn after_claim(&self) {
        self.after_claim.hit().await;
    }

    pub(crate) fn record_request(&self) {
        self.requests.fetch_add(1, Ordering::Release);
        self.changed.notify_one();
    }

    pub(crate) fn record_batch(&self) {
        self.batches.fetch_add(1, Ordering::Release);
        self.changed.notify_one();
    }

    pub(crate) fn record_scan(&self) {
        self.scans.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_has_claimable(&self) {
        self.claimability_checks.fetch_add(1, Ordering::Relaxed);
    }
}

#[derive(Debug, Default)]
struct Gate(Mutex<Option<GateWait>>);

#[derive(Debug)]
struct GateWait {
    entered: oneshot::Sender<()>,
    release: oneshot::Receiver<()>,
}

impl Gate {
    fn arm(&self) -> LaneHold {
        let (entered, wait) = oneshot::channel();
        let (release, resume) = oneshot::channel();
        let mut gate = self.0.lock().expect("claim lane gate poisoned");
        assert!(gate.is_none(), "claim lane gate already armed");
        *gate = Some(GateWait {
            entered,
            release: resume,
        });
        LaneHold {
            entered: wait,
            release,
        }
    }

    async fn hit(&self) {
        let gate = self.0.lock().expect("claim lane gate poisoned").take();
        if let Some(gate) = gate {
            let _ = gate.entered.send(());
            let _ = gate.release.await;
        }
    }
}

/// Holds a lane at one test barrier. Dropping it also unblocks the lane on failure.
#[derive(Debug)]
pub struct LaneHold {
    entered: oneshot::Receiver<()>,
    release: oneshot::Sender<()>,
}

impl LaneHold {
    /// Waits until the lane has reached the barrier.
    ///
    /// # Panics
    /// Panics if the gateway drops the barrier before reaching it.
    pub async fn entered(&mut self) {
        (&mut self.entered)
            .await
            .expect("claim lane discarded its test gate");
    }

    /// Unblocks the lane.
    pub fn release(self) {
        let _ = self.release.send(());
    }
}

/// Uses default dispatcher settings and the built-in test capability keys.
pub fn settings() -> DispatcherSettings {
    serde_json::from_value(serde_json::json!({
        "listen": "127.0.0.1:0",
        "capability": {
            "signing_kid": "fixture",
            "signing_key": "injected by testing::gateway",
            "verification_keys": [{"kid": "fixture", "public_key_file": "unused.pem"}]
        }
    }))
    .expect("valid dispatcher fixture settings")
}

/// Returns a revision-1 x86_64 KVM worker with the requested slot count.
pub fn hello(worker: &str, slots: u32) -> Hello {
    Hello {
        worker_id: worker.into(),
        pool: "fixture".into(),
        hostarch: ARCH.into(),
        buildarch: vec![ARCH.into()],
        hardware: Some(Hardware {
            processors: slots,
            jobs: slots,
            ..Hardware::default()
        }),
        sandbox: "kvm".into(),
        worker_version: "1.0".into(),
        protocol_revision: 1,
        slots,
        ..Hello::default()
    }
}

/// Creates a request using the selected OIDC and optional capability metadata.
pub fn rpc_request<T>(
    body: T,
    bearer: &str,
    capability: Option<&str>,
) -> Result<Request<T>, InvalidMetadataValue> {
    let mut request = Request::new(body);
    request
        .metadata_mut()
        .insert("authorization", format!("Bearer {bearer}").parse()?);
    if let Some(capability) = capability {
        request
            .metadata_mut()
            .insert(CAPABILITY_METADATA_KEY, capability.parse()?);
    }
    Ok(request)
}

/// A gateway serving its production gRPC implementation on an ephemeral TCP port.
#[derive(Debug)]
pub struct Loopback {
    channel: Channel,
    shutdown: CancellationToken,
    task: JoinHandle<anyhow::Result<()>>,
}

impl Loopback {
    /// Binds the listener, starts the server and connects a real gRPC channel.
    pub async fn start(gateway: Gateway) -> anyhow::Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let endpoint = Endpoint::from_shared(format!("http://{}", listener.local_addr()?))?;
        let shutdown = gateway.0.shutdown.clone();
        let task = tokio::spawn(server::serve(gateway, listener));
        let channel = match endpoint.connect_timeout(CONNECT_TIMEOUT).connect().await {
            Ok(channel) => channel,
            Err(error) => {
                shutdown.cancel();
                task.abort();
                return Err(error.into());
            }
        };
        Ok(Self {
            channel,
            shutdown,
            task,
        })
    }

    /// Opens a client on this replica's channel.
    pub fn client(&self) -> WorkerGatewayClient<Channel> {
        WorkerGatewayClient::new(self.channel.clone())
            .max_decoding_message_size(MAX_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_MESSAGE_BYTES)
    }

    /// Opens a project certificate client on the same worker channel.
    pub fn certificates(&self) -> ProjectCertificateClient<Channel> {
        ProjectCertificateClient::new(self.channel.clone())
    }

    /// Opens a project public key client on the same worker channel.
    pub fn project_public_key(&self) -> ProjectPublicKeyClient<Channel> {
        ProjectPublicKeyClient::new(self.channel.clone())
    }
}

impl Drop for Loopback {
    fn drop(&mut self) {
        self.shutdown.cancel();
        self.task.abort();
    }
}

/// A scripted worker stream; test code decides what to acknowledge and when.
#[derive(Debug)]
pub struct FakeWorker {
    send: mpsc::Sender<SessionRequest>,
    receive: Streaming<SessionResponse>,
}

impl FakeWorker {
    /// Sends Hello and keeps the outbound stream open. Welcome isn't consumed here.
    pub async fn connect(
        client: &mut WorkerGatewayClient<Channel>,
        bearer: &str,
        hello: Hello,
    ) -> Result<Self, Status> {
        let (send, receive) = mpsc::channel(8);
        let request = rpc_request(ReceiverStream::new(receive), bearer, None)
            .map_err(|_| Status::invalid_argument("invalid worker metadata"))?;
        let hello = SessionRequest {
            message: Some(session_request::Message::Hello(hello)),
        };
        send.send(hello)
            .await
            .map_err(|_| Status::unavailable("worker request stream closed"))?;
        let receive = client.session(request).await?.into_inner();
        Ok(Self { send, receive })
    }

    /// Enqueues a worker message on the RPC stream.
    pub async fn send(&self, message: session_request::Message) -> Result<(), Status> {
        self.send
            .send(SessionRequest {
                message: Some(message),
            })
            .await
            .map_err(|_| Status::unavailable("worker request stream closed"))
    }

    /// Receives the next protocol message, or `None` when the server closes normally.
    pub async fn recv(&mut self) -> Result<Option<session_response::Message>, Status> {
        self.receive
            .message()
            .await?
            .map(|reply| {
                reply
                    .message
                    .ok_or_else(|| Status::data_loss("empty gateway reply"))
            })
            .transpose()
    }
}

/// A minimal real project and scheduler epoch for creating dispatcher jobs.
#[derive(Debug)]
pub struct JobFixture {
    db: Db,
    _leader: Leadership,
    project_id: i64,
    /// The assigned x86_64 build target.
    pub target: Target,
    /// The repository storage shard ID.
    pub repo_shard_id: i64,
    /// The live scheduler epoch for writes to the fixture's architecture.
    pub epoch: SchedulerEpoch,
}

impl JobFixture {
    /// Seeds the project and storage shards using data-layer APIs.
    pub async fn seed(db: &Db) -> anyhow::Result<Self> {
        let project_name: ProjectName = PROJECT.parse()?;
        let repository_name: RepoName = REPOSITORY.parse()?;
        let leader = LeaderElector::new(db)
            .acquire("scheduler:x86_64", "dispatcher-fixture")
            .await?
            .context("fixture scheduler lock already held")?;
        let arch: Arch = ARCH.parse()?;
        let epoch = SchedulerEpoch {
            epoch: leader.epoch(),
            arch,
        };
        let mut tx = db.pool().begin().await?;
        for (kind, name) in [(ShardKind::Src, "source"), (ShardKind::Repo, "repository")] {
            PgStorageShards
                .register_shard(
                    &mut tx,
                    NewStorageShard {
                        kind,
                        name,
                        internal_url: "http://storage.test",
                        external_url: "https://storage.test",
                        default: ShardDefault::Promote,
                    },
                )
                .await?;
        }
        let project = PgProjects.create(&mut tx, &project_name).await?;
        PgProjects
            .replace_meta(
                &mut tx,
                project.id,
                &ProjectMetaSpec {
                    children: ProjectMetaChildren {
                        repositories: vec![RepositorySpec {
                            name: repository_name.clone(),
                            rebuild: None,
                            block: None,
                            linked_build: None,
                            paths: Vec::new(),
                            architectures: vec![epoch.arch.clone()],
                        }],
                        ..ProjectMetaChildren::default()
                    },
                    ..ProjectMetaSpec::default()
                },
            )
            .await?;
        let prpa = Prpa::new(project_name, repository_name, epoch.arch.clone());
        let target = resolve_target(&mut tx, &prpa)
            .await?
            .context("fixture repository target must exist")?;
        tx.commit().await?;
        Ok(Self {
            db: db.clone(),
            _leader: leader,
            project_id: project.id,
            target,
            repo_shard_id: project.repo_shard_id,
            epoch,
        })
    }

    /// Replaces the project resource policy under a fixture editor's identity.
    ///
    /// # Errors
    /// Returns an error if the editor cannot be provisioned or the policy cannot be saved.
    pub async fn set_policy(&self, policy: &ResourcePolicy) -> anyhow::Result<()> {
        self.write_policy(None, policy).await
    }

    /// Sets the policy for a newly created fixture package.
    ///
    /// # Errors
    /// Returns an error if the package or policy cannot be created.
    pub async fn set_new_package_policy(
        &self,
        package: &str,
        policy: &ResourcePolicy,
    ) -> anyhow::Result<()> {
        self.write_policy(Some(package), policy).await
    }

    async fn write_policy(
        &self,
        package: Option<&str>,
        policy: &ResourcePolicy,
    ) -> anyhow::Result<()> {
        let mut tx = self.db.pool().begin().await?;
        let package_id = if let Some(name) = package {
            Some(
                PgPackages
                    .create(&mut tx, self.project_id, &name.parse()?)
                    .await?
                    .id,
            )
        } else {
            None
        };
        let editor = PgUsers
            .login_upsert(
                &mut tx,
                OidcIdentity {
                    issuer: "https://dispatcher-fixture.test",
                    subject: "policy-editor",
                },
                &"policy-editor".parse()?,
                UserProfile::default(),
            )
            .await?;
        policies::write(&mut tx, self.project_id, package_id, policy, editor.id).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Enqueues a job with valid minimal buildinfo and the fixture's project policy.
    pub async fn enqueue(&self, package: &str, sign: bool) -> anyhow::Result<JobId> {
        self.enqueue_minimal(package, sign, None).await
    }

    /// Enqueues an unsigned spec job whose recipe limits build parallelism.
    ///
    /// # Errors
    /// Returns an error if the package name or maxjobs is invalid, or scheduling fails.
    pub async fn enqueue_priced(&self, package: &str, maxjobs: u32) -> anyhow::Result<JobId> {
        self.enqueue_ranked(package, maxjobs, 0.0).await
    }

    /// Enqueues a priced job with a caller-supplied scheduler score.
    ///
    /// # Errors
    /// Returns an error if the fixture cannot schedule the job.
    pub async fn enqueue_ranked(
        &self,
        package: &str,
        maxjobs: u32,
        score: f64,
    ) -> anyhow::Result<JobId> {
        let maxjobs = NonZeroU32::new(maxjobs).context("test recipe maxjobs must be positive")?;
        self.enqueue_minimal_ranked(package, false, Some(maxjobs), score)
            .await
    }

    async fn enqueue_minimal(
        &self,
        package: &str,
        sign: bool,
        spec_max_jobs: Option<NonZeroU32>,
    ) -> anyhow::Result<JobId> {
        self.enqueue_minimal_ranked(package, sign, spec_max_jobs, 0.0)
            .await
    }

    async fn enqueue_minimal_ranked(
        &self,
        package: &str,
        sign: bool,
        spec_max_jobs: Option<NonZeroU32>,
        score: f64,
    ) -> anyhow::Result<JobId> {
        let buildinfo = format!(
            r#"<buildinfo project="{PROJECT}" repository="{REPOSITORY}" package="{package}"><arch>{ARCH}</arch><srcmd5>{SRCMD5}</srcmd5></buildinfo>"#
        );
        self.enqueue_job(package, sign, &buildinfo, spec_max_jobs, score)
            .await
    }

    /// Enqueues scheduler-supplied buildinfo without checking its worker grants.
    ///
    /// # Errors
    /// Returns an error if the package name is invalid or scheduling fails.
    pub async fn enqueue_with_buildinfo(
        &self,
        package: &str,
        sign: bool,
        buildinfo: &str,
    ) -> anyhow::Result<JobId> {
        self.enqueue_job(package, sign, buildinfo, None, 0.0).await
    }

    async fn enqueue_job(
        &self,
        package: &str,
        sign: bool,
        buildinfo: &str,
        spec_max_jobs: Option<NonZeroU32>,
        score: f64,
    ) -> anyhow::Result<JobId> {
        let package: MultibuildName = package.parse()?;
        let mut tx = self.db.pool().begin().await?;
        let id = PgBuildJobs
            .create(
                &mut tx,
                &self.epoch,
                NewBuildJob {
                    recipe_type: spec_max_jobs.map(|_| "spec"),
                    recipe_max_jobs: spec_max_jobs,
                    target: &self.target,
                    package_name: &package,
                    job_name: package.as_str(),
                    srcmd5: &SRCMD5.parse()?,
                    verifymd5: None,
                    meta: "abc\n",
                    meta_md5: &META_MD5.parse()?,
                    rev: None,
                    versrel: "1-1",
                    bcnt: 1,
                    reason: None,
                    buildinfo,
                    sign,
                    dispatch_score: score,
                },
            )
            .await?;
        tx.commit().await?;
        Ok(id)
    }
}
