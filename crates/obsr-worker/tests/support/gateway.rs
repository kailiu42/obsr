use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use obsr_proto::capability::CAPABILITY_METADATA_KEY;
use obsr_proto::worker::v1::project_certificate_server::{
    ProjectCertificate, ProjectCertificateServer,
};
use obsr_proto::worker::v1::project_public_key_server::{ProjectPublicKey, ProjectPublicKeyServer};
use obsr_proto::worker::v1::session_request::Message as FromWorker;
use obsr_proto::worker::v1::session_response::Message as ToWorker;
use obsr_proto::worker::v1::worker_gateway_server::{WorkerGateway, WorkerGatewayServer};
use obsr_proto::worker::v1::{
    AssignJob, BeginUploadRequest, BeginUploadResponse, CommitResultRequest, CommitResultResponse,
    CommitResultStatus, Heartbeat, Hello, JobFinished, JobStarted, ProjectCertificateGetRequest,
    ProjectCertificateGetResponse, ProjectPublicKeyGetRequest, ProjectPublicKeyGetResponse, Ready,
    ResolveInputsRequest, ResolveInputsResponse, SessionRequest, SessionResponse, StreamLogRequest,
    StreamLogResponse, Welcome,
};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use tonic::transport::Server;
use tonic::{Request, Response, Status, Streaming};

use super::idp::Credentials;
use super::storage::{Storage, StoreServer};
use super::tls::{self, Pki};
use super::{DEADLINE, capability, within};

pub(crate) struct Session {
    pub(crate) hello: Hello,
    pub(crate) access_generation: u64,
    tx: mpsc::Sender<Result<SessionResponse, Status>>,
    rx: mpsc::UnboundedReceiver<Result<FromWorker, Status>>,
    barrier: u64,
}

impl Session {
    pub(crate) async fn send(&self, message: ToWorker) {
        self.tx
            .send(Ok(SessionResponse {
                message: Some(message),
            }))
            .await
            .expect("deliver scripted session message");
    }

    pub(crate) async fn welcome(&self) {
        self.welcome_revision(1).await;
    }

    pub(crate) async fn welcome_revision(&self, revision: u32) {
        assert!(revision <= self.hello.protocol_revision);
        self.send(ToWorker::Welcome(Welcome {
            session_id: "fixture-session".into(),
            protocol_revision: revision,
            heartbeat_interval: 1,
        }))
        .await;
    }

    pub(crate) async fn cut(self) {
        self.tx
            .send(Err(Status::unavailable("fixture disconnected")))
            .await
            .expect("abort active session stream");
    }

    pub(crate) async fn next(&mut self) -> FromWorker {
        self.next_or_eof()
            .await
            .expect("worker closed session unexpectedly")
    }

    pub(crate) async fn next_or_eof(&mut self) -> Option<FromWorker> {
        within("worker session frame", self.rx.recv())
            .await
            .transpose()
            .expect("worker request stream failed instead of reaching EOF")
    }

    pub(crate) async fn ready(&mut self) -> Ready {
        within("Ready", async {
            loop {
                if let FromWorker::Ready(ready) = self.next().await {
                    return ready;
                }
            }
        })
        .await
    }

    pub(crate) async fn heartbeat(&mut self) -> Heartbeat {
        within("Heartbeat", async {
            loop {
                if let FromWorker::Heartbeat(heartbeat) = self.next().await {
                    return heartbeat;
                }
            }
        })
        .await
    }

    pub(crate) async fn started(&mut self, id: u64) -> JobStarted {
        within(&format!("JobStarted for {id}"), async {
            loop {
                match self.next().await {
                    FromWorker::JobStarted(started) if started.job_id == id => return started,
                    FromWorker::JobFinished(finished) if finished.job_id == id => {
                        panic!("job finished before it was started: {finished:?}");
                    }
                    FromWorker::RejectJob(rejected) if rejected.job_id == id => {
                        panic!("job was rejected instead of starting: {rejected:?}");
                    }
                    _ => {}
                }
            }
        })
        .await
    }

    pub(crate) async fn finished(&mut self, id: u64) -> JobFinished {
        self.finished_within(id, DEADLINE).await
    }

    pub(crate) async fn finished_within(&mut self, id: u64, limit: Duration) -> JobFinished {
        timeout(limit, async {
            loop {
                match self.next().await {
                    FromWorker::JobStarted(started) if started.job_id == id => {
                        panic!("unexpected or duplicate JobStarted: {started:?}");
                    }
                    FromWorker::JobFinished(finished) if finished.job_id == id => return finished,
                    _ => {}
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for JobFinished for {id}"))
    }

    /// Round-trip a rejected frame to know earlier messages were handled, not
    /// merely buffered in the server transport. It never starts a build.
    pub(crate) async fn barrier(&mut self) {
        self.barrier += 1;
        let id = 10_000 + self.barrier;
        self.send(ToWorker::AssignJob(AssignJob {
            job_id: id,
            attempt: 1,
            lease_id: 1,
            lease_expires_at: super::unix_after(90),
            capability_token: "malformed".into(),
            ..Default::default()
        }))
        .await;
        assert!(
            !self.finished(id).await.committed,
            "barrier attempt committed"
        );
    }
}

pub(crate) enum CommitReply {
    Unavailable,
    Error(Status),
    Mismatch(Vec<String>),
    Status(CommitResultStatus),
    Held {
        entered: oneshot::Sender<()>,
        reply: oneshot::Receiver<Result<CommitResultStatus, Status>>,
    },
}

type ProjectInputResult = Result<Vec<u8>, Status>;

pub(crate) enum ProjectInputReply {
    Immediate(ProjectInputResult),
    Held {
        entered: oneshot::Sender<()>,
        reply: oneshot::Receiver<ProjectInputResult>,
    },
}

pub(crate) use ProjectInputReply as CertificateReply;

#[derive(Clone, Copy, Default)]
pub(crate) struct ProjectServices {
    pub(crate) certificate: bool,
    pub(crate) public_key: bool,
}

pub(crate) enum ResolveReply {
    Error(Status),
    Held {
        entered: oneshot::Sender<()>,
        reply: oneshot::Receiver<Status>,
    },
}

#[derive(Debug)]
pub(crate) struct Published {
    pub(crate) request: CommitResultRequest,
    pub(crate) access_generation: u64,
    pub(crate) capability_generation: u64,
}

#[derive(Debug)]
enum Observation {
    Commit(Box<Published>),
    Finished(u64),
}

#[derive(Default)]
struct ProjectInputJournal {
    replies: VecDeque<ProjectInputReply>,
    requests: Vec<(u64, u32, u64, u64)>,
}

#[derive(Default)]
struct Journal {
    commits: VecDeque<CommitReply>,
    certificate: ProjectInputJournal,
    public_key: ProjectInputJournal,
    resolve_replies: VecDeque<ResolveReply>,
    resolve_requests: Vec<(u64, u32, u64, u64)>,
    sequence: Vec<Observation>,
    logs: BTreeMap<u64, Vec<u8>>,
    starts: BTreeMap<u64, usize>,
    untrusted_input: Option<String>,
    expire_upload: bool,
    begin_error: Option<Status>,
    begins: usize,
}

#[derive(Clone)]
struct Gateway {
    auth: Credentials,
    sessions: mpsc::UnboundedSender<Session>,
    inputs: ResolveInputsResponse,
    store: Storage,
    upload_origin: String,
    upload_chunk: u32,
    journal: Arc<Mutex<Journal>>,
}

pub(crate) struct GatewayServer {
    pub(super) url: String,
    sessions: mpsc::UnboundedReceiver<Session>,
    journal: Arc<Mutex<Journal>>,
    task: JoinHandle<()>,
}

impl GatewayServer {
    pub(super) async fn start(pki: &Pki, idp: Credentials, store: &StoreServer) -> Self {
        Self::start_with_project_inputs(pki, idp, store, ProjectServices::default()).await
    }

    pub(super) async fn start_with_project_certificate(
        pki: &Pki,
        idp: Credentials,
        store: &StoreServer,
    ) -> Self {
        Self::start_with_project_inputs(
            pki,
            idp,
            store,
            ProjectServices {
                certificate: true,
                public_key: false,
            },
        )
        .await
    }

    pub(super) async fn start_with_project_inputs(
        pki: &Pki,
        idp: Credentials,
        store: &StoreServer,
        services: ProjectServices,
    ) -> Self {
        let (listener, address) = tls::bind().await;
        let (sessions, rx) = mpsc::unbounded_channel();
        let journal = Arc::new(Mutex::new(Journal::default()));
        let gateway = Gateway {
            auth: idp,
            sessions,
            inputs: store.inputs(),
            store: store.storage(),
            upload_origin: store.origin.clone(),
            upload_chunk: store.chunk.try_into().expect("upload chunk fits u32"),
            journal: Arc::clone(&journal),
        };
        let tls = pki.grpc();
        let task = tokio::spawn(async move {
            Server::builder()
                .tls_config(tls)
                .expect("configure gRPC mTLS")
                .add_optional_service(
                    services
                        .certificate
                        .then(|| ProjectCertificateServer::new(gateway.clone())),
                )
                .add_optional_service(
                    services
                        .public_key
                        .then(|| ProjectPublicKeyServer::new(gateway.clone())),
                )
                .add_service(WorkerGatewayServer::new(gateway))
                .serve_with_incoming(TcpListenerStream::new(listener))
                .await
                .expect("serve test gateway");
        });
        Self {
            url: format!("https://{address}"),
            sessions: rx,
            journal,
            task,
        }
    }

    pub(crate) async fn accept(&mut self) -> Session {
        self.accept_within(DEADLINE)
            .await
            .expect("timed out waiting for Hello on a TLS session")
    }

    pub(crate) async fn accept_within(&mut self, wait: std::time::Duration) -> Option<Session> {
        tokio::time::timeout(wait, self.sessions.recv())
            .await
            .ok()
            .flatten()
    }

    pub(crate) fn script(&self, replies: impl IntoIterator<Item = CommitReply>) {
        self.journal
            .lock()
            .expect("gateway journal")
            .commits
            .extend(replies);
    }

    pub(crate) fn project_certificate(&self, pem: Vec<u8>) {
        self.script_certificate([CertificateReply::Immediate(Ok(pem))]);
    }

    pub(crate) fn script_certificate(&self, replies: impl IntoIterator<Item = CertificateReply>) {
        self.journal
            .lock()
            .expect("gateway journal")
            .certificate
            .replies
            .extend(replies);
    }

    pub(crate) fn certificate_requests(&self) -> Vec<(u64, u32, u64, u64)> {
        self.journal
            .lock()
            .expect("gateway journal")
            .certificate
            .requests
            .clone()
    }

    pub(crate) fn project_public_key(&self, armor: Vec<u8>) {
        self.script_public_key([ProjectInputReply::Immediate(Ok(armor))]);
    }

    pub(crate) fn script_public_key(&self, replies: impl IntoIterator<Item = ProjectInputReply>) {
        self.journal
            .lock()
            .expect("gateway journal")
            .public_key
            .replies
            .extend(replies);
    }

    pub(crate) fn public_key_requests(&self) -> Vec<(u64, u32, u64, u64)> {
        self.journal
            .lock()
            .expect("gateway journal")
            .public_key
            .requests
            .clone()
    }

    pub(crate) fn script_resolve(&self, replies: impl IntoIterator<Item = ResolveReply>) {
        self.journal
            .lock()
            .expect("gateway journal")
            .resolve_replies
            .extend(replies);
    }

    pub(crate) fn resolve_requests(&self) -> Vec<(u64, u32, u64, u64)> {
        self.journal
            .lock()
            .expect("gateway journal")
            .resolve_requests
            .clone()
    }

    pub(super) fn use_input_url(&self, url: String) {
        self.journal
            .lock()
            .expect("gateway journal")
            .untrusted_input = Some(url);
    }

    pub(crate) fn expire_next_upload(&self) {
        self.journal.lock().expect("gateway journal").expire_upload = true;
    }

    pub(crate) fn fail_next_begin_upload(&self, status: Status) {
        self.journal.lock().expect("gateway journal").begin_error = Some(status);
    }

    pub(crate) fn begin_count(&self) -> usize {
        self.journal.lock().expect("gateway journal").begins
    }

    pub(crate) fn check_publication(
        &self,
        job: u64,
        count: usize,
        check: impl FnOnce(&[&Published]),
    ) {
        let journal = self.journal.lock().expect("gateway journal");
        let mut calls = Vec::new();
        let mut reported = false;
        for entry in &journal.sequence {
            match entry {
                Observation::Commit(commit) if commit.request.job_id == job => {
                    assert!(!reported, "job {job} committed after JobFinished");
                    calls.push(commit.as_ref());
                }
                Observation::Finished(id) if *id == job => {
                    assert!(!reported, "job {job} reported JobFinished again");
                    reported = true;
                }
                _ => {}
            }
        }
        assert!(
            reported,
            "completion of job {job} never reached the gateway"
        );
        assert_eq!(calls.len(), count, "commit calls for job {job}: {calls:?}");
        check(&calls);
    }

    pub(crate) fn live_log(&self, job: u64) -> Vec<u8> {
        self.journal
            .lock()
            .expect("gateway journal")
            .logs
            .get(&job)
            .cloned()
            .unwrap_or_default()
    }

    pub(crate) fn starts(&self, job: u64) -> usize {
        self.journal
            .lock()
            .expect("gateway journal")
            .starts
            .get(&job)
            .copied()
            .unwrap_or_default()
    }
}

impl Drop for GatewayServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Gateway {
    fn access_generation<T>(&self, request: &Request<T>) -> Option<u64> {
        self.auth
            .generation(request.metadata().get("authorization")?.to_str().ok()?)
    }

    fn authorize_job<T>(&self, request: &Request<T>, job: u64) -> Option<(u64, u64)> {
        let access = self.access_generation(request)?;
        let cap = request
            .metadata()
            .get(CAPABILITY_METADATA_KEY)?
            .to_str()
            .ok()?;
        let (id, generation) = cap.strip_prefix("obsrcap.fixture-")?.split_once('-')?;
        let generation = generation.parse().ok()?;
        (id.parse::<u64>().ok()? == job && cap == capability(job, generation))
            .then_some((access, generation))
    }

    async fn project_input<T>(
        &self,
        request: &Request<T>,
        job: u64,
        attempt: u32,
        select: fn(&mut Journal) -> &mut ProjectInputJournal,
    ) -> ProjectInputResult {
        let (access, capability) = self
            .authorize_job(request, job)
            .ok_or_else(|| Status::unauthenticated("invalid project input credentials"))?;
        let reply = {
            let mut journal = self.journal.lock().expect("gateway journal");
            let input = select(&mut journal);
            input.requests.push((job, attempt, access, capability));
            input.replies.pop_front()
        };
        match reply {
            Some(ProjectInputReply::Immediate(result)) => result,
            Some(ProjectInputReply::Held { entered, reply }) => {
                entered.send(()).expect("observe pending project input RPC");
                reply.await.expect("release pending project input RPC")
            }
            None => Err(Status::internal("unscripted project input request")),
        }
    }
}

#[tonic::async_trait]
impl ProjectCertificate for Gateway {
    async fn get(
        &self,
        request: Request<ProjectCertificateGetRequest>,
    ) -> Result<Response<ProjectCertificateGetResponse>, Status> {
        let input = request.get_ref();
        let certificate_pem = self
            .project_input(&request, input.job_id, input.attempt, |j| {
                &mut j.certificate
            })
            .await?;
        Ok(Response::new(ProjectCertificateGetResponse {
            certificate_pem,
        }))
    }
}

#[tonic::async_trait]
impl ProjectPublicKey for Gateway {
    async fn get(
        &self,
        request: Request<ProjectPublicKeyGetRequest>,
    ) -> Result<Response<ProjectPublicKeyGetResponse>, Status> {
        let input = request.get_ref();
        let public_key_armored = self
            .project_input(&request, input.job_id, input.attempt, |j| &mut j.public_key)
            .await?;
        Ok(Response::new(ProjectPublicKeyGetResponse {
            public_key_armored,
        }))
    }
}

#[tonic::async_trait]
impl WorkerGateway for Gateway {
    type SessionStream = ReceiverStream<Result<SessionResponse, Status>>;

    async fn session(
        &self,
        request: Request<Streaming<SessionRequest>>,
    ) -> Result<Response<Self::SessionStream>, Status> {
        let access_generation = self
            .access_generation(&request)
            .ok_or_else(|| Status::unauthenticated("unissued worker access token"))?;
        let mut inbound = request.into_inner();
        let Some(FromWorker::Hello(hello)) = inbound.message().await?.and_then(|msg| msg.message)
        else {
            return Err(Status::invalid_argument("expected Hello first"));
        };
        let (responses, receiver) = mpsc::channel(16);
        let (frames, rx) = mpsc::unbounded_channel();
        self.sessions
            .send(Session {
                hello,
                access_generation,
                tx: responses,
                rx,
                barrier: 0,
            })
            .map_err(|_| Status::unavailable("test no longer accepts sessions"))?;
        let journal = Arc::clone(&self.journal);
        tokio::spawn(async move {
            loop {
                let request = match inbound.message().await {
                    Ok(Some(request)) => request,
                    Ok(None) => break,
                    Err(error) => {
                        let _ = frames.send(Err(error));
                        break;
                    }
                };
                if let Some(message) = request.message {
                    match &message {
                        FromWorker::JobFinished(finished) => journal
                            .lock()
                            .expect("gateway journal")
                            .sequence
                            .push(Observation::Finished(finished.job_id)),
                        FromWorker::JobStarted(started) => {
                            let mut journal = journal.lock().expect("gateway journal");
                            *journal.starts.entry(started.job_id).or_default() += 1;
                        }
                        _ => {}
                    }
                    if frames.send(Ok(message)).is_err() {
                        break;
                    }
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(receiver)))
    }

    async fn stream_log(
        &self,
        request: Request<Streaming<StreamLogRequest>>,
    ) -> Result<Response<StreamLogResponse>, Status> {
        let auth = self.access_generation(&request);
        let capability = request.metadata().get(CAPABILITY_METADATA_KEY).cloned();
        let mut inbound = request.into_inner();
        let mut received_offset = 0;
        while let Some(chunk) = inbound.message().await? {
            let prefix = format!("obsrcap.fixture-{}-", chunk.job_id);
            if auth.is_none()
                || capability
                    .as_ref()
                    .and_then(|cap| cap.to_str().ok())
                    .is_none_or(|cap| !cap.starts_with(&prefix))
            {
                return Err(Status::unauthenticated("invalid log credentials"));
            }
            // A retry can overlap bytes already received on an earlier stream.
            let mut journal = self.journal.lock().expect("gateway journal");
            let log = journal.logs.entry(chunk.job_id).or_default();
            let offset = chunk.offset as usize;
            if offset > log.len() {
                return Err(Status::invalid_argument("noncontiguous log stream"));
            }
            let skip = (log.len() - offset).min(chunk.data.len());
            log.extend_from_slice(&chunk.data[skip..]);
            received_offset = log.len() as u64;
        }
        Ok(Response::new(StreamLogResponse { received_offset }))
    }

    async fn resolve_inputs(
        &self,
        request: Request<ResolveInputsRequest>,
    ) -> Result<Response<ResolveInputsResponse>, Status> {
        let ResolveInputsRequest { job_id, attempt } = *request.get_ref();
        let (access, capability) = self
            .authorize_job(&request, job_id)
            .ok_or_else(|| Status::unauthenticated("invalid input credentials"))?;
        let (reply, untrusted_input) = {
            let mut journal = self.journal.lock().expect("gateway journal");
            journal
                .resolve_requests
                .push((job_id, attempt, access, capability));
            (
                journal.resolve_replies.pop_front(),
                journal.untrusted_input.clone(),
            )
        };
        match reply {
            Some(ResolveReply::Error(status)) => return Err(status),
            Some(ResolveReply::Held { entered, reply }) => {
                entered.send(()).expect("observe pending ResolveInputs RPC");
                return Err(reply.await.expect("release pending ResolveInputs RPC"));
            }
            None => {}
        }
        let mut inputs = self.inputs.clone();
        if let Some(url) = untrusted_input {
            inputs.sources[0].url = url;
        }
        Ok(Response::new(inputs))
    }

    async fn begin_upload(
        &self,
        request: Request<BeginUploadRequest>,
    ) -> Result<Response<BeginUploadResponse>, Status> {
        let job = request.get_ref().job_id;
        self.authorize_job(&request, job)
            .ok_or_else(|| Status::unauthenticated("invalid upload credentials"))?;
        let expires_at = {
            let mut journal = self.journal.lock().expect("gateway journal");
            journal.begins += 1;
            if let Some(status) = journal.begin_error.take() {
                return Err(status);
            }
            if std::mem::take(&mut journal.expire_upload) {
                1
            } else {
                super::unix_after(90)
            }
        };
        Ok(Response::new(BeginUploadResponse {
            upload_url: format!("{}/upload/{job}/1", self.upload_origin),
            max_chunk_bytes: self.upload_chunk,
            expires_at,
        }))
    }

    async fn commit_result(
        &self,
        request: Request<CommitResultRequest>,
    ) -> Result<Response<CommitResultResponse>, Status> {
        let (access_generation, capability_generation) = self
            .authorize_job(&request, request.get_ref().job_id)
            .ok_or_else(|| Status::unauthenticated("invalid commit credentials"))?;
        if capability_generation != request.get_ref().lease_id {
            return Err(Status::failed_precondition(
                "commit capability/lease mismatch",
            ));
        }
        let request = request.into_inner();
        let mut mismatched = self.store.mismatched(&request);
        let reply = {
            let mut journal = self.journal.lock().expect("gateway journal");
            journal
                .sequence
                .push(Observation::Commit(Box::new(Published {
                    request,
                    access_generation,
                    capability_generation,
                })));
            journal.commits.pop_front()
        };
        let status = match reply {
            None if mismatched.is_empty() => CommitResultStatus::Accepted,
            None => CommitResultStatus::Mismatch,
            Some(CommitReply::Mismatch(names)) => {
                mismatched = names;
                CommitResultStatus::Mismatch
            }
            Some(CommitReply::Error(status)) => return Err(status),
            Some(CommitReply::Status(status)) => status,
            Some(CommitReply::Unavailable) => {
                return Err(Status::unavailable("dispatcher failover"));
            }
            Some(CommitReply::Held { entered, reply }) => {
                let _ = entered.send(());
                reply
                    .await
                    .map_err(|_| Status::cancelled("fixture dropped commit gate"))??
            }
        };
        Ok(Response::new(CommitResultResponse {
            status: status.into(),
            mismatched,
        }))
    }
}
