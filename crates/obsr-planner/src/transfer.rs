//! Attempt-scoped HTTPS exchange for the trusted planner containers.

use std::{
    collections::{HashMap, HashSet},
    error::Error as _,
    future::Future,
    io,
    net::SocketAddr,
    os::unix::fs::PermissionsExt as _,
    path::{Path as FsPath, PathBuf},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context as TaskContext, Poll},
    time::{Duration, SystemTime},
};

use anyhow::{Context, Result, ensure};
use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    extract::{Path, Request, State},
    http::{HeaderMap, Method, StatusCode, Version, header},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use bytes::Bytes;
use futures_util::{StreamExt as _, stream};
use http_body_util::LengthLimitError;
use hyper::server::conn::http1;
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use obsr_model::{
    types::{ProjectName, Sha256},
    yocto::{LayerPath, SCM_MIRROR_PREFIX},
};
use obsr_storage_client::{
    ClientError, ServiceToken, StorageClient,
    cache::{CacheClass, CacheKey},
    routes::BBSERV_UPGRADE,
    v1::decode_repr_digest,
    worker::{CacheError, DataPlaneError, PlannerCacheClient},
};
use obsr_yocto::context::ContextInputs;
use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256 as Hasher};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt as _, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::{OwnedSemaphorePermit, Semaphore},
    task::JoinSet,
    time::{self, Instant},
};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

use crate::{
    job::RoleTickets,
    output::{DiffLimits, SIGDATA_TAR_LIMIT, TARGET_LIMIT},
};

const MAX_CONNECTIONS: usize = 128;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const HEADER_TIMEOUT: Duration = Duration::from_secs(15);
const HTTP_CONNECTION_TIMEOUT: Duration = Duration::from_secs(305);
const TRANSFER_CONCURRENCY: usize = 32;
const BBSERV_CONCURRENCY: usize = 8;
const REQUEST_BURST: u32 = 256;
const REQUESTS_PER_SECOND: u32 = 256;
const PREVIOUS_REQUEST_LIMIT: usize = 8 * 1024 * 1024;
const FETCH_MANIFEST_LIMIT: usize = 8 * 1024 * 1024;
const MAX_STAGED_DOWNLOADS: usize = 65_536;
pub(crate) const EGRESS_BOOTSTRAP_LIMIT: usize = 128 * 1024;

type TicketDigest = [u8; 32];
type HttpResult<T> = Result<T, StatusCode>;

#[derive(Clone)]
pub(crate) struct Tickets {
    pub(crate) prepare: String,
    pub(crate) proxy: String,
    pub(crate) send: String,
}

impl Tickets {
    pub(crate) fn generate() -> Result<Self> {
        fn ticket() -> Result<String> {
            let mut random = [0; 32];
            aws_lc_rs::rand::fill(&mut random)
                .map_err(|_| anyhow::anyhow!("generate planner transfer ticket"))?;
            Ok(hex::encode(random))
        }
        Ok(Self {
            prepare: ticket()?,
            proxy: ticket()?,
            send: ticket()?,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct AttemptKey {
    pub(crate) task_id: i64,
    pub(crate) attempt: i32,
    pub(crate) lease_id: i64,
    pub(crate) domain_id: i64,
}

#[derive(Clone)]
pub(crate) struct Uploads {
    pub(crate) output: Bytes,
    pub(crate) targets: Bytes,
    pub(crate) sigdata: Bytes,
    pub(crate) diff: Option<Bytes>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Upstream {
    Clean,
    Failed,
    Unknown,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EgressBootstrap {
    pub(crate) endpoint: SocketAddr,
    pub(crate) server_name: String,
    pub(crate) ca_pem: String,
    pub(crate) token: String,
}

pub(crate) enum AttemptMode {
    Plan {
        previous: Option<Bytes>,
        previous_request: Option<Bytes>,
    },
    Resolve {
        egress: EgressBootstrap,
    },
    Fetch {
        egress: EgressBootstrap,
        staging: DownloadStaging,
        /// Frozen runner request downloads, carried outside the Pod's ConfigMap.
        manifest: Bytes,
    },
}

pub(crate) struct DownloadStaging {
    pub(crate) directory: PathBuf,
    pub(crate) file_limit: u64,
    pub(crate) total_limit: u64,
}

#[derive(Clone)]
pub(crate) struct StagedDownload {
    pub(crate) path: PathBuf,
    pub(crate) sha256: Sha256,
    pub(crate) size: u64,
}

pub(crate) struct FetchUploads {
    pub(crate) report: Bytes,
    pub(crate) downloads: HashMap<LayerPath, StagedDownload>,
    _directory: Arc<tempfile::TempDir>,
}

#[derive(PartialEq, Eq)]
enum UploadMode {
    Plan,
    Resolve,
    Fetch,
}

enum Bootstrap {
    Offline,
    Available(Bytes),
    Issued,
    Lost,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Prepare,
    Proxy,
    Send,
}

struct Grant {
    role: Role,
    attempt: Arc<Attempt>,
}

pub(crate) struct Transfer {
    storage: StorageClient,
    cache: PlannerCacheClient,
    cache_token: ServiceToken,
    plan_limit: usize,
    diff_limits: DiffLimits,
    active: Mutex<HashMap<TicketDigest, Grant>>,
    shutdown: CancellationToken,
}

struct Attempt {
    key: AttemptKey,
    layers: HashSet<(ProjectName, i64)>,
    previous: Option<Bytes>,
    previous_request: Option<Bytes>,
    egress: Mutex<Bootstrap>,
    mode: UploadMode,
    fetch: Option<FetchStaging>,
    deadline: Instant,
    upstream_deadline: SystemTime,
    cancel: CancellationToken,
    prepare_cancel: CancellationToken,
    transfers: Arc<Semaphore>,
    sessions: Arc<Semaphore>,
    rate: Mutex<Rate>,
    recovered: bool,
    upstream_failed: AtomicBool,
    uploads: Mutex<UploadState>,
}

struct Rate {
    last: Instant,
    available: Duration,
}

pub(crate) struct AttemptHandle {
    transfer: Arc<Transfer>,
    attempt: Arc<Attempt>,
    tickets: [TicketDigest; 3],
}

impl Transfer {
    pub(crate) fn new(
        storage: StorageClient,
        cache: PlannerCacheClient,
        cache_token: ServiceToken,
        plan_limit: usize,
        diff_limits: DiffLimits,
    ) -> Self {
        Self {
            storage,
            cache,
            cache_token,
            plan_limit,
            diff_limits,
            active: Mutex::default(),
            shutdown: CancellationToken::new(),
        }
    }

    pub(crate) fn register(
        self: &Arc<Self>,
        key: AttemptKey,
        tickets: &RoleTickets,
        inputs: &ContextInputs,
        previous: Option<(Bytes, Bytes)>,
        lifetime: Duration,
        recovered: bool,
    ) -> Result<AttemptHandle> {
        let (previous, previous_request) = previous.unzip();
        self.register_attempt(
            key,
            tickets,
            inputs,
            lifetime,
            AttemptMode::Plan {
                previous,
                previous_request,
            },
            recovered,
        )
    }

    pub(crate) fn register_with_mode(
        self: &Arc<Self>,
        key: AttemptKey,
        tickets: &RoleTickets,
        inputs: &ContextInputs,
        lifetime: Duration,
        mode: AttemptMode,
    ) -> Result<AttemptHandle> {
        self.register_attempt(key, tickets, inputs, lifetime, mode, false)
    }

    fn register_attempt(
        self: &Arc<Self>,
        key: AttemptKey,
        tickets: &RoleTickets,
        inputs: &ContextInputs,
        lifetime: Duration,
        mode: AttemptMode,
        recovered: bool,
    ) -> Result<AttemptHandle> {
        ensure!(
            key.domain_id > 0 && inputs.domain_id == key.domain_id,
            "planner transfer domain does not match frozen inputs"
        );
        ensure!(!lifetime.is_zero(), "planner transfer lifetime expired");
        let (mode, previous, previous_request, egress, fetch) = match mode {
            AttemptMode::Plan {
                previous,
                previous_request,
            } => (
                UploadMode::Plan,
                previous,
                previous_request,
                Bootstrap::Offline,
                None,
            ),
            AttemptMode::Resolve { egress } => (
                UploadMode::Resolve,
                None,
                None,
                Bootstrap::Available(encode_egress(egress)?),
                None,
            ),
            AttemptMode::Fetch {
                egress,
                staging,
                manifest,
            } => (
                UploadMode::Fetch,
                None,
                None,
                Bootstrap::Available(encode_egress(egress)?),
                Some(FetchStaging::new(staging, manifest)?),
            ),
        };
        ensure!(
            previous_request
                .as_ref()
                .is_none_or(|request| request.len() <= PREVIOUS_REQUEST_LIMIT),
            "previous planner request exceeds transfer limit"
        );
        let now = Instant::now();
        let deadline = now
            .checked_add(lifetime)
            .context("invalid transfer lifetime")?;
        let upstream_deadline = SystemTime::now()
            .checked_add(lifetime)
            .context("invalid upstream transfer deadline")?;
        let secrets = [&tickets.prepare, &tickets.proxy, &tickets.send];
        ensure!(
            secrets.iter().all(|secret| valid_ticket(secret)),
            "invalid planner transfer ticket"
        );
        let tickets = secrets.map(|secret| digest(secret));
        ensure!(
            tickets[0] != tickets[1] && tickets[0] != tickets[2] && tickets[1] != tickets[2],
            "duplicate planner transfer ticket"
        );
        let cancel = self.shutdown.child_token();
        let attempt = Arc::new(Attempt {
            key,
            layers: inputs
                .layers
                .iter()
                .map(|layer| (layer.project.clone(), layer.snapshot_id))
                .chain([(inputs.bitbake.project.clone(), inputs.bitbake.snapshot_id)])
                .collect(),
            previous,
            previous_request,
            mode,
            egress: Mutex::new(egress),
            fetch,
            deadline,
            upstream_deadline,
            prepare_cancel: cancel.child_token(),
            cancel,
            transfers: Arc::new(Semaphore::new(TRANSFER_CONCURRENCY)),
            sessions: Arc::new(Semaphore::new(BBSERV_CONCURRENCY)),
            rate: Mutex::new(Rate {
                last: now,
                available: REQUEST_COST * REQUEST_BURST,
            }),
            recovered,
            upstream_failed: AtomicBool::new(false),
            uploads: Mutex::default(),
        });
        let mut active = self.active.lock().expect("transfer registry lock poisoned");
        ensure!(
            !active.values().any(|grant| grant.attempt.key == key)
                && !tickets.iter().any(|ticket| active.contains_key(ticket)),
            "planner transfer attempt or ticket already registered"
        );
        for (ticket, role) in tickets
            .into_iter()
            .zip([Role::Prepare, Role::Proxy, Role::Send])
        {
            active.insert(
                ticket,
                Grant {
                    role,
                    attempt: attempt.clone(),
                },
            );
        }
        Ok(AttemptHandle {
            transfer: self.clone(),
            attempt,
            tickets,
        })
    }

    fn authorize(
        &self,
        headers: &HeaderMap,
        role: Option<Role>,
    ) -> HttpResult<(TicketDigest, Arc<Attempt>)> {
        let ticket = bearer_digest(headers).ok_or(StatusCode::UNAUTHORIZED)?;
        let active = self.active.lock().expect("transfer registry lock poisoned");
        let grant = active.get(&ticket).ok_or(StatusCode::UNAUTHORIZED)?;
        if role.is_some_and(|role| role != grant.role) || !grant.attempt.live(grant.role) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok((ticket, grant.attempt.clone()))
    }

    fn revoke_prepare(&self, ticket: TicketDigest, attempt: &Attempt) -> HttpResult<()> {
        let mut active = self.active.lock().expect("transfer registry lock poisoned");
        if !active.get(&ticket).is_some_and(|grant| {
            grant.role == Role::Prepare
                && std::ptr::eq(grant.attempt.as_ref(), attempt)
                && attempt.live(Role::Prepare)
        }) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        active.remove(&ticket);
        attempt.prepare_cancel.cancel();
        Ok(())
    }

    fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/v1/health", get(health))
            .route("/v1/layers/{project}/{snapshot}/manifest", get(manifest))
            .route("/v1/layers/{project}/{snapshot}/blobs/{sha256}", get(blob))
            .route("/v1/previous", get(previous))
            .route("/v1/previous-request", get(previous_request))
            .route("/v1/fetch-manifest", get(fetch_manifest))
            .route("/v1/prepared", post(prepared))
            .route("/v1/sstate/{*name}", get(sstate))
            .route(
                "/v1/hashserv",
                get(|State(transfer), request| bbserv(transfer, request, Bbserv::Hashserv)),
            )
            .route(
                "/v1/prserv",
                get(|State(transfer), request| bbserv(transfer, request, Bbserv::Prserv)),
            )
            .route("/v1/egress", get(egress))
            .route("/v1/output", put(put_output))
            .route("/v1/targets", put(put_targets))
            .route("/v1/sigdata", put(put_sigdata))
            .route("/v1/diff", put(put_diff))
            .route("/v1/downloads/{*name}", put(put_download))
            .route("/v1/fetch-report", put(put_fetch_report))
            .with_state(self)
    }

    pub(crate) async fn serve(
        self: Arc<Self>,
        tcp: TcpListener,
        acceptor: TlsAcceptor,
        stop: CancellationToken,
    ) -> Result<()> {
        let _shutdown = self.shutdown.clone().drop_guard();
        let router = self.router();
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                () = stop.cancelled() => break,
                Some(joined) = connections.join_next(), if !connections.is_empty() => {
                    joined.context("join planner transfer connection")?;
                }
                accepted = tcp.accept(), if connections.len() < MAX_CONNECTIONS => match accepted {
                    Ok((stream, _)) => {
                        connections.spawn(serve_connection(stream, acceptor.clone(), router.clone()));
                    }
                    Err(error) if error.kind() == io::ErrorKind::ConnectionAborted => {}
                    Err(error) => return Err(error).context("accept planner transfer connection"),
                },
            }
        }
        connections.shutdown().await;
        Ok(())
    }
}

impl AttemptHandle {
    pub(crate) fn egress_lost(&self) -> bool {
        self.attempt.mode != UploadMode::Plan
            && matches!(
                *self
                    .attempt
                    .egress
                    .lock()
                    .expect("egress bootstrap lock poisoned"),
                Bootstrap::Lost
            )
    }

    pub(crate) fn results(&self) -> Option<Uploads> {
        if self.attempt.mode != UploadMode::Plan {
            return None;
        }
        let state = self
            .attempt
            .uploads
            .lock()
            .expect("upload state lock poisoned");
        Some(Uploads {
            output: state.complete(Slot::Output)?.clone(),
            targets: state.complete(Slot::Targets)?.clone(),
            sigdata: state.complete(Slot::Sigdata)?.clone(),
            diff: state.complete(Slot::Diff).cloned(),
        })
    }

    pub(crate) fn resolve_output(&self) -> Option<Bytes> {
        if self.attempt.mode != UploadMode::Resolve {
            return None;
        }
        self.attempt
            .uploads
            .lock()
            .expect("upload state lock poisoned")
            .complete(Slot::Output)
            .cloned()
    }

    pub(crate) fn fetch_results(&self) -> Option<FetchUploads> {
        let fetch = self.attempt.fetch.as_ref()?;
        let state = fetch.state.lock().expect("fetch staging lock poisoned");
        let Upload::Complete(report) = &state.report else {
            return None;
        };
        Some(FetchUploads {
            report: report.clone(),
            downloads: state
                .downloads
                .iter()
                .filter_map(|(name, download)| {
                    download
                        .as_ref()
                        .map(|download| (name.clone(), download.clone()))
                })
                .collect(),
            _directory: fetch.directory.clone(),
        })
    }

    pub(crate) fn output_too_large(&self) -> bool {
        match &self.attempt.fetch {
            Some(fetch) => {
                fetch
                    .state
                    .lock()
                    .expect("fetch staging lock poisoned")
                    .report_too_large
            }
            None => {
                self.attempt
                    .uploads
                    .lock()
                    .expect("upload state lock poisoned")
                    .too_large
            }
        }
    }

    pub(crate) fn upstream(&self) -> Upstream {
        if self.attempt.upstream_failed.load(Ordering::Relaxed) {
            Upstream::Failed
        } else if self.attempt.recovered {
            Upstream::Unknown
        } else {
            Upstream::Clean
        }
    }

    pub(crate) fn revoke_prepare(&self) {
        let _ = self.transfer.revoke_prepare(self.tickets[0], &self.attempt);
    }

    pub(crate) fn revoke(&self) {
        self.attempt.cancel.cancel();
        let mut active = self
            .transfer
            .active
            .lock()
            .expect("transfer registry lock poisoned");
        for ticket in &self.tickets {
            if active
                .get(ticket)
                .is_some_and(|grant| Arc::ptr_eq(&grant.attempt, &self.attempt))
            {
                active.remove(ticket);
            }
        }
    }
}

impl Drop for AttemptHandle {
    fn drop(&mut self) {
        self.revoke();
    }
}

const REQUEST_COST: Duration = Duration::from_nanos(1_000_000_000 / REQUESTS_PER_SECOND as u64);

impl Attempt {
    fn take_bootstrap(&self) -> HttpResult<Bytes> {
        let mut egress = self.egress.lock().expect("egress bootstrap lock poisoned");
        // Serialize with the final loss check after attempt revocation.
        if !self.live(Role::Proxy) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        match &mut *egress {
            Bootstrap::Offline => Err(StatusCode::FORBIDDEN),
            Bootstrap::Available(bytes) => {
                let bytes = std::mem::take(bytes);
                *egress = Bootstrap::Issued;
                Ok(bytes)
            }
            Bootstrap::Issued | Bootstrap::Lost => {
                *egress = Bootstrap::Lost;
                Err(StatusCode::GONE)
            }
        }
    }

    fn proxy_failure(&self, error: CacheError) -> StatusCode {
        if matches!(
            error,
            CacheError::Transfer(DataPlaneError::Transport | DataPlaneError::Timeout)
        ) || matches!(
            error,
            CacheError::Transfer(DataPlaneError::Status { status, .. }) if status.is_server_error()
        ) {
            self.upstream_failed.store(true, Ordering::Relaxed);
        }
        StatusCode::BAD_GATEWAY
    }

    fn cancellation(&self, role: Role) -> &CancellationToken {
        match role {
            Role::Prepare => &self.prepare_cancel,
            Role::Proxy | Role::Send => &self.cancel,
        }
    }

    fn live(&self, role: Role) -> bool {
        !self.cancellation(role).is_cancelled() && Instant::now() < self.deadline
    }

    fn layer(&self, project: String, snapshot: i64) -> HttpResult<(ProjectName, i64)> {
        let project = ProjectName::try_from(project).map_err(|_| StatusCode::BAD_REQUEST)?;
        let identity = (project, snapshot);
        if !self.layers.contains(&identity) {
            return Err(StatusCode::FORBIDDEN);
        }
        Ok(identity)
    }

    fn throttle(&self, semaphore: &Arc<Semaphore>) -> HttpResult<OwnedSemaphorePermit> {
        let permit = semaphore
            .clone()
            .try_acquire_owned()
            .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
        let mut rate = self.rate.lock().expect("transfer rate lock poisoned");
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(rate.last);
        rate.available = (rate.available + elapsed).min(REQUEST_COST * REQUEST_BURST);
        rate.last = now;
        rate.available = rate
            .available
            .checked_sub(REQUEST_COST)
            .ok_or(StatusCode::TOO_MANY_REQUESTS)?;
        Ok(permit)
    }

    async fn bounded<T>(&self, role: Role, work: impl Future<Output = T>) -> HttpResult<T> {
        tokio::select! {
            biased;
            () = self.cancellation(role).cancelled() => Err(StatusCode::UNAUTHORIZED),
            () = time::sleep_until(self.deadline) => Err(StatusCode::UNAUTHORIZED),
            value = work => Ok(value),
        }
    }
}

fn valid_ticket(secret: &str) -> bool {
    secret.len() == 64
        && secret
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn digest(secret: &str) -> TicketDigest {
    Hasher::digest(secret).into()
}

fn bearer_digest(headers: &HeaderMap) -> Option<TicketDigest> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let secret = values.next()?.to_str().ok()?.strip_prefix("Bearer ")?;
    (values.next().is_none() && valid_ticket(secret)).then(|| digest(secret))
}

fn encode_egress(bootstrap: EgressBootstrap) -> Result<Bytes> {
    ensure!(
        valid_ticket(&bootstrap.token),
        "invalid planner egress session token"
    );
    let bytes = serde_json::to_vec(&bootstrap).context("serialize planner egress bootstrap")?;
    ensure!(
        bytes.len() <= EGRESS_BOOTSTRAP_LIMIT,
        "planner egress bootstrap exceeds its limit"
    );
    Ok(bytes.into())
}

async fn egress(
    State(transfer): State<Arc<Transfer>>,
    headers: HeaderMap,
    method: Method,
) -> HttpResult<impl IntoResponse> {
    let (_, attempt) = transfer.authorize(&headers, Some(Role::Proxy))?;
    if method != Method::GET {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    let bytes = attempt.take_bootstrap()?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        bytes,
    ))
}

async fn health(
    State(transfer): State<Arc<Transfer>>,
    headers: HeaderMap,
) -> HttpResult<StatusCode> {
    transfer.authorize(&headers, None)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn manifest(
    State(transfer): State<Arc<Transfer>>,
    headers: HeaderMap,
    Path((project, snapshot)): Path<(String, i64)>,
) -> HttpResult<impl IntoResponse> {
    let (_, attempt) = transfer.authorize(&headers, Some(Role::Prepare))?;
    let (project, snapshot) = attempt.layer(project, snapshot)?;
    let _permit = attempt.throttle(&attempt.transfers)?;
    let manifest = attempt
        .bounded(
            Role::Prepare,
            transfer.storage.get_layer_manifest(&project, snapshot),
        )
        .await?
        .map_err(source_status)?;
    Ok(axum::Json(manifest))
}

async fn blob(
    State(transfer): State<Arc<Transfer>>,
    headers: HeaderMap,
    Path((project, snapshot, sha256)): Path<(String, i64, Sha256)>,
) -> HttpResult<Response> {
    let (_, attempt) = transfer.authorize(&headers, Some(Role::Prepare))?;
    let (project, snapshot) = attempt.layer(project, snapshot)?;
    let permit = attempt.throttle(&attempt.transfers)?;
    let response = attempt
        .bounded(
            Role::Prepare,
            transfer
                .storage
                .get_layer_blob(&project, snapshot, &sha256, None),
        )
        .await?
        .map_err(source_status)?;
    Ok(relay(response, attempt, Role::Prepare, permit, false))
}

fn source_status(error: ClientError) -> StatusCode {
    match error {
        ClientError::Http(error) if error.status() == StatusCode::NOT_FOUND => {
            StatusCode::NOT_FOUND
        }
        _ => StatusCode::BAD_GATEWAY,
    }
}

async fn previous(
    State(transfer): State<Arc<Transfer>>,
    headers: HeaderMap,
) -> HttpResult<impl IntoResponse> {
    let (_, attempt) = transfer.authorize(&headers, Some(Role::Prepare))?;
    let bytes = attempt.previous.clone().ok_or(StatusCode::NOT_FOUND)?;
    Ok(([(header::CONTENT_TYPE, "application/octet-stream")], bytes))
}

async fn previous_request(
    State(transfer): State<Arc<Transfer>>,
    headers: HeaderMap,
) -> HttpResult<impl IntoResponse> {
    let (_, attempt) = transfer.authorize(&headers, Some(Role::Prepare))?;
    let bytes = attempt
        .previous_request
        .clone()
        .ok_or(StatusCode::NOT_FOUND)?;
    Ok(([(header::CONTENT_TYPE, "application/json")], bytes))
}

async fn fetch_manifest(
    State(transfer): State<Arc<Transfer>>,
    headers: HeaderMap,
) -> HttpResult<impl IntoResponse> {
    let (_, attempt) = transfer.authorize(&headers, Some(Role::Prepare))?;
    let fetch = attempt.fetch.as_ref().ok_or(StatusCode::NOT_FOUND)?;
    Ok((
        [(header::CONTENT_TYPE, "application/json")],
        fetch.manifest.clone(),
    ))
}

async fn prepared(
    State(transfer): State<Arc<Transfer>>,
    headers: HeaderMap,
) -> HttpResult<StatusCode> {
    let (ticket, attempt) = transfer.authorize(&headers, Some(Role::Prepare))?;
    transfer.revoke_prepare(ticket, &attempt)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn sstate(
    State(transfer): State<Arc<Transfer>>,
    headers: HeaderMap,
    method: Method,
    Path(name): Path<String>,
) -> HttpResult<Response> {
    let (_, attempt) = transfer.authorize(&headers, Some(Role::Proxy))?;
    let key = CacheKey::new(attempt.key.domain_id, CacheClass::Sstate, &name)
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let permit = attempt.throttle(&attempt.transfers)?;
    let head = method == Method::HEAD;
    let response = attempt
        .bounded(
            Role::Proxy,
            transfer
                .cache
                .read_sstate(&key, method, &transfer.cache_token),
        )
        .await?
        .map_err(|error| attempt.proxy_failure(error))?;
    Ok(relay(response, attempt, Role::Proxy, permit, head))
}

fn relay(
    upstream: reqwest::Response,
    attempt: Arc<Attempt>,
    role: Role,
    permit: OwnedSemaphorePermit,
    head: bool,
) -> Response {
    let mut downstream = Response::new(Body::empty());
    *downstream.status_mut() = upstream.status();
    if !upstream.status().is_success() {
        return downstream;
    }
    for name in [header::CONTENT_LENGTH, header::CONTENT_TYPE] {
        if let Some(value) = upstream.headers().get(&name) {
            downstream.headers_mut().insert(name, value.clone());
        }
    }
    if !head {
        *downstream.body_mut() = Body::from_stream(stream::try_unfold(
            (upstream, attempt, permit),
            move |(mut upstream, attempt, permit)| async move {
                let chunk = attempt
                    .bounded(role, upstream.chunk())
                    .await
                    .map_err(|_| io::Error::other("transfer expired"))?
                    .map_err(|_| {
                        if role == Role::Proxy {
                            attempt.upstream_failed.store(true, Ordering::Relaxed);
                        }
                        io::Error::other("storage response interrupted")
                    })?;
                Ok::<_, io::Error>(chunk.map(|chunk| (chunk, (upstream, attempt, permit))))
            },
        ));
    }
    downstream
}

enum Bbserv {
    Hashserv,
    Prserv,
}

async fn bbserv(
    transfer: Arc<Transfer>,
    mut request: Request,
    service: Bbserv,
) -> HttpResult<impl IntoResponse> {
    let (_, attempt) = transfer.authorize(request.headers(), Some(Role::Proxy))?;
    if !valid_upgrade(request.version(), request.headers()) {
        return Err(StatusCode::UPGRADE_REQUIRED);
    }
    let permit = attempt.throttle(&attempt.sessions)?;
    let domain = attempt.key.domain_id;
    let deadline = attempt.upstream_deadline;
    let token = &transfer.cache_token;
    let upstream = attempt
        .bounded(Role::Proxy, async {
            match service {
                Bbserv::Hashserv => {
                    transfer
                        .cache
                        .connect_hashserv(domain, deadline, token)
                        .await
                }
                Bbserv::Prserv => transfer.cache.connect_prserv(domain, deadline, token).await,
            }
        })
        .await?
        .map_err(|error| attempt.proxy_failure(error))?;
    let upgrade = hyper::upgrade::on(&mut request);
    tokio::spawn(async move {
        let _permit = permit;
        let _ = attempt
            .bounded(Role::Proxy, async {
                if let Ok(stream) = upgrade.await {
                    let mut upstream = BbservUpstream {
                        stream: upstream,
                        failed: &attempt.upstream_failed,
                    };
                    let _ = tokio::io::copy_bidirectional(&mut TokioIo::new(stream), &mut upstream)
                        .await;
                }
            })
            .await;
    });
    Ok((
        StatusCode::SWITCHING_PROTOCOLS,
        [
            (header::CONNECTION, "upgrade"),
            (header::UPGRADE, BBSERV_UPGRADE),
        ],
    ))
}

/// Mark I/O errors on the cache stream, not errors on the runner's connection.
struct BbservUpstream<'a> {
    stream: reqwest::Upgraded,
    failed: &'a AtomicBool,
}

impl BbservUpstream<'_> {
    fn record<T>(&self, result: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        if let Poll::Ready(Err(_)) = &result {
            self.failed.store(true, Ordering::Relaxed);
        }
        result
    }
}

impl AsyncRead for BbservUpstream<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.stream).poll_read(cx, buf);
        self.record(result)
    }
}

impl AsyncWrite for BbservUpstream<'_> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(cx, buf);
        self.record(result)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.stream).poll_flush(cx);
        self.record(result)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.stream).poll_shutdown(cx);
        self.record(result)
    }
}

fn valid_upgrade(version: Version, headers: &HeaderMap) -> bool {
    let mut upgrade = headers.get_all(header::UPGRADE).iter();
    version == Version::HTTP_11
        && upgrade.next().is_some_and(|value| value == BBSERV_UPGRADE)
        && upgrade.next().is_none()
        && headers
            .get_all(header::CONNECTION)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(','))
            .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
}

#[derive(Clone, Copy)]
enum Slot {
    Output = 0,
    Targets = 1,
    Sigdata = 2,
    Diff = 3,
}

#[derive(Default)]
enum Upload {
    #[default]
    Vacant,
    Receiving,
    Complete(Bytes),
}

#[derive(Default)]
struct UploadState {
    slots: [Upload; 4],
    too_large: bool,
}

impl UploadState {
    fn complete(&self, slot: Slot) -> Option<&Bytes> {
        match &self.slots[slot as usize] {
            Upload::Complete(bytes) => Some(bytes),
            _ => None,
        }
    }
}

struct Reservation<'a> {
    uploads: &'a Mutex<UploadState>,
    slot: Slot,
}

impl<'a> Reservation<'a> {
    fn start(uploads: &'a Mutex<UploadState>, slot: Slot) -> HttpResult<Self> {
        let mut state = uploads.lock().expect("upload state lock poisoned");
        match state.slots[slot as usize] {
            Upload::Complete(_) => return Err(StatusCode::CONFLICT),
            Upload::Receiving => return Err(StatusCode::SERVICE_UNAVAILABLE),
            Upload::Vacant => {}
        }
        if state.too_large {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        state.slots[slot as usize] = Upload::Receiving;
        Ok(Self { uploads, slot })
    }

    fn finish(self, result: HttpResult<Bytes>) -> HttpResult<StatusCode> {
        let mut state = self.uploads.lock().expect("upload state lock poisoned");
        match result {
            Ok(bytes) => {
                state.slots[self.slot as usize] = Upload::Complete(bytes);
                Ok(StatusCode::NO_CONTENT)
            }
            Err(status) => {
                state.too_large |= status == StatusCode::PAYLOAD_TOO_LARGE;
                Err(status)
            }
        }
    }
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        let mut state = self.uploads.lock().expect("upload state lock poisoned");
        if matches!(state.slots[self.slot as usize], Upload::Receiving) {
            state.slots[self.slot as usize] = Upload::Vacant;
        }
    }
}

async fn put_output(
    State(transfer): State<Arc<Transfer>>,
    headers: HeaderMap,
    body: Body,
) -> HttpResult<StatusCode> {
    upload(&transfer, &headers, body, Slot::Output, transfer.plan_limit).await
}

async fn put_targets(
    State(transfer): State<Arc<Transfer>>,
    headers: HeaderMap,
    body: Body,
) -> HttpResult<StatusCode> {
    upload(&transfer, &headers, body, Slot::Targets, TARGET_LIMIT).await
}

async fn put_sigdata(
    State(transfer): State<Arc<Transfer>>,
    headers: HeaderMap,
    body: Body,
) -> HttpResult<StatusCode> {
    upload(&transfer, &headers, body, Slot::Sigdata, SIGDATA_TAR_LIMIT).await
}

async fn put_diff(
    State(transfer): State<Arc<Transfer>>,
    headers: HeaderMap,
    body: Body,
) -> HttpResult<StatusCode> {
    upload(
        &transfer,
        &headers,
        body,
        Slot::Diff,
        transfer.diff_limits.total_bytes,
    )
    .await
}

async fn upload(
    transfer: &Transfer,
    headers: &HeaderMap,
    body: Body,
    slot: Slot,
    limit: usize,
) -> HttpResult<StatusCode> {
    let (_, attempt) = transfer.authorize(headers, Some(Role::Send))?;
    if !(attempt.mode == UploadMode::Plan
        || (attempt.mode == UploadMode::Resolve && matches!(slot, Slot::Output)))
    {
        return Err(StatusCode::FORBIDDEN);
    }
    let reservation = Reservation::start(&attempt.uploads, slot)?;
    let result = if headers
        .get(header::CONTENT_LENGTH)
        .and_then(|length| length.to_str().ok()?.parse::<u64>().ok())
        .is_some_and(|length| length > limit as u64)
    {
        Err(StatusCode::PAYLOAD_TOO_LARGE)
    } else {
        attempt.bounded(Role::Send, collect(body, limit)).await?
    };
    reservation.finish(result)
}

struct FetchStaging {
    directory: Arc<tempfile::TempDir>,
    manifest: Bytes,
    file_limit: u64,
    total_limit: u64,
    state: Mutex<FetchState>,
}

#[derive(Default)]
struct FetchState {
    downloads: HashMap<LayerPath, Option<StagedDownload>>,
    receiving: usize,
    reserved_bytes: u64,
    report: Upload,
    report_too_large: bool,
}

impl FetchStaging {
    fn new(config: DownloadStaging, manifest: Bytes) -> Result<Self> {
        ensure!(
            manifest.len() <= FETCH_MANIFEST_LIMIT,
            "planner fetch manifest exceeds transfer limit"
        );
        ensure!(
            config.file_limit > 0 && config.file_limit <= config.total_limit,
            "invalid planner download staging limits"
        );
        let directory = tempfile::Builder::new()
            .prefix("attempt-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(config.directory)
            .context("create private planner attempt staging directory")?;
        Ok(Self {
            directory: Arc::new(directory),
            manifest,
            file_limit: config.file_limit,
            total_limit: config.total_limit,
            state: Mutex::default(),
        })
    }
}

struct DownloadReservation<'a> {
    fetch: &'a FetchStaging,
    name: &'a LayerPath,
    size: u64,
    complete: bool,
}

impl<'a> DownloadReservation<'a> {
    fn start(
        fetch: &'a FetchStaging,
        name: &'a LayerPath,
        size: u64,
        sha256: &Sha256,
    ) -> HttpResult<Option<Self>> {
        let mut state = fetch.state.lock().expect("fetch staging lock poisoned");
        match state.downloads.get(name) {
            Some(Some(file)) if file.size == size && &file.sha256 == sha256 => return Ok(None),
            Some(Some(_)) => return Err(StatusCode::CONFLICT),
            Some(None) => return Err(StatusCode::SERVICE_UNAVAILABLE),
            None => {}
        }
        match state.report {
            Upload::Complete(_) => return Err(StatusCode::CONFLICT),
            Upload::Receiving => return Err(StatusCode::SERVICE_UNAVAILABLE),
            Upload::Vacant => {}
        }
        if size > fetch.file_limit
            || size > fetch.total_limit - state.reserved_bytes
            || state.downloads.len() >= MAX_STAGED_DOWNLOADS
        {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        state.reserved_bytes += size;
        state.receiving += 1;
        state.downloads.insert(name.clone(), None);
        Ok(Some(Self {
            fetch,
            name,
            size,
            complete: false,
        }))
    }

    fn finish(mut self, download: StagedDownload) {
        let mut state = self
            .fetch
            .state
            .lock()
            .expect("fetch staging lock poisoned");
        *state
            .downloads
            .get_mut(self.name)
            .expect("active download reservation") = Some(download);
        state.receiving -= 1;
        self.complete = true;
    }
}

impl Drop for DownloadReservation<'_> {
    fn drop(&mut self) {
        if !self.complete {
            let mut state = self
                .fetch
                .state
                .lock()
                .expect("fetch staging lock poisoned");
            state.downloads.remove(self.name);
            state.receiving -= 1;
            state.reserved_bytes -= self.size;
        }
    }
}

struct FetchReportReservation<'a>(&'a FetchStaging);

impl<'a> FetchReportReservation<'a> {
    fn start(fetch: &'a FetchStaging) -> HttpResult<Self> {
        let mut state = fetch.state.lock().expect("fetch staging lock poisoned");
        match state.report {
            Upload::Complete(_) => return Err(StatusCode::CONFLICT),
            Upload::Receiving => return Err(StatusCode::SERVICE_UNAVAILABLE),
            Upload::Vacant => {}
        }
        if state.receiving != 0 {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        if state.report_too_large {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        state.report = Upload::Receiving;
        Ok(Self(fetch))
    }

    fn finish(self, result: HttpResult<Bytes>) -> HttpResult<StatusCode> {
        let mut state = self.0.state.lock().expect("fetch staging lock poisoned");
        match result {
            Ok(bytes) => {
                state.report = Upload::Complete(bytes);
                Ok(StatusCode::NO_CONTENT)
            }
            Err(status) => {
                state.report_too_large |= status == StatusCode::PAYLOAD_TOO_LARGE;
                Err(status)
            }
        }
    }
}

impl Drop for FetchReportReservation<'_> {
    fn drop(&mut self) {
        let mut state = self.0.state.lock().expect("fetch staging lock poisoned");
        if matches!(state.report, Upload::Receiving) {
            state.report = Upload::Vacant;
        }
    }
}

#[derive(Clone)]
struct StreamingUpload(CancellationToken);

/// Filters BitBake scratch paths and cache-only names from native downloads.
pub(crate) fn is_native_download_path(name: &LayerPath) -> bool {
    name.as_str().split('/').enumerate().all(|(index, part)| {
        (index != 0 || part != SCM_MIRROR_PREFIX)
            && part != "git2"
            && !part.contains("_bad-checksum_")
            && ![".done", ".lock", ".tmp", ".temp", ".part", ".partial"]
                .iter()
                .any(|suffix| part.ends_with(suffix))
    })
}

async fn put_download(
    State(transfer): State<Arc<Transfer>>,
    Path(name): Path<String>,
    streaming: Option<Extension<StreamingUpload>>,
    headers: HeaderMap,
    body: Body,
) -> HttpResult<impl IntoResponse> {
    let (_, attempt) = transfer.authorize(&headers, Some(Role::Send))?;
    let fetch = attempt.fetch.as_ref().ok_or(StatusCode::FORBIDDEN)?;
    let name = LayerPath::try_from(name).map_err(|_| StatusCode::BAD_REQUEST)?;
    if !is_native_download_path(&name) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let (size, expected) = download_headers(&headers)?;
    let sha256 =
        Sha256::try_from(hex::encode(expected)).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let _permit = attempt.throttle(&attempt.transfers)?;
    let reservation = DownloadReservation::start(fetch, &name, size, &sha256)?;
    if let Some(Extension(streaming)) = streaming {
        streaming.0.cancel();
    }
    let status = attempt
        .bounded(Role::Send, async {
            if let Some(reservation) = reservation {
                let path = stage_download(fetch, body, size, expected).await?;
                reservation.finish(StagedDownload { path, sha256, size });
            } else {
                verify_download(body, size, expected, &mut tokio::io::sink()).await?;
            }
            Ok(StatusCode::NO_CONTENT)
        })
        .await
        .flatten()
        .unwrap_or_else(|status| status);
    Ok((status, [(header::CONNECTION, "close")]))
}

fn single_header(headers: &HeaderMap, name: impl axum::http::header::AsHeaderName) -> Option<&str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

fn download_headers(headers: &HeaderMap) -> HttpResult<(u64, [u8; 32])> {
    if headers.contains_key(header::TRANSFER_ENCODING)
        || (headers.contains_key(header::CONTENT_ENCODING)
            && !single_header(headers, header::CONTENT_ENCODING)
                .is_some_and(|value| value.eq_ignore_ascii_case("identity")))
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    if !headers.contains_key(header::CONTENT_LENGTH) {
        return Err(StatusCode::LENGTH_REQUIRED);
    }
    let size = single_header(headers, header::CONTENT_LENGTH)
        .filter(|value| value.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|value| value.parse().ok())
        .ok_or(StatusCode::BAD_REQUEST)?;
    let digest = single_header(headers, "repr-digest")
        .and_then(|value| decode_repr_digest(value).ok())
        .ok_or(StatusCode::BAD_REQUEST)?;
    Ok((size, digest))
}

async fn stage_download(
    fetch: &FetchStaging,
    body: Body,
    size: u64,
    expected: [u8; 32],
) -> HttpResult<PathBuf> {
    let directory = fetch.directory.clone();
    let (file, path) =
        tokio::task::spawn_blocking(move || tempfile::NamedTempFile::new_in(directory.path()))
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
            .map_err(staging_error)?
            .into_parts();
    let mut file = tokio::fs::File::from_std(file);
    verify_download(body, size, expected, &mut file).await?;
    file.flush().await.map_err(staging_error)?;
    path.keep().map_err(|error| staging_error(error.error))
}

async fn verify_download(
    body: Body,
    size: u64,
    expected: [u8; 32],
    writer: &mut (impl AsyncWrite + Unpin),
) -> HttpResult<()> {
    let mut remaining = size;
    let mut hasher = Hasher::new();
    let mut body = body.into_data_stream();
    while let Some(chunk) = body.next().await {
        let chunk = chunk.map_err(|_| StatusCode::BAD_REQUEST)?;
        remaining = remaining
            .checked_sub(chunk.len() as u64)
            .ok_or(StatusCode::BAD_REQUEST)?;
        writer.write_all(&chunk).await.map_err(staging_error)?;
        hasher.update(&chunk);
    }
    if remaining != 0 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let actual: [u8; 32] = hasher.finalize().into();
    if actual != expected {
        return Err(StatusCode::UNPROCESSABLE_ENTITY);
    }
    Ok(())
}

fn staging_error(error: io::Error) -> StatusCode {
    tracing::warn!(kind = ?error.kind(), "could not stage a planner download");
    StatusCode::INSUFFICIENT_STORAGE
}

async fn put_fetch_report(
    State(transfer): State<Arc<Transfer>>,
    headers: HeaderMap,
    body: Body,
) -> HttpResult<StatusCode> {
    let (_, attempt) = transfer.authorize(&headers, Some(Role::Send))?;
    let fetch = attempt.fetch.as_ref().ok_or(StatusCode::FORBIDDEN)?;
    let reservation = FetchReportReservation::start(fetch)?;
    let result = attempt
        .bounded(Role::Send, collect(body, transfer.plan_limit))
        .await?;
    reservation.finish(result)
}

async fn collect(body: Body, limit: usize) -> HttpResult<Bytes> {
    to_bytes(body, limit).await.map_err(|error| {
        if error
            .source()
            .is_some_and(|cause| cause.is::<LengthLimitError>())
        {
            StatusCode::PAYLOAD_TOO_LARGE
        } else {
            StatusCode::BAD_REQUEST
        }
    })
}

pub(crate) fn acceptor(cert: &FsPath, key: &FsPath) -> Result<TlsAcceptor> {
    let chain = CertificateDer::pem_file_iter(cert)
        .context("open planner transfer certificate chain")?
        .collect::<Result<Vec<_>, _>>()
        .context("read planner transfer certificate chain")?;
    let key = PrivateKeyDer::from_pem_file(key).context("read planner transfer TLS key")?;
    #[expect(deprecated, reason = "Explicitly select the workspace's ring provider")]
    let provider = rustls::crypto::ring::default_provider();
    let config = ServerConfig::builder_with_provider(provider.into())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .context("configure planner transfer TLS identity")?;
    Ok(Arc::new(config).into())
}

async fn serve_connection(stream: TcpStream, acceptor: TlsAcceptor, router: Router) {
    let Ok(Ok(stream)) = time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await else {
        return;
    };
    let streaming = CancellationToken::new();
    let router = router.layer(Extension(StreamingUpload(streaming.clone())));
    let connection = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT)
        .serve_connection(TokioIo::new(stream), TowerToHyperService::new(router))
        .with_upgrades();
    tokio::pin!(connection);
    tokio::select! {
        biased;
        // A validated large upload is bounded by its attempt instead of this
        // generic connection timeout and closes the connection on completion.
        () = streaming.cancelled() => { let _ = connection.await; }
        _ = time::timeout(HTTP_CONNECTION_TIMEOUT, &mut connection) => {}
    }
}

#[cfg(test)]
mod tests {
    use obsr_model::yocto::{YoctoRelease, YoctoSchemaVersion};
    use obsr_storage_client::{
        CatalogFuture, ProjectPlacement, ShardCatalog, ShardEndpoint, ShardRouter,
    };
    use obsr_yocto::context::{BitbakeInput, LayerInput};
    use tokio::io::AsyncReadExt as _;
    use tower::ServiceExt as _;

    use super::*;

    const ATTEMPT: AttemptKey = AttemptKey {
        task_id: 25,
        attempt: 1,
        lease_id: 17,
        domain_id: 3,
    };

    struct EmptyCatalog;

    impl ShardCatalog for EmptyCatalog {
        fn endpoints(&self) -> CatalogFuture<'_, Vec<ShardEndpoint>> {
            Box::pin(async { Ok(Vec::new()) })
        }

        fn placement<'a>(
            &'a self,
            _: &'a ProjectName,
        ) -> CatalogFuture<'a, Option<ProjectPlacement>> {
            Box::pin(async { Ok(None) })
        }
    }

    fn setup() -> Result<(Arc<Transfer>, ContextInputs, Tickets)> {
        let token = ServiceToken::new("/nonexistent/planner-test-token");
        let storage = StorageClient::new(ShardRouter::new(Arc::new(EmptyCatalog)), token.clone())?;
        let cache = PlannerCacheClient::builder("https://cache.example")?.build_planner()?;
        let bitbake = BitbakeInput {
            project: "Tools:BitBake".parse()?,
            snapshot_id: 5,
            commit: "0123456789abcdef0123456789abcdef01234567".parse()?,
            subdir: None,
        };
        let inputs = ContextInputs {
            schema_version: YoctoSchemaVersion::V1,
            domain_id: ATTEMPT.domain_id,
            release: YoctoRelease::Scarthgap,
            executor_image: String::new(),
            bitbake: bitbake.clone(),
            core_project: None,
            core_snapshot: bitbake,
            layers: vec![LayerInput {
                project: "Layers:Example".parse()?,
                snapshot_id: 6,
                commit: "0123456789abcdef0123456789abcdef01234567".parse()?,
                subdir: None,
                mount: "example".into(),
            }],
            machine: String::new(),
            distro: String::new(),
            local_conf: String::new(),
            targets: Vec::new(),
            revisions: Default::default(),
            config_rev: 1,
        };
        Ok((
            Arc::new(Transfer::new(
                storage,
                cache,
                token,
                4,
                DiffLimits::default(),
            )),
            inputs,
            Tickets::generate()?,
        ))
    }

    async fn call(
        router: &Router,
        method: Method,
        path: &str,
        ticket: Option<&str>,
        body: Body,
    ) -> Result<Response> {
        let mut request = axum::http::Request::builder().method(method).uri(path);
        if let Some(ticket) = ticket {
            request = request.header(header::AUTHORIZATION, format!("Bearer {ticket}"));
        }
        Ok(router.clone().oneshot(request.body(body)?).await?)
    }

    #[tokio::test]
    async fn bbserv_relays_share_attempt_permissions_and_lifetime() -> Result<()> {
        let fixtures = tempfile::tempdir()?;
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()])?;
        let cert_path = fixtures.path().join("tls.crt");
        let key_path = fixtures.path().join("tls.key");
        let token_path = fixtures.path().join("cache-token");
        let pem = cert.cert.pem();
        tokio::fs::write(&cert_path, &pem).await?;
        tokio::fs::write(&key_path, cert.signing_key.serialize_pem()).await?;
        tokio::fs::write(&token_path, "fixture-cache-token").await?;
        let tls = acceptor(&cert_path, &key_path)?;
        let cache_socket = TcpListener::bind("127.0.0.1:0").await?;
        let cache_url = format!("https://{}", cache_socket.local_addr()?);
        let cache_router = Router::new()
            .route("/v1/planner-bbserv/3/prserv", get(test_bbserv_upstream))
            .route("/v1/planner-bbserv/3/hashequiv", get(test_bbserv_upstream));
        let mut upstream = JoinSet::new();
        upstream.spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    _ = connections.join_next(), if !connections.is_empty() => {}
                    incoming = cache_socket.accept() => {
                        let (stream, _) = incoming.expect("accept test cache connection");
                        connections.spawn(serve_connection(stream, tls.clone(), cache_router.clone()));
                    }
                }
            }
        });

        let (mut transfer, inputs, tickets) = setup()?;
        let state = Arc::get_mut(&mut transfer).unwrap();
        state.cache = PlannerCacheClient::builder(&cache_url)?
            .ca_pem(pem.as_bytes())
            .build_planner()?;
        state.cache_token = ServiceToken::new(token_path);
        let socket = TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}", socket.local_addr()?);
        let router = transfer.clone().router();
        let mut downstream = JoinSet::new();
        downstream.spawn(async { axum::serve(socket, router).await });
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()?;
        let request = |path: &str, ticket: &str| {
            client
                .get(format!("{url}/v1/{path}"))
                .bearer_auth(ticket)
                .header(header::CONNECTION, "upgrade")
                .header(header::UPGRADE, BBSERV_UPGRADE)
        };

        let attempt = transfer.register(
            ATTEMPT,
            &tickets,
            &inputs,
            None,
            Duration::from_secs(30),
            false,
        )?;
        for ticket in [
            tickets.prepare.as_str(),
            tickets.send.as_str(),
            &"a".repeat(64),
        ] {
            let response = request("prserv", ticket).send().await?;
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        }
        let response = request("prserv", &tickets.proxy)
            .header(header::UPGRADE, "unexpected")
            .send()
            .await?;
        assert_eq!(response.status(), StatusCode::UPGRADE_REQUIRED);

        let mut sessions = Vec::new();
        for i in 0..BBSERV_CONCURRENCY {
            let (path, marker) = if i % 2 == 0 {
                ("prserv", b"prserv".as_slice())
            } else {
                ("hashserv", b"hashequiv".as_slice())
            };
            let response = request(path, &tickets.proxy).send().await?;
            assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
            let mut stream = response.upgrade().await?;
            let mut greeting = vec![0; marker.len()];
            time::timeout(Duration::from_secs(5), stream.read_exact(&mut greeting)).await??;
            assert_eq!(greeting, marker);
            stream.write_all(b"query").await?;
            let mut echo = [0; 5];
            time::timeout(Duration::from_secs(5), stream.read_exact(&mut echo)).await??;
            assert_eq!(&echo, b"query");
            sessions.push(stream);
        }
        for path in ["prserv", "hashserv"] {
            let response = request(path, &tickets.proxy).send().await?;
            assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        }
        let mut closed = sessions.pop().unwrap();
        closed.shutdown().await?;
        assert_eq!(
            time::timeout(Duration::from_secs(5), closed.read_u8())
                .await?
                .unwrap_err()
                .kind(),
            io::ErrorKind::UnexpectedEof,
        );
        // The TCP EOF can reach the runner just before the relay drops its permit.
        drop(time::timeout(Duration::from_secs(5), attempt.attempt.sessions.acquire()).await??);
        let response = request("prserv", &tickets.proxy).send().await?;
        assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
        attempt.revoke();
        assert_eq!(
            time::timeout(Duration::from_secs(5), sessions[0].read_u8())
                .await?
                .unwrap_err()
                .kind(),
            io::ErrorKind::UnexpectedEof,
        );
        let response = request("prserv", &tickets.proxy).send().await?;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let tickets = Tickets::generate()?;
        let expiring = transfer.register(
            ATTEMPT,
            &tickets,
            &inputs,
            None,
            Duration::from_secs(2),
            false,
        )?;
        let response = request("prserv", &tickets.proxy).send().await?;
        assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
        let mut stream = response.upgrade().await?;
        let mut greeting = [0; 6];
        time::timeout(Duration::from_secs(5), stream.read_exact(&mut greeting)).await??;
        assert_eq!(&greeting, b"prserv");
        time::sleep_until(expiring.attempt.deadline).await;
        assert_eq!(
            time::timeout(Duration::from_secs(5), stream.read_u8())
                .await?
                .unwrap_err()
                .kind(),
            io::ErrorKind::UnexpectedEof,
        );
        let response = request("prserv", &tickets.proxy).send().await?;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        drop(expiring);
        upstream.shutdown().await;
        let tickets = Tickets::generate()?;
        let unavailable = transfer.register(
            ATTEMPT,
            &tickets,
            &inputs,
            None,
            Duration::from_secs(30),
            false,
        )?;
        let response = request("prserv", &tickets.proxy).send().await?;
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(unavailable.upstream(), Upstream::Failed);
        Ok(())
    }

    async fn test_bbserv_upstream(mut request: Request) -> Response {
        if !request
            .headers()
            .get(header::AUTHORIZATION)
            .is_some_and(|value| value == "Bearer fixture-cache-token")
        {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        let marker = request.uri().path().rsplit('/').next().unwrap().to_owned();
        let upgrade = hyper::upgrade::on(&mut request);
        tokio::spawn(async move {
            let mut io = TokioIo::new(upgrade.await?);
            io.write_all(marker.as_bytes()).await?;
            let mut query = [0; 5];
            io.read_exact(&mut query).await?;
            io.write_all(&query).await?;
            let mut sink = tokio::io::sink();
            tokio::io::copy(&mut io, &mut sink).await?;
            io.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        });
        (
            StatusCode::SWITCHING_PROTOCOLS,
            [
                (header::CONNECTION, "upgrade"),
                (header::UPGRADE, BBSERV_UPGRADE),
            ],
        )
            .into_response()
    }

    #[tokio::test]
    async fn scopes_prepare_and_proxy_routes_and_revokes_prepare_immediately() -> Result<()> {
        let (transfer, inputs, tickets) = setup()?;
        let attempt = transfer.register(
            ATTEMPT,
            &tickets,
            &inputs,
            Some((
                Bytes::from_static(b"previous"),
                Bytes::from_static(br#"{"units":[]}"#),
            )),
            Duration::from_secs(30),
            false,
        )?;
        let router = transfer.router();
        for (path, ticket, expected) in [
            ("/v1/health", None, StatusCode::UNAUTHORIZED),
            (
                "/v1/previous-request",
                Some(tickets.proxy.as_str()),
                StatusCode::UNAUTHORIZED,
            ),
            (
                "/v1/layers/Layers:Example/5/manifest",
                Some(tickets.prepare.as_str()),
                StatusCode::FORBIDDEN,
            ),
            (
                "/v1/layers/Other/6/manifest",
                Some(tickets.prepare.as_str()),
                StatusCode::FORBIDDEN,
            ),
            (
                "/v1/sstate/ab/%2e%2e/artifact",
                Some(tickets.proxy.as_str()),
                StatusCode::BAD_REQUEST,
            ),
        ] {
            let response = call(&router, Method::GET, path, ticket, Body::empty()).await?;
            assert_eq!(response.status(), expected, "{path}");
        }
        for (path, expected) in [
            ("/v1/previous", "previous"),
            ("/v1/previous-request", r#"{"units":[]}"#),
        ] {
            let response = call(
                &router,
                Method::GET,
                path,
                Some(&tickets.prepare),
                Body::empty(),
            )
            .await?;
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(to_bytes(response.into_body(), 16).await?, expected);
        }
        for expected in [StatusCode::NO_CONTENT, StatusCode::UNAUTHORIZED] {
            let response = call(
                &router,
                Method::POST,
                "/v1/prepared",
                Some(&tickets.prepare),
                Body::empty(),
            )
            .await?;
            assert_eq!(response.status(), expected);
        }
        drop(attempt);
        let response = call(
            &router,
            Method::GET,
            "/v1/health",
            Some(&tickets.proxy),
            Body::empty(),
        )
        .await?;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        Ok(())
    }

    #[tokio::test]
    async fn first_complete_upload_wins_and_cross_attempt_data_is_not_returned() -> Result<()> {
        let (transfer, inputs, tickets) = setup()?;
        let other_tickets = Tickets::generate()?;
        let attempt = transfer.register(
            ATTEMPT,
            &tickets,
            &inputs,
            None,
            Duration::from_secs(30),
            false,
        )?;
        let other = transfer.register(
            AttemptKey {
                task_id: 26,
                ..ATTEMPT
            },
            &other_tickets,
            &inputs,
            None,
            Duration::from_secs(30),
            false,
        )?;
        let router = transfer.router();
        for (path, body, expected) in [
            ("/v1/output", "plan", StatusCode::NO_CONTENT),
            ("/v1/output", "evil", StatusCode::CONFLICT),
            ("/v1/targets", "targets", StatusCode::NO_CONTENT),
            ("/v1/sigdata", "sigdata", StatusCode::NO_CONTENT),
        ] {
            let response = call(
                &router,
                Method::PUT,
                path,
                Some(&tickets.send),
                Body::from(body),
            )
            .await?;
            assert_eq!(response.status(), expected);
        }
        assert!(other.results().is_none());
        let result = attempt.results().context("missing upload triplet")?;
        assert_eq!(result.output, "plan");
        assert_eq!(result.targets, "targets");
        assert_eq!(result.sigdata, "sigdata");
        assert!(result.diff.is_none());
        for (ticket, body, expected) in [
            (&tickets.proxy, "blocked", StatusCode::UNAUTHORIZED),
            (&tickets.send, "first", StatusCode::NO_CONTENT),
            (&tickets.send, "blocked", StatusCode::CONFLICT),
        ] {
            let response = call(
                &router,
                Method::PUT,
                "/v1/diff",
                Some(ticket),
                Body::from(body),
            )
            .await?;
            assert_eq!(response.status(), expected);
        }
        assert_eq!(
            attempt.results().and_then(|result| result.diff),
            Some(Bytes::from_static(b"first"))
        );
        assert!(other.results().is_none());
        Ok(())
    }

    #[tokio::test]
    async fn diff_upload_uses_its_own_configured_wire_limit() -> Result<()> {
        let (mut transfer, inputs, tickets) = setup()?;
        Arc::get_mut(&mut transfer)
            .context("test transfer is shared")?
            .diff_limits
            .total_bytes = 2;
        let attempt = transfer.register(
            ATTEMPT,
            &tickets,
            &inputs,
            None,
            Duration::from_secs(30),
            false,
        )?;
        let router = transfer.router();
        let response = call(
            &router,
            Method::PUT,
            "/v1/diff",
            Some(&tickets.send),
            Body::from("123"),
        )
        .await?;
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert!(attempt.output_too_large());
        Ok(())
    }

    #[test]
    fn proxy_records_server_and_transport_failures_but_not_cache_misses() -> Result<()> {
        let (transfer, inputs, _) = setup()?;
        for failure in [
            DataPlaneError::Transport,
            DataPlaneError::Timeout,
            DataPlaneError::Status {
                status: StatusCode::SERVICE_UNAVAILABLE,
                retry_after: None,
            },
            DataPlaneError::Status {
                status: StatusCode::INSUFFICIENT_STORAGE,
                retry_after: None,
            },
        ] {
            let attempt = transfer.register(
                ATTEMPT,
                &Tickets::generate()?,
                &inputs,
                None,
                Duration::from_secs(30),
                false,
            )?;
            // The cache client reports a missing hashserv endpoint as an error;
            // an sstate 404 is relayed directly as a normal cache miss.
            attempt
                .attempt
                .proxy_failure(DataPlaneError::NotFound.into());
            assert_eq!(attempt.upstream(), Upstream::Clean);
            assert_eq!(
                attempt.attempt.proxy_failure(failure.into()),
                StatusCode::BAD_GATEWAY
            );
            assert_eq!(attempt.upstream(), Upstream::Failed);
        }
        Ok(())
    }

    #[tokio::test]
    async fn over_limit_chunked_upload_is_not_published_and_records_limit_failure() -> Result<()> {
        let (transfer, inputs, tickets) = setup()?;
        let attempt = transfer.register(
            ATTEMPT,
            &tickets,
            &inputs,
            None,
            Duration::from_secs(30),
            false,
        )?;
        let router = transfer.router();
        let body = Body::from_stream(stream::iter([
            Ok::<_, io::Error>(Bytes::from_static(b"123")),
            Ok(Bytes::from_static(b"45")),
        ]));
        let response = call(
            &router,
            Method::PUT,
            "/v1/output",
            Some(&tickets.send),
            body,
        )
        .await?;
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert!(attempt.output_too_large());
        let response = call(
            &router,
            Method::PUT,
            "/v1/output",
            Some(&tickets.send),
            Body::from("1234"),
        )
        .await?;
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        Ok(())
    }

    #[tokio::test]
    async fn adopted_ticket_can_resume_proxy_but_not_prepare_and_expires() -> Result<()> {
        let (transfer, inputs, tickets) = setup()?;
        let (replacement, _, _) = setup()?;
        let lifetime = Duration::from_secs(30);
        let attempt = transfer.register(ATTEMPT, &tickets, &inputs, None, lifetime, false)?;
        attempt
            .attempt
            .proxy_failure(DataPlaneError::Transport.into());
        assert_eq!(attempt.upstream(), Upstream::Failed);
        let adopted = replacement.register(ATTEMPT, &tickets, &inputs, None, lifetime, true)?;
        assert_eq!(adopted.upstream(), Upstream::Unknown);
        adopted.revoke_prepare();
        drop(attempt);

        let router = replacement.router();
        for (ticket, expected) in [
            (&tickets.prepare, StatusCode::UNAUTHORIZED),
            (&tickets.proxy, StatusCode::NO_CONTENT),
        ] {
            let response = call(
                &router,
                Method::GET,
                "/v1/health",
                Some(ticket),
                Body::empty(),
            )
            .await?;
            assert_eq!(response.status(), expected);
        }
        adopted
            .attempt
            .proxy_failure(DataPlaneError::Transport.into());
        assert_eq!(adopted.upstream(), Upstream::Failed);
        drop(adopted);
        let expired = setup()?.0.register(
            ATTEMPT,
            &tickets,
            &inputs,
            None,
            Duration::from_millis(1),
            false,
        )?;
        time::sleep_until(expired.attempt.deadline).await;
        let response = call(
            &expired.transfer.clone().router(),
            Method::GET,
            "/v1/health",
            Some(&tickets.proxy),
            Body::empty(),
        )
        .await?;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        Ok(())
    }

    fn bootstrap() -> Result<EgressBootstrap> {
        Ok(EgressBootstrap {
            endpoint: "192.0.2.3:8446".parse()?,
            server_name: "proxy.example".into(),
            ca_pem: String::new(),
            token: "a".repeat(64),
        })
    }

    #[tokio::test]
    async fn resolve_bootstrap_is_one_time_proxy_only_and_resolve_only_accepts_output() -> Result<()>
    {
        let (transfer, inputs, tickets) = setup()?;
        let attempt = transfer.register_with_mode(
            ATTEMPT,
            &tickets,
            &inputs,
            Duration::from_secs(30),
            AttemptMode::Resolve {
                egress: bootstrap()?,
            },
        )?;
        assert_eq!(attempt.upstream(), Upstream::Clean);
        let router = transfer.router();
        for (method, path, ticket, status) in [
            (
                Method::GET,
                "/v1/egress",
                &tickets.prepare,
                StatusCode::UNAUTHORIZED,
            ),
            (
                Method::HEAD,
                "/v1/egress",
                &tickets.proxy,
                StatusCode::METHOD_NOT_ALLOWED,
            ),
            (Method::GET, "/v1/egress", &tickets.proxy, StatusCode::OK),
            (
                Method::GET,
                "/v1/egress",
                &tickets.send,
                StatusCode::UNAUTHORIZED,
            ),
            (Method::GET, "/v1/egress", &tickets.proxy, StatusCode::GONE),
            (
                Method::PUT,
                "/v1/output",
                &tickets.proxy,
                StatusCode::UNAUTHORIZED,
            ),
            (
                Method::PUT,
                "/v1/targets",
                &tickets.send,
                StatusCode::FORBIDDEN,
            ),
            (
                Method::PUT,
                "/v1/downloads/archive.tar",
                &tickets.send,
                StatusCode::FORBIDDEN,
            ),
            (
                Method::PUT,
                "/v1/fetch-report",
                &tickets.send,
                StatusCode::FORBIDDEN,
            ),
            (
                Method::PUT,
                "/v1/output",
                &tickets.send,
                StatusCode::NO_CONTENT,
            ),
        ] {
            let response = call(&router, method, path, Some(ticket), Body::from("{}")).await?;
            assert_eq!(response.status(), status, "{path}");
            if path == "/v1/egress" && status != StatusCode::GONE {
                assert!(!attempt.egress_lost());
            }
            if path == "/v1/egress" && status == StatusCode::OK {
                assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
                let bytes = to_bytes(response.into_body(), EGRESS_BOOTSTRAP_LIMIT).await?;
                let grant: EgressBootstrap = serde_json::from_slice(&bytes)?;
                assert_eq!(grant.endpoint, bootstrap()?.endpoint);
                assert_eq!(grant.token, "a".repeat(64));
            }
        }
        assert!(attempt.egress_lost());
        assert!(attempt.results().is_none());
        assert_eq!(attempt.resolve_output(), Some(Bytes::from_static(b"{}")));
        Ok(())
    }

    #[tokio::test]
    async fn plan_has_no_egress_bootstrap_and_cannot_lose_it() -> Result<()> {
        let (transfer, inputs, tickets) = setup()?;
        let attempt = transfer.register(
            ATTEMPT,
            &tickets,
            &inputs,
            None,
            Duration::from_secs(30),
            false,
        )?;
        let router = transfer.router();
        for _ in 0..2 {
            let response = call(
                &router,
                Method::GET,
                "/v1/egress",
                Some(&tickets.proxy),
                Body::empty(),
            )
            .await?;
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
            assert!(!attempt.egress_lost());
        }
        Ok(())
    }

    #[tokio::test]
    async fn fetch_stages_only_validated_downloads_within_bounds() -> Result<()> {
        use obsr_storage_client::v1::encode_repr_digest;

        let (transfer, inputs, tickets) = setup()?;
        let staging = tempfile::tempdir()?;
        let attempt = transfer.register_with_mode(
            ATTEMPT,
            &tickets,
            &inputs,
            Duration::from_secs(30),
            AttemptMode::Fetch {
                egress: bootstrap()?,
                staging: DownloadStaging {
                    directory: staging.path().to_owned(),
                    file_limit: 4,
                    total_limit: 5,
                },
                manifest: Bytes::from_static(br#"{"recipe":[]}"#),
            },
        )?;
        assert_eq!(attempt.upstream(), Upstream::Clean);
        let router = transfer.router();
        let manifest = "/v1/fetch-manifest";
        let report = "/v1/fetch-report";
        for (method, path, role, status) in [
            (
                Method::GET,
                manifest,
                &tickets.proxy,
                StatusCode::UNAUTHORIZED,
            ),
            (
                Method::GET,
                manifest,
                &tickets.send,
                StatusCode::UNAUTHORIZED,
            ),
            (Method::GET, manifest, &tickets.prepare, StatusCode::OK),
            (
                Method::PUT,
                report,
                &tickets.proxy,
                StatusCode::UNAUTHORIZED,
            ),
            (
                Method::PUT,
                "/v1/output",
                &tickets.send,
                StatusCode::FORBIDDEN,
            ),
        ] {
            let response = call(&router, method, path, Some(role), Body::empty()).await?;
            assert_eq!(response.status(), status, "{path}");
            if status == StatusCode::OK {
                assert_eq!(
                    to_bytes(response.into_body(), 20).await?,
                    r#"{"recipe":[]}"#
                );
            }
        }
        attempt.revoke_prepare();
        assert_eq!(
            call(
                &router,
                Method::GET,
                manifest,
                Some(&tickets.prepare),
                Body::empty()
            )
            .await?
            .status(),
            StatusCode::UNAUTHORIZED
        );

        let digest = encode_repr_digest(&Hasher::digest(b"abc").into());
        let other_digest = encode_repr_digest(&Hasher::digest(b"xyz").into());
        let git_digest = encode_repr_digest(&Hasher::digest(b"gi").into());
        let nested = "/v1/downloads/uninative/archive%252f.tar";
        let git = "/v1/downloads/git2_example.org.repo.tar.gz";
        let versioned = concat!(
            "/v1/downloads/obsr-scm/",
            "0000000000000000000000000000000000000000000000000000000000000000/",
            "git2_example.org.repo.tar.gz",
        );
        let other = "/v1/downloads/other.tar";
        let put = |path: &str,
                   ticket: &str,
                   body: &'static [u8],
                   length: Option<u64>,
                   digest: Option<&str>| {
            let mut request = axum::http::Request::builder()
                .method(Method::PUT)
                .uri(path)
                .header(header::AUTHORIZATION, format!("Bearer {ticket}"));
            if let Some(length) = length {
                request = request.header(header::CONTENT_LENGTH, length);
            }
            if let Some(digest) = digest {
                request = request.header("repr-digest", digest);
            }
            let body = Body::from_stream(stream::iter(
                body.chunks(2)
                    .map(|chunk| Ok::<_, io::Error>(Bytes::from_static(chunk))),
            ));
            request.body(body)
        };
        let send = tickets.send.as_str();
        for (path, ticket, body, length, declared, status) in [
            (
                nested,
                &tickets.proxy,
                &b"abc"[..],
                Some(3),
                Some(digest.as_str()),
                StatusCode::UNAUTHORIZED,
            ),
            (
                "/v1/downloads/nested%2f..%2foutside",
                &tickets.send,
                &b"abc"[..],
                Some(3),
                Some(digest.as_str()),
                StatusCode::BAD_REQUEST,
            ),
            (
                "/v1/downloads/git2/archive.tar",
                &tickets.send,
                &b"abc"[..],
                Some(3),
                Some(digest.as_str()),
                StatusCode::BAD_REQUEST,
            ),
            (
                "/v1/downloads/archive.tar.done",
                &tickets.send,
                &b"abc"[..],
                Some(3),
                Some(digest.as_str()),
                StatusCode::BAD_REQUEST,
            ),
            (
                versioned,
                &tickets.send,
                &b"gi"[..],
                Some(2),
                Some(git_digest.as_str()),
                StatusCode::BAD_REQUEST,
            ),
            (
                nested,
                &tickets.send,
                &b"abc"[..],
                None,
                Some(digest.as_str()),
                StatusCode::LENGTH_REQUIRED,
            ),
            (
                nested,
                &tickets.send,
                &b"abc"[..],
                Some(3),
                None,
                StatusCode::BAD_REQUEST,
            ),
            (
                nested,
                &tickets.send,
                &b"abc"[..],
                Some(3),
                Some("invalid"),
                StatusCode::BAD_REQUEST,
            ),
            (
                nested,
                &tickets.send,
                &b"abc"[..],
                Some(5),
                Some(digest.as_str()),
                StatusCode::PAYLOAD_TOO_LARGE,
            ),
            (
                nested,
                &tickets.send,
                &b"abc"[..],
                Some(2),
                Some(digest.as_str()),
                StatusCode::BAD_REQUEST,
            ),
            (
                nested,
                &tickets.send,
                &b"ab"[..],
                Some(3),
                Some(digest.as_str()),
                StatusCode::BAD_REQUEST,
            ),
            (
                nested,
                &tickets.send,
                &b"xyz"[..],
                Some(3),
                Some(digest.as_str()),
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (
                nested,
                &tickets.send,
                &b"abc"[..],
                Some(3),
                Some(digest.as_str()),
                StatusCode::NO_CONTENT,
            ),
            (
                nested,
                &tickets.send,
                &b"xyz"[..],
                Some(3),
                Some(digest.as_str()),
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (
                nested,
                &tickets.send,
                &b"xyz"[..],
                Some(3),
                Some(other_digest.as_str()),
                StatusCode::CONFLICT,
            ),
            (
                other,
                &tickets.send,
                &b"abc"[..],
                Some(3),
                Some(digest.as_str()),
                StatusCode::PAYLOAD_TOO_LARGE,
            ),
            (
                git,
                &tickets.send,
                &b"gi"[..],
                Some(2),
                Some(git_digest.as_str()),
                StatusCode::NO_CONTENT,
            ),
        ] {
            let request = put(path, ticket, body, length, declared)?;
            assert_eq!(
                router.clone().oneshot(request).await?.status(),
                status,
                "{path}"
            );
        }
        assert!(attempt.fetch_results().is_none());
        for expected in [StatusCode::NO_CONTENT, StatusCode::CONFLICT] {
            assert_eq!(
                call(&router, Method::PUT, report, Some(send), Body::from("{}"))
                    .await?
                    .status(),
                expected
            );
        }
        let empty_digest = encode_repr_digest(&Hasher::digest(b"").into());
        assert_eq!(
            router
                .oneshot(put(other, send, b"", Some(0), Some(&empty_digest))?)
                .await?
                .status(),
            StatusCode::CONFLICT
        );
        let uploads = attempt.fetch_results().context("missing sealed report")?;
        drop(attempt);
        assert_eq!(uploads.report, "{}");
        let name: LayerPath = "uninative/archive%2f.tar".parse()?;
        let file = uploads
            .downloads
            .get(&name)
            .context("missing nested download")?;
        assert_eq!(file.size, 3);
        assert_eq!(file.sha256.as_str(), hex::encode(Hasher::digest(b"abc")));
        assert_eq!(tokio::fs::read(&file.path).await?, b"abc");
        let git_name: LayerPath = "git2_example.org.repo.tar.gz".parse()?;
        let git_file = uploads
            .downloads
            .get(&git_name)
            .context("missing native Git archive")?;
        assert_eq!(tokio::fs::read(&git_file.path).await?, b"gi");
        let directory = file
            .path
            .parent()
            .context("missing staging directory")?
            .to_owned();
        assert_eq!(std::fs::read_dir(&directory)?.count(), 2);
        drop(uploads);
        assert!(!directory.exists());
        Ok(())
    }
}
