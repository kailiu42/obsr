//! Attempt-scoped HTTPS exchange for the trusted planner containers.

use std::{
    collections::{HashMap, HashSet},
    error::Error as _,
    future::Future,
    io,
    path::Path as FsPath,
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
    Router,
    body::{Body, to_bytes},
    extract::{Path, Request, State},
    http::{HeaderMap, Method, StatusCode, Version, header},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use bytes::Bytes;
use futures_util::stream;
use http_body_util::LengthLimitError;
use hyper::server::conn::http1;
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use obsr_model::types::{ProjectName, Sha256};
use obsr_storage_client::{
    ClientError, ServiceToken, StorageClient,
    cache::{CacheClass, CacheKey},
    routes::BBSERV_UPGRADE,
    worker::{CacheError, DataPlaneError, PlannerCacheClient},
};
use obsr_yocto::context::ContextInputs;
use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use sha2::{Digest as _, Sha256 as Hasher};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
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
const HASH_CONCURRENCY: usize = 8;
const REQUEST_BURST: u32 = 256;
const REQUESTS_PER_SECOND: u32 = 256;
const PREVIOUS_REQUEST_LIMIT: usize = 8 * 1024 * 1024;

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
        ensure!(
            key.domain_id > 0 && inputs.domain_id == key.domain_id,
            "planner transfer domain does not match frozen inputs"
        );
        ensure!(!lifetime.is_zero(), "planner transfer lifetime expired");
        ensure!(
            previous
                .as_ref()
                .is_none_or(|(_, request)| request.len() <= PREVIOUS_REQUEST_LIMIT),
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
        let (previous, previous_request) = previous.unzip();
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
            deadline,
            upstream_deadline,
            prepare_cancel: cancel.child_token(),
            cancel,
            transfers: Arc::new(Semaphore::new(TRANSFER_CONCURRENCY)),
            sessions: Arc::new(Semaphore::new(HASH_CONCURRENCY)),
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
            .route("/v1/prepared", post(prepared))
            .route("/v1/sstate/{*name}", get(sstate))
            .route("/v1/hashserv", get(hashserv))
            .route("/v1/output", put(put_output))
            .route("/v1/targets", put(put_targets))
            .route("/v1/sigdata", put(put_sigdata))
            .route("/v1/diff", put(put_diff))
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
    pub(crate) fn results(&self) -> Option<Uploads> {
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

    pub(crate) fn output_too_large(&self) -> bool {
        self.attempt
            .uploads
            .lock()
            .expect("upload state lock poisoned")
            .too_large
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

async fn hashserv(
    State(transfer): State<Arc<Transfer>>,
    mut request: Request,
) -> HttpResult<impl IntoResponse> {
    let (_, attempt) = transfer.authorize(request.headers(), Some(Role::Proxy))?;
    if !valid_upgrade(request.version(), request.headers()) {
        return Err(StatusCode::UPGRADE_REQUIRED);
    }
    let permit = attempt.throttle(&attempt.sessions)?;
    let upstream = attempt
        .bounded(
            Role::Proxy,
            transfer.cache.connect_hashserv(
                attempt.key.domain_id,
                attempt.upstream_deadline,
                &transfer.cache_token,
            ),
        )
        .await?
        .map_err(|error| attempt.proxy_failure(error))?;
    let upgrade = hyper::upgrade::on(&mut request);
    tokio::spawn(async move {
        let _permit = permit;
        let _ = attempt
            .bounded(Role::Proxy, async {
                if let Ok(stream) = upgrade.await {
                    let mut upstream = HashservUpstream {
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
struct HashservUpstream<'a> {
    stream: reqwest::Upgraded,
    failed: &'a AtomicBool,
}

impl HashservUpstream<'_> {
    fn record<T>(&self, result: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        if let Poll::Ready(Err(_)) = &result {
            self.failed.store(true, Ordering::Relaxed);
        }
        result
    }
}

impl AsyncRead for HashservUpstream<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.stream).poll_read(cx, buf);
        self.record(result)
    }
}

impl AsyncWrite for HashservUpstream<'_> {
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
    let connection = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT)
        .serve_connection(TokioIo::new(stream), TowerToHyperService::new(router))
        .with_upgrades();
    let _ = time::timeout(HTTP_CONNECTION_TIMEOUT, connection).await;
}

#[cfg(test)]
mod tests {
    use obsr_model::yocto::{YoctoRelease, YoctoSchemaVersion};
    use obsr_storage_client::{
        CatalogFuture, ProjectPlacement, ShardCatalog, ShardEndpoint, ShardRouter,
    };
    use obsr_yocto::context::{BitbakeInput, LayerInput};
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
}
