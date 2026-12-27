use std::{
    future::Future,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{
    Extension, Router,
    body::{Body, Bytes},
    extract::{FromRef, Path, State},
    http::{
        HeaderMap, HeaderValue, Method, Request, StatusCode, Version,
        header::{CONNECTION, RETRY_AFTER, UPGRADE},
    },
    response::{IntoResponse, Response},
    routing::{get, put},
};
use hyper_util::rt::TokioIo;
use obsr_bbserv::{Access, Protocol, Server, SessionAccess};
use obsr_db::yocto::domains::{self, YoctoDomain};
use obsr_filestore::{ObjectWriter, StoreError};
use obsr_proto::capability::StorageAccess;
use obsr_storage_client::{
    cache::{CacheClass, CacheKey},
    routes::{
        BBSERV_DEADLINE, BBSERV_PATH, BBSERV_UPGRADE, CACHE_FETCH_PATH, CACHE_INTERNAL_PATH,
        CACHE_OBJECT_PATH, CACHE_PLAN_PATH, PLANNER_BBSERV_PATH, PLANNER_PRSERV_PATH,
    },
    server::{
        auth::{
            ArtifactReadCaller, AuthError, CallerAuthenticator, FetchServiceCaller,
            PlannerServiceCaller, WorkerCaller,
        },
        cache::{CacheCreate, CacheStaging, authorize_read, read_response},
        response::ApiError,
    },
};
use sqlx::PgPool;
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    sync::{OwnedSemaphorePermit, Semaphore},
    time::{Instant, timeout, timeout_at},
};
use tokio_util::{io::ReaderStream, sync::CancellationToken, task::TaskTracker};

use crate::{CacheObject, CacheStore};

/// Default maximum lifetime of a planner hash-equivalence session.
const DEFAULT_PLANNER_BBSERV_MAX_SESSION: Duration = Duration::from_secs(3600);

/// Shared admission limit and task tracker for both BitBake services.
#[derive(Clone, Debug)]
pub struct BbservSessions {
    permits: Arc<Semaphore>,
    tasks: TaskTracker,
    planner_max_session: Duration,
}

impl BbservSessions {
    /// Limits concurrent BitBake upgrade requests and their resulting sessions.
    ///
    /// # Panics
    ///
    /// Panics if `limit` exceeds [`Semaphore::MAX_PERMITS`].
    #[must_use]
    pub fn new(limit: usize) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(limit)),
            tasks: TaskTracker::new(),
            planner_max_session: DEFAULT_PLANNER_BBSERV_MAX_SESSION,
        }
    }

    /// Bounds the lifetime of planner upgrades without changing worker lease handling.
    #[must_use]
    pub fn with_planner_max_session(mut self, max_session: Duration) -> Self {
        self.planner_max_session = max_session;
        self
    }

    /// Waits for all tracked sessions to finish after the listener stops dispatching requests.
    ///
    /// This does not cancel sessions; cancel the service shutdown token to close them early.
    pub async fn drain(&self) {
        self.tasks.close();
        self.tasks.wait().await;
    }
}

#[derive(Clone)]
struct CacheState {
    store: CacheStore,
    pool: PgPool,
    auth: CallerAuthenticator,
    max_object_bytes: u64,
    bbserv: Arc<Server>,
    sessions: BbservSessions,
}

impl FromRef<CacheState> for CallerAuthenticator {
    fn from_ref(state: &CacheState) -> Self {
        state.auth.clone()
    }
}

/// Mounts cache object routes and both BitBake protocols on the same listener.
pub fn router(
    store: CacheStore,
    pool: PgPool,
    auth: CallerAuthenticator,
    max_object_bytes: u64,
    sessions: BbservSessions,
) -> Router {
    Router::new()
        .route(CACHE_OBJECT_PATH, get(worker_read).put(worker_put))
        .route(CACHE_FETCH_PATH, put(fetch_put))
        .route(CACHE_INTERNAL_PATH, get(internal_read).head(internal_head))
        .route(CACHE_PLAN_PATH, get(planner_read).put(planner_put))
        .route(BBSERV_PATH, get(bbserv))
        .route(
            PLANNER_BBSERV_PATH,
            get(|state, shutdown, caller, path, request| {
                planner_bbserv(state, shutdown, caller, path, request, Protocol::Hash)
            }),
        )
        .route(
            PLANNER_PRSERV_PATH,
            get(|state, shutdown, caller, path, request| {
                planner_bbserv(state, shutdown, caller, path, request, Protocol::Pr)
            }),
        )
        .with_state(CacheState {
            store,
            bbserv: Arc::new(Server::new(pool.clone(), Default::default())),
            pool,
            auth,
            max_object_bytes,
            sessions,
        })
}

fn lease(caller: &WorkerCaller) -> Result<SystemTime, AuthError> {
    UNIX_EPOCH
        .checked_add(Duration::from_secs(caller.0.not_after()))
        .ok_or(AuthError::InvalidToken)
}

async fn worker_read(
    State(state): State<CacheState>,
    caller: WorkerCaller,
    key: CacheKey,
    method: Method,
) -> Result<Response, Response> {
    authorize_read(&caller, &key).map_err(IntoResponse::into_response)?;
    let lease = lease(&caller).map_err(IntoResponse::into_response)?;
    read(&state.store, &key, &method, Some(lease))
        .await
        .map_err(IntoResponse::into_response)
}

async fn internal_read(
    State(state): State<CacheState>,
    _: ArtifactReadCaller,
    key: CacheKey,
) -> Result<Response, Response> {
    if !matches!(key.class(), CacheClass::Plan | CacheClass::Attribution) {
        return Err(AuthError::Forbidden.into_response());
    }
    read(&state.store, &key, &Method::GET, None)
        .await
        .map_err(IntoResponse::into_response)
}

async fn internal_head(
    State(state): State<CacheState>,
    caller: ArtifactReadCaller,
    key: CacheKey,
) -> Result<Response, Response> {
    match key.class() {
        CacheClass::Plan | CacheClass::Attribution => {}
        CacheClass::Download if caller == ArtifactReadCaller::Service => {}
        _ => return Err(AuthError::Forbidden.into_response()),
    }
    let object = state
        .store
        .get_untouched(&key)
        .await
        .map_err(|error| store_error(error).into_response())?;
    Ok(read_response(&object.metadata, Body::empty()))
}

async fn read(
    store: &CacheStore,
    key: &CacheKey,
    method: &Method,
    lease: Option<SystemTime>,
) -> Result<Response, ApiError> {
    let object = store.get(key, lease).await.map_err(store_error)?;
    Ok(object_response(object, method))
}

fn object_response(object: CacheObject, method: &Method) -> Response {
    let body = if method == Method::HEAD {
        Body::empty()
    } else {
        Body::from_stream(ReaderStream::new(object.file.take(object.metadata.size)))
    };
    read_response(&object.metadata, body)
}

/// Looks up inherited sstate or download metadata without refreshing a lease.
async fn planner_read(
    State(state): State<CacheState>,
    _: PlannerServiceCaller,
    key: CacheKey,
    method: Method,
) -> Result<Response, Response> {
    if !matches!(
        (key.class(), &method),
        (CacheClass::Sstate, &Method::GET | &Method::HEAD) | (CacheClass::Download, &Method::HEAD)
    ) {
        return Err(AuthError::Forbidden.into_response());
    }
    let parents = cache_ancestors(&state.pool, key.domain()).await?;
    for domain in std::iter::once(key.domain()).chain(parents.into_iter().map(|parent| parent.id)) {
        let candidate = CacheKey::new(domain, key.class(), key.path().as_str())
            .map_err(|_| StatusCode::BAD_REQUEST.into_response())?;
        match state.store.get(&candidate, None).await {
            Ok(object) => return Ok(object_response(object, &method)),
            Err(StoreError::NotFound) => {}
            Err(error) => return Err(store_error(error).into_response()),
        }
    }
    Err(store_error(StoreError::NotFound).into_response())
}

async fn worker_put(
    State(state): State<CacheState>,
    caller: WorkerCaller,
    key: CacheKey,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, Response> {
    let lease = lease(&caller).map_err(IntoResponse::into_response)?;
    let create = CacheCreate::worker(&caller, key, &headers, state.max_object_bytes)
        .map_err(IntoResponse::into_response)?;
    publish(&state.store, create, body, Some(lease))
        .await
        .map_err(IntoResponse::into_response)
}

async fn fetch_put(
    State(state): State<CacheState>,
    caller: FetchServiceCaller,
    key: CacheKey,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, ApiError> {
    let create = CacheCreate::download(&caller, key, &headers, state.max_object_bytes)?;
    publish(&state.store, create, body, None).await
}

async fn planner_put(
    State(state): State<CacheState>,
    caller: PlannerServiceCaller,
    key: CacheKey,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, ApiError> {
    let create = CacheCreate::planner(&caller, key, &headers, state.max_object_bytes)?;
    publish(&state.store, create, body, None).await
}

struct Staging(ObjectWriter);

impl CacheStaging for Staging {
    async fn write_chunk(&mut self, chunk: Bytes) -> Result<(), ApiError> {
        self.0.write_bytes(chunk).await.map_err(store_error)
    }
}

async fn publish(
    store: &CacheStore,
    create: CacheCreate,
    body: Body,
    lease: Option<SystemTime>,
) -> Result<Response, ApiError> {
    let mut staging = Staging(store.stage().await.map_err(store_error)?);
    let verified = create.verify_into(body, &mut staging).await?;
    store
        .publish(staging.0, verified.key(), lease)
        .await
        .map(IntoResponse::into_response)
        .map_err(store_error)
}

fn store_error(error: StoreError) -> ApiError {
    let (status, code, message) = match error {
        StoreError::NotFound => (StatusCode::NOT_FOUND, "not_found", "cache object not found"),
        StoreError::InsufficientSpace => (
            StatusCode::INSUFFICIENT_STORAGE,
            "insufficient_storage",
            "insufficient cache volume space",
        ),
        StoreError::ObjectTooLarge => (
            StatusCode::PAYLOAD_TOO_LARGE,
            "cache_object_too_large",
            "cache object exceeds the configured size limit",
        ),
        StoreError::Collision => (
            StatusCode::CONFLICT,
            "cache_content_conflict",
            "key already contains different immutable content",
        ),
        _ => {
            tracing::warn!(%error, "cache volume operation failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "cache_storage_failure",
                "cache volume operation failed",
            )
        }
    };
    ApiError::new(status, code, message)
}

async fn bbserv(
    State(state): State<CacheState>,
    shutdown: Option<Extension<CancellationToken>>,
    caller: WorkerCaller,
    Path((domain, service)): Path<(String, String)>,
    request: Request<Body>,
) -> Result<Response, Response> {
    let domain = parse_domain(&domain).ok_or_else(|| StatusCode::BAD_REQUEST.into_response())?;
    let protocol = match service.as_str() {
        "hashequiv" => Protocol::Hash,
        "prserv" => Protocol::Pr,
        _ => return Err(StatusCode::NOT_FOUND.into_response()),
    };
    if !is_upgrade(&request) {
        return Err(StatusCode::UPGRADE_REQUIRED.into_response());
    }
    let read_granted = |domain| {
        caller
            .0
            .authorize(&StorageAccess::ReadCache { domain })
            .is_ok()
    };
    if !read_granted(domain) {
        return Err(AuthError::Forbidden.into_response());
    }
    let permit = session_permit(&state.sessions).ok_or_else(sessions_exhausted)?;
    let parents = cache_ancestors(&state.pool, domain).await?;
    if !parents.iter().all(|parent| read_granted(parent.id)) {
        return Err(AuthError::Forbidden.into_response());
    }
    let expires = lease(&caller).map_err(IntoResponse::into_response)?;
    let remaining = expires
        .duration_since(SystemTime::now())
        .ok()
        .filter(|duration| !duration.is_zero())
        .ok_or_else(|| AuthError::InvalidToken.into_response())?;
    let access = if caller
        .0
        .authorize(&StorageAccess::WriteCache { domain })
        .is_ok()
    {
        Access::ReadWrite
    } else {
        Access::ReadOnly
    };
    let session = SessionAccess::restricted(
        domain,
        access,
        parents.into_iter().map(|parent| parent.id).collect(),
        protocol,
    );
    Ok(serve_upgrade(
        state,
        shutdown,
        request,
        permit,
        Instant::now() + remaining,
        domain,
        session,
    ))
}

async fn planner_bbserv(
    State(state): State<CacheState>,
    shutdown: Option<Extension<CancellationToken>>,
    _: PlannerServiceCaller,
    Path(domain): Path<String>,
    request: Request<Body>,
    protocol: Protocol,
) -> Result<Response, Response> {
    let domain = parse_domain(&domain).ok_or_else(|| StatusCode::BAD_REQUEST.into_response())?;
    if !is_upgrade(&request) {
        return Err(StatusCode::UPGRADE_REQUIRED.into_response());
    }
    let headers = request.headers().get_all(BBSERV_DEADLINE);
    let mut deadlines = headers.iter();
    let end = deadlines
        .next()
        .and_then(|value| value.to_str().ok())
        .filter(|value| value.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|value| value.parse().ok())
        .and_then(|millis| UNIX_EPOCH.checked_add(Duration::from_millis(millis)))
        .filter(|_| deadlines.next().is_none())
        .ok_or_else(|| StatusCode::BAD_REQUEST.into_response())?;
    let remaining = end
        .duration_since(SystemTime::now())
        .unwrap_or_default()
        .min(state.sessions.planner_max_session);
    let deadline = Instant::now()
        .checked_add(remaining)
        .filter(|_| !remaining.is_zero())
        .ok_or_else(|| StatusCode::REQUEST_TIMEOUT.into_response())?;
    let permit = session_permit(&state.sessions).ok_or_else(sessions_exhausted)?;
    let parents = timeout_at(deadline, cache_ancestors(&state.pool, domain))
        .await
        .map_err(|_| StatusCode::REQUEST_TIMEOUT.into_response())??;
    let session = SessionAccess::restricted(
        domain,
        Access::ReadOnly,
        parents.into_iter().map(|parent| parent.id).collect(),
        protocol,
    );
    Ok(serve_upgrade(
        state, shutdown, request, permit, deadline, domain, session,
    ))
}

fn parse_domain(domain: &str) -> Option<i64> {
    domain
        .parse::<i64>()
        .ok()
        .filter(|id| *id > 0 && domain == id.to_string())
}

fn is_upgrade(request: &Request<Body>) -> bool {
    let upgrades = request.headers().get_all(UPGRADE);
    let mut upgrades = upgrades.iter();
    request.method() == Method::GET
        && request.version() == Version::HTTP_11
        && upgrades.next() == Some(&HeaderValue::from_static(BBSERV_UPGRADE))
        && upgrades.next().is_none()
        && request
            .headers()
            .get_all(CONNECTION)
            .iter()
            .filter_map(|header| header.to_str().ok())
            .flat_map(|value| value.split(','))
            .any(|value| value.trim().eq_ignore_ascii_case("upgrade"))
}

fn session_permit(sessions: &BbservSessions) -> Option<OwnedSemaphorePermit> {
    Arc::clone(&sessions.permits).try_acquire_owned().ok()
}

fn sessions_exhausted() -> Response {
    (
        [(RETRY_AFTER, "1")],
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "bbserv_sessions_exhausted",
            "BitBake session limit reached",
        ),
    )
        .into_response()
}

async fn cache_ancestors(pool: &PgPool, domain: i64) -> Result<Vec<YoctoDomain>, Response> {
    let mut conn = pool.acquire().await.map_err(bbserv_unavailable)?;
    domains::ancestors(&mut conn, domain)
        .await
        .map_err(|error| match error {
            domains::DomainError::NotFound => AuthError::Forbidden.into_response(),
            _ => bbserv_unavailable(error),
        })
}

fn serve_upgrade(
    state: CacheState,
    shutdown: Option<Extension<CancellationToken>>,
    mut request: Request<Body>,
    permit: OwnedSemaphorePermit,
    deadline: Instant,
    domain: i64,
    session: SessionAccess,
) -> Response {
    let upgrade = hyper::upgrade::on(&mut request);
    state.sessions.tasks.spawn(async move {
        let _permit = permit;
        let shutdown = shutdown.as_ref().map(|Extension(token)| token);
        match until_closed(deadline, shutdown, upgrade).await {
            Some(Ok(io)) => {
                let mut io = TokioIo::new(io);
                let serve = state.bbserv.serve(&mut io, session);
                if let Some(Err(error)) = until_closed(deadline, shutdown, serve).await {
                    tracing::debug!(domain, %error, "BitBake session closed");
                }
                // Send TLS close_notify even when a lease expires or the role stops.
                let _ = timeout(Duration::from_secs(1), io.shutdown()).await;
            }
            Some(Err(error)) => tracing::debug!(domain, %error, "BitBake upgrade failed"),
            None => {}
        }
    });
    (
        StatusCode::SWITCHING_PROTOCOLS,
        [(CONNECTION, "upgrade"), (UPGRADE, BBSERV_UPGRADE)],
    )
        .into_response()
}

async fn until_closed<F: Future>(
    deadline: Instant,
    shutdown: Option<&CancellationToken>,
    operation: F,
) -> Option<F::Output> {
    let operation = timeout_at(deadline, operation);
    match shutdown {
        Some(token) => token.run_until_cancelled(operation).await?.ok(),
        None => operation.await.ok(),
    }
}

fn bbserv_unavailable(error: impl std::fmt::Display) -> Response {
    tracing::warn!(%error, "could not authorize BitBake session");
    AuthError::Unavailable.into_response()
}
