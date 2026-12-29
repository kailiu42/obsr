use std::{fmt, ops::Deref, path::PathBuf, sync::Arc, time::Duration};

use axum::{
    Router,
    extract::{DefaultBodyLimit, State},
    http::{HeaderName, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use ipnet::IpNet;
use obsr_backend::{
    BuildInfoService,
    diagnostics::v1::PrometheusMetrics,
    source::{BackendSourceService, SourceService},
    yocto::YoctoArtifacts,
};
use obsr_config::components::{ApiConfig, OwnerSearchLimits};
use obsr_db::{
    auth::trigger_tokens::{PgTriggerTokens, TriggerTokenRepository},
    build::jobs::PgBuildJobQueue,
    pool::Db,
    redis::Redis,
};
use obsr_model::types::Arch;
use obsr_telemetry::{Health, MetricsHandle};
use sqlx::{Connection, PgPool, postgres::PgPoolOptions};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tower::ServiceBuilder;
use tower_http::{
    limit::RequestBodyLimitLayer,
    request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer},
    sensitive_headers::{SetSensitiveRequestHeadersLayer, SetSensitiveResponseHeadersLayer},
    trace::TraceLayer,
};
use url::Url;

use crate::{
    auth::{Bearer, well_known},
    authz::Authz,
    build::{
        BuildCommands, BuildInfoReads, BuildReads, PublishedReads, RepositoryUploads,
        WorkerStatusReads,
    },
    components::Probes,
    error::ApiError,
    mcp::{Mcp, McpListener, dev},
    middleware as api_middleware, routes, scc_capabilities,
    signing::ProjectKeys,
    trigger::Keys,
    ui,
    ui::sse::{ServiceWakeups, Sse, SseOptions, hub::ResultsHub},
};

pub(crate) const REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");

const META_LOCK_MAX_CONNECTIONS: u32 = 4;
const META_LOCK_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
// At most 256 MiB of in-flight recipe or cpio data across the 16 MiB upload slots.
const BUILDINFO_SLOTS: usize = 16;

/// Each replica budgets N main connections plus min(N, 4) for meta writers.
/// Holders and waiters cannot exhaust the main pool. Inside the critical
/// section, writers use only the main pool and never need a second lock slot.
fn meta_lock_pool(pool: &PgPool) -> PgPool {
    let options = pool.options();
    PgPoolOptions::new()
        .max_connections(options.get_max_connections().min(META_LOCK_MAX_CONNECTIONS))
        .min_connections(0)
        .idle_timeout(META_LOCK_IDLE_TIMEOUT)
        .acquire_timeout(options.get_acquire_timeout())
        .connect_lazy_with((*pool.connect_options()).clone())
}

#[derive(Clone)]
pub(crate) struct AppState {
    inner: Arc<StateInner>,
    pub(crate) check_writes: bool,
    pub(crate) builds: Option<Arc<dyn BuildReads>>,
    pub(crate) build_control: Option<Arc<dyn BuildCommands>>,
    pub(crate) published: Option<Arc<dyn PublishedReads>>,
    pub(crate) workers: Option<Arc<dyn WorkerStatusReads>>,
    pub(crate) component_probes: Option<Arc<Probes>>,
    pub(crate) worker_components: Option<Arc<obsr_backend::Backend>>,
    pub(crate) repository_uploads: Option<Arc<dyn RepositoryUploads>>,
    pub(crate) signing_keys: Option<Arc<dyn ProjectKeys>>,
    pub(crate) layers: Option<Arc<BackendSourceService>>,
    pub(crate) yocto_artifacts: Option<Arc<YoctoArtifacts>>,
    pub(crate) buildinfo: Option<Arc<dyn BuildInfoReads>>,
    pub(crate) scheduler_arches: Arc<[Arch]>,
    pub(crate) diagnostics_buildinfo: Option<Arc<BuildInfoService>>,
    pub(crate) diagnostics_backend: Option<Arc<DiagnosticsBackend>>,
    pub(crate) diag_metrics: Option<Arc<PrometheusMetrics>>,
    pub(crate) sse: Sse,
    pub(crate) source_service_wakeups: Option<Arc<ServiceWakeups>>,
    pub(crate) scc_policy_capabilities: scc_capabilities::Source,
}

pub(crate) struct DiagnosticsBackend {
    pub(crate) builds: Arc<obsr_backend::Backend>,
    pub(crate) jobs: PgBuildJobQueue,
}

pub(crate) struct StateInner {
    pub(crate) log_slots: Arc<Semaphore>,
    pub(crate) log_snapshot_pages: Arc<Semaphore>,
    pub(crate) result_slots: Arc<Semaphore>,
    pub(crate) buildinfo_slots: Arc<Semaphore>,
    pub(crate) build_shutdown: CancellationToken,
    pub(crate) redis: Option<Redis>,
    pub(crate) hub: ResultsHub,
    pub(crate) pool: PgPool,
    pub(crate) sources: Arc<dyn SourceService>,
    pub(crate) meta_locks: PgPool,
    pub(crate) bearer: Bearer,
    mcp: Option<Mcp>,
    pub(crate) trigger_keys: Option<Keys>,
    pub(crate) authz: Authz,
    pub(crate) ui: Option<ui::Bff>,
    pub(crate) resource: Url,
    pub(crate) configured_issuer: Url,
    pub(crate) metadata_path: String,
    pub(crate) trusted_proxies: Vec<IpNet>,
    pub(crate) limits: api_middleware::RateLimits,
    pub(crate) max_body_size: usize,
    pub(crate) owner_search: OwnerSearchLimits,
    pub(crate) yocto_graph_depth: usize,
    pub(crate) yocto_graph_nodes: usize,
    pub(crate) yocto_sigdiff_max_bytes: usize,
}

impl Deref for AppState {
    type Target = StateInner;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

/// Configured HTTP API with shared authentication and request quotas.
#[derive(Clone)]
pub struct Api(AppState);

/// SCC policy features confirmed available by the control plane.
///
/// No feature is available by default. The service assembly must confirm
/// support; clients cannot supply these flags.
#[derive(Clone, Copy, Debug, Default)]
pub struct SccPolicyCapabilities {
    /// The scheduler can compute observe-only decisions.
    pub observe: bool,
    /// The control plane can enforce wave budgets and isolate private candidates.
    pub bounded: bool,
    /// The control plane can evaluate versioned RPM interface evidence.
    pub rpm_interface_v1: bool,
}

impl fmt::Debug for Api {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Api").finish_non_exhaustive()
    }
}

impl Api {
    /// Checks that developer MCP diagnostics match the deployment environment.
    ///
    /// # Errors
    ///
    /// Returns an error on an invalid flag, a configuration mismatch, or an
    /// opt-in outside a development or test deployment.
    pub fn check_mcp_environment(config: &ApiConfig) -> anyhow::Result<()> {
        dev::configured(config.mcp.as_ref()).map(|_| ())
    }

    /// Creates the application without contacting the identity provider.
    ///
    /// # Errors
    ///
    /// Returns an error if authentication or MCP settings cannot be configured.
    pub fn new(
        config: &ApiConfig,
        pool: PgPool,
        cache: Option<Redis>,
        sources: Arc<dyn SourceService>,
    ) -> anyhow::Result<Self> {
        let dev_diagnostics = dev::configure(config.mcp.as_ref(), &pool)?;
        let resource = config.public.api_url.clone();
        let metadata_url = well_known::metadata_url(&resource);
        anyhow::ensure!(
            !metadata_url.path().contains(['{', '}']),
            "public.api_url must percent-encode braces in the path"
        );
        let authz = Authz::new(pool.clone(), cache.clone());
        let bearer = Bearer::new(
            &config.oidc,
            pool.clone(),
            &authz,
            &metadata_url,
            config.mcp.as_ref(),
        )?;
        let mcp = config
            .mcp
            .as_ref()
            .map(|settings| {
                Mcp::new(
                    settings,
                    &config.oidc,
                    pool.clone(),
                    authz.clone(),
                    dev_diagnostics,
                )
            })
            .transpose()?;
        let ui = ui::Bff::new(config, &bearer)?;
        let meta_locks = meta_lock_pool(&pool);
        let build_shutdown = CancellationToken::new();
        Ok(Self(AppState {
            check_writes: false,
            builds: None,
            build_control: None,
            published: None,
            workers: None,
            component_probes: None,
            worker_components: None,
            repository_uploads: None,
            signing_keys: None,
            layers: None,
            yocto_artifacts: None,
            buildinfo: None,
            scheduler_arches: Arc::default(),
            diagnostics_buildinfo: None,
            diagnostics_backend: None,
            diag_metrics: None,
            sse: Sse::new(SseOptions::default(), build_shutdown.clone()),
            source_service_wakeups: None,
            scc_policy_capabilities: scc_capabilities::Source::default(),
            inner: Arc::new(StateInner {
                log_slots: Arc::new(Semaphore::new(128)),
                // 128 MiB of buffered live downloads, in 64 KiB pages.
                log_snapshot_pages: Arc::new(Semaphore::new(2048)),
                result_slots: Arc::new(Semaphore::new(256)),
                buildinfo_slots: Arc::new(Semaphore::new(BUILDINFO_SLOTS)),
                build_shutdown,
                redis: cache,
                hub: ResultsHub::new(),
                pool,
                sources,
                meta_locks,
                bearer,
                mcp,
                trigger_keys: config.trigger_tokens.as_ref().map(Keys::new).transpose()?,
                authz,
                ui,
                resource,
                configured_issuer: config.oidc.issuer.clone(),
                metadata_path: metadata_url.path().into(),
                trusted_proxies: config.api.trusted_proxies.clone(),
                limits: api_middleware::RateLimits::new(&config.api.rate_limit),
                max_body_size: config.api.max_body_size.get(),
                owner_search: config.api.owner_search,
                yocto_graph_depth: config.yocto.as_ref().map_or(3, |c| c.graph_max_depth),
                yocto_graph_nodes: config.yocto.as_ref().map_or(200, |c| c.graph_max_nodes),
                yocto_sigdiff_max_bytes: config
                    .yocto
                    .as_ref()
                    .map_or(256 * 1024, |c| c.sigdiff_max_bytes),
            }),
        }))
    }

    /// Check the operation key ring before accepting traffic, including disabled tokens.
    ///
    /// # Errors
    ///
    /// Returns an error if storage is unavailable or a referenced key was removed.
    pub async fn check_trigger_keys(&self) -> anyhow::Result<()> {
        let mut conn = self.0.pool.acquire().await?;
        let referenced = PgTriggerTokens.key_ids(&mut conn).await?;
        anyhow::ensure!(
            referenced.iter().all(|id| self
                .0
                .trigger_keys
                .as_ref()
                .is_some_and(|keys| keys.contains(id))),
            "missing operation token key still referenced by stored tokens"
        );
        Ok(())
    }

    /// Allows changes to explicit recipe check rules after rollout validation.
    #[must_use]
    pub fn with_check_writes(mut self, enabled: bool) -> Self {
        self.0.check_writes = enabled;
        self
    }

    /// Enables PostgreSQL hints for Source Service streams, alongside periodic reconciliation.
    #[must_use]
    pub fn with_source_service_wakeups(mut self, db: &Db) -> Self {
        self.0.source_service_wakeups = Some(Arc::new(ServiceWakeups::new(db.clone())));
        self
    }

    /// Enables Layer snapshot browsing through the source storage backend.
    #[must_use]
    pub fn with_layers(mut self, source: Arc<BackendSourceService>) -> Self {
        self.0.layers = Some(source);
        self
    }

    /// Enables read-only access to installed Yocto plan artifacts.
    #[must_use]
    pub fn with_yocto_artifacts(mut self, artifacts: Arc<YoctoArtifacts>) -> Self {
        self.0.yocto_artifacts = Some(artifacts);
        self
    }

    /// Configures public key lookup and optional signer-backed administration.
    #[must_use]
    pub fn with_signing_keys(mut self, keys: Arc<dyn ProjectKeys>) -> Self {
        self.0.signing_keys = Some(keys);
        self
    }

    /// Configures on-demand buildinfo reads.
    #[must_use]
    pub fn with_buildinfo(mut self, reads: Arc<dyn BuildInfoReads>) -> Self {
        self.0.buildinfo = Some(reads);
        self.0.diagnostics_buildinfo = None;
        self
    }

    /// Configures scheduler-backed buildinfo for both public reads and diagnostics.
    #[must_use]
    pub fn with_buildinfo_service(mut self, service: Arc<BuildInfoService>) -> Self {
        self.0.buildinfo = Some(service.clone());
        self.0.diagnostics_buildinfo = Some(service);
        self
    }

    /// Sets the architecture keys of the configured buildinfo endpoints.
    #[must_use]
    pub fn with_scheduler_arches(mut self, arches: Vec<Arch>) -> Self {
        self.0.scheduler_arches = arches.into();
        self
    }

    /// Enables internal diagnostics backed by the same database as the build backend.
    #[must_use]
    pub fn with_diagnostics_backend(mut self, builds: Arc<obsr_backend::Backend>, db: &Db) -> Self {
        self.0.diagnostics_backend = Some(Arc::new(DiagnosticsBackend {
            builds,
            jobs: PgBuildJobQueue::new(db),
        }));
        self
    }

    /// Configures a trusted Prometheus base URL for historical diagnostics.
    ///
    /// # Errors
    ///
    /// Returns an error if the URL or metrics client cannot be configured.
    pub fn with_diagnostics_metrics(mut self, base_url: Option<&str>) -> anyhow::Result<Self> {
        self.0.diag_metrics = base_url
            .map(PrometheusMetrics::new)
            .transpose()?
            .map(Arc::new);
        Ok(self)
    }

    /// Configures build and log reads before constructing the router.
    #[must_use]
    pub fn with_build_reads(mut self, reads: Arc<dyn BuildReads>) -> Self {
        self.0.builds = Some(reads);
        self
    }

    /// Configures project build commands and unpublishing.
    #[must_use]
    pub fn with_build_control(mut self, control: Arc<dyn BuildCommands>) -> Self {
        self.0.build_control = Some(control);
        self
    }

    /// Configures published repository browsing and downloads.
    #[must_use]
    pub fn with_published(mut self, published: Arc<dyn PublishedReads>) -> Self {
        self.0.published = Some(published);
        self
    }

    /// Configures worker status snapshots.
    #[must_use]
    pub fn with_workers(mut self, workers: Arc<dyn WorkerStatusReads>) -> Self {
        self.0.workers = Some(workers);
        self
    }

    /// Configures the internal HTTP targets for the public Components view.
    ///
    /// # Errors
    ///
    /// Returns an error if the target list or probe client cannot be configured.
    pub fn with_component_targets(mut self, targets: Option<&str>) -> anyhow::Result<Self> {
        self.0.component_probes = targets.map(Probes::new).transpose()?.map(Arc::new);
        Ok(self)
    }

    /// Reuses the build backend to read worker registrations and heartbeats.
    #[must_use]
    pub fn with_worker_components(mut self, builds: Arc<obsr_backend::Backend>) -> Self {
        self.0.worker_components = Some(builds);
        self
    }

    /// Configures repository writes before constructing the router.
    #[must_use]
    pub fn with_repository_uploads(mut self, uploads: Arc<dyn RepositoryUploads>) -> Self {
        self.0.repository_uploads = Some(uploads);
        self
    }

    /// Sets streaming quotas and timing before constructing the router.
    #[must_use]
    pub fn with_sse_options(mut self, options: SseOptions) -> Self {
        self.0.sse = Sse::new(options, self.0.build_shutdown.clone());
        self
    }

    /// Supplies the capabilities confirmed by the control plane at assembly.
    #[must_use]
    pub fn with_scc_policy_capabilities(mut self, capabilities: SccPolicyCapabilities) -> Self {
        self.0.scc_policy_capabilities = scc_capabilities::Source::Fixed(capabilities);
        self
    }

    /// Reads deployment evidence from a read-only file for each SCC activation.
    ///
    /// An absent, invalid or expired file leaves activation disabled.
    #[must_use]
    pub fn with_scc_policy_capabilities_file(mut self, path: Option<PathBuf>) -> Self {
        self.0.scc_policy_capabilities = scc_capabilities::Source::deployment(path);
        self
    }

    /// Runs the replica's result subscription and closes streams on shutdown.
    pub async fn ui_events(&self, shutdown: CancellationToken) {
        tokio::select! {
            () = shutdown.cancelled() => {},
            () = self.0.hub.run(&self.0) => {},
        }
        self.0.build_shutdown.cancel();
    }

    #[cfg(test)]
    pub(crate) fn state(&self) -> &AppState {
        &self.0
    }

    /// Builds the public router. Serve with socket connect information for client IP quotas.
    pub fn router(&self) -> Router {
        let state = &self.0;
        let mut router = routes::router().route(well_known::PATH, get(well_known::get));
        if state.metadata_path != well_known::PATH {
            router = router.route(&state.metadata_path, get(well_known::get));
        }

        let access = middleware::from_fn_with_state(state.clone(), api_middleware::access);
        // Source and repository PUTs stream under storage object quotas
        // instead of the XML limit, with the same bearer and rate checks.
        let uploads = routes::files::uploads()
            .merge(routes::build::uploads())
            .route_layer(access.clone())
            .merge(ui::uploads(state))
            // Semantic files such as _link use the buffered XML extractor.
            // Ordinary uploads consume the request stream directly.
            .layer(DefaultBodyLimit::max(state.max_body_size));
        router
            .fallback(|| async { ApiError::missing() })
            .method_not_allowed_fallback(routes::method_not_allowed)
            .layer(access.clone())
            .merge(crate::handoffs::router().route_layer(access))
            .merge(routes::trigger::router(state))
            .merge(ui::router(state))
            .layer(DefaultBodyLimit::disable())
            // Rebox the limited body at the router boundary so the auth middleware
            // receives Axum's request type without buffering the request stream.
            .layer(RequestBodyLimitLayer::new(state.max_body_size))
            .merge(uploads)
            .layer(
                ServiceBuilder::new()
                    .layer(SetRequestIdLayer::new(REQUEST_ID, MakeRequestUuid))
                    .layer(PropagateRequestIdLayer::new(REQUEST_ID))
                    .layer(SetSensitiveRequestHeadersLayer::new([
                        header::AUTHORIZATION,
                        header::COOKIE,
                        HeaderName::from_static("x-gitlab-token"),
                        HeaderName::from_static("x-obs-signature"),
                        HeaderName::from_static("x-hub-signature-256"),
                        HeaderName::from_static("x-pagure-signature-256"),
                    ]))
                    .layer(SetSensitiveResponseHeadersLayer::new([
                        header::SET_COOKIE,
                        header::LOCATION,
                    ]))
                    .layer(
                        TraceLayer::new_for_http()
                            .make_span_with(api_middleware::trace::span)
                            .on_response(api_middleware::trace::response),
                    )
                    .layer(middleware::from_fn_with_state(
                        state.clone(),
                        api_middleware::audit::log,
                    ))
                    .layer(middleware::from_fn(api_middleware::body_limit::normalize)),
            )
            .with_state(state.clone())
    }

    /// Builds an internal-only admin router; readiness checks PostgreSQL and not OIDC.
    pub fn admin_router(&self, metrics: MetricsHandle) -> Router {
        obsr_telemetry::admin_router(Health::new(), Some(metrics)).route_layer(
            middleware::from_fn_with_state(self.0.pool.clone(), postgres_readiness),
        )
    }

    /// Binds the isolated MCP listener when configured, otherwise opens no socket.
    ///
    /// # Errors
    ///
    /// Returns an error if workload TLS cannot be configured or the listener cannot bind.
    pub async fn bind_mcp_listener(&self) -> anyhow::Result<Option<McpListener>> {
        match &self.0.mcp {
            Some(mcp) => mcp.bind(&self.0).await.map(Some),
            None => Ok(None),
        }
    }

    /// Periodically frees inactive rate-limit keys until shutdown.
    pub async fn rate_limit_cleanup(&self, shutdown: CancellationToken) {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = interval.tick() => {
                    self.0.limits.retain_recent();
                    if let Some(mcp) = &self.0.mcp {
                        mcp.retain_recent();
                    }
                }
            }
        }
    }

    /// Deletes expired browser sessions and pending login requests until shutdown.
    pub async fn session_cleanup(&self, shutdown: CancellationToken) {
        if self.0.ui.is_some() {
            ui::cleanup(&self.0.pool, shutdown).await;
        }
    }
}

async fn postgres_readiness(
    State(pool): State<PgPool>,
    request: axum::extract::Request,
    next: Next,
) -> Response {
    if request.uri().path() == "/readyz" {
        let check = async {
            let mut connection = pool.acquire().await?;
            connection.ping().await
        };
        if !matches!(
            tokio::time::timeout(Duration::from_secs(2), check).await,
            Ok(Ok(()))
        ) {
            return (StatusCode::SERVICE_UNAVAILABLE, "unready: postgres\n").into_response();
        }
    }
    next.run(request).await
}

#[cfg(test)]
mod tests {
    use axum::{
        body::{Body, to_bytes},
        http::{Method, Request},
        routing::any,
    };
    use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine as _};
    use obsr_db::{
        auth::{
            sessions::{NewSession, PgSessions, SessionHash, SessionRepository, SessionTokens},
            users::{OidcIdentity, PgUsers, UserProfile, UserRepository},
        },
        testing::TestDb,
    };
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use time::OffsetDateTime;
    use tower::ServiceExt;

    use super::*;

    #[tokio::test]
    async fn meta_lock_pool_is_bounded_and_lazy() {
        let timeout = Duration::from_millis(750);
        for (main, expected) in [(16, 4), (2, 2)] {
            let pool = PgPoolOptions::new()
                .max_connections(main)
                .acquire_timeout(timeout)
                .connect_lazy_with(sqlx::postgres::PgConnectOptions::new());
            let locks = meta_lock_pool(&pool);
            assert_eq!(locks.size(), 0);
            let options = locks.options();
            assert_eq!(options.get_max_connections(), expected);
            assert_eq!(options.get_min_connections(), 0);
            assert_eq!(options.get_idle_timeout(), Some(Duration::from_secs(60)));
            assert_eq!(options.get_acquire_timeout(), timeout);
        }
    }

    #[tokio::test]
    async fn every_unsafe_method_on_a_protected_ui_route_requires_session_and_csrf() {
        const ISSUER: &str = "https://idp.example.test";
        const UI: &str = "https://build.example.test";
        const WRITE: &str = "/ui-api/v1/write";
        let config: ApiConfig = serde_json::from_value(json!({
            "database": {"url": "postgres://unused@localhost/unused"},
            "redis": {"url": "redis://localhost:6379"},
            "public": {"domain_mode": "single", "api_url": UI},
            "api": {"rate_limit": {"enabled": false}},
            "oidc": {
                "issuer": ISSUER, "audiences": ["obsr-api"],
                "clock_skew": "0s", "jwks_cache_ttl": "10m",
                "web_client": {
                    "client_id": "test", "client_secret": "fixture",
                    "scopes": ["openid"], "session_keys": BASE64_URL_SAFE_NO_PAD.encode([1; 32]),
                }
            }
        }))
        .expect("BFF configuration");
        let db = TestDb::start().await;
        let pool = db.db().pool();
        let sources =
            obsr_backend::source::BackendSourceService::connect(db.db().clone(), "unused")
                .expect("source client");
        let api = Api::new(&config, pool.clone(), None, Arc::new(sources)).expect("configured API");
        let token = BASE64_URL_SAFE_NO_PAD.encode([2; 32]);
        let cookie = format!("__Host-obsr_session={token}");
        let mut tx = pool.begin().await.expect("begin test transaction");
        let user = PgUsers
            .login_upsert(
                &mut tx,
                OidcIdentity {
                    issuer: ISSUER,
                    subject: "test-subject",
                },
                &"alice".parse().expect("valid login"),
                UserProfile::default(),
            )
            .await
            .expect("create test user");
        let now = OffsetDateTime::now_utc();
        PgSessions
            .create(
                &mut tx,
                NewSession {
                    id_hash: SessionHash(Sha256::digest(&token).into()),
                    user_id: user.id,
                    csrf_secret: &[3; 32],
                    tokens: SessionTokens {
                        refresh_token_sealed: None,
                        id_token_sealed: None,
                        access_expires_at: now + Duration::from_secs(300),
                        idp_sid: None,
                    },
                    expires_at: now + Duration::from_secs(3600),
                },
            )
            .await
            .expect("seed live session");
        tx.commit().await.expect("commit test session");

        let current = api
            .router()
            .oneshot(
                Request::get("/ui-api/v1/session")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .expect("current request"),
            )
            .await
            .expect("session status");
        let status: Value = serde_json::from_slice(
            &to_bytes(current.into_body(), 4096)
                .await
                .expect("session body"),
        )
        .expect("session JSON");
        let csrf = status["csrf_token"]
            .as_str()
            .expect("session supplies CSRF token");
        let router: Router = Router::new()
            .route(WRITE, any(|| async { StatusCode::NO_CONTENT }))
            .route_layer(middleware::from_fn_with_state(api.0, ui::authenticate));

        for method in [Method::PUT, Method::PATCH, Method::DELETE] {
            for (session, token, expected) in [
                (None, None, StatusCode::UNAUTHORIZED),
                (Some(cookie.as_str()), None, StatusCode::FORBIDDEN),
                (Some(cookie.as_str()), Some(csrf), StatusCode::NO_CONTENT),
            ] {
                let mut request = Request::builder().method(method.clone()).uri(WRITE);
                if let Some(session) = session {
                    request = request.header(header::COOKIE, session);
                }
                if let Some(token) = token {
                    request = request.header("x-csrf-token", token);
                }
                let response = router
                    .clone()
                    .oneshot(request.body(Body::empty()).expect("mutation request"))
                    .await
                    .expect("mutation response");
                assert_eq!(response.status(), expected, "{method}, {expected}");
            }
        }
        db.close().await;
    }
}
