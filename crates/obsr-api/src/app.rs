use std::{fmt, ops::Deref, sync::Arc, time::Duration};

use axum::{
    Router,
    extract::{DefaultBodyLimit, State},
    http::{HeaderName, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use ipnet::IpNet;
use obsr_config::components::ApiConfig;
use obsr_db::redis::Redis;
use obsr_telemetry::{Health, MetricsHandle};
use sqlx::{Connection, PgPool};
use tokio_util::sync::CancellationToken;
use tower::ServiceBuilder;
use tower_http::{
    limit::RequestBodyLimitLayer,
    request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer},
    sensitive_headers::SetSensitiveRequestHeadersLayer,
    trace::TraceLayer,
};
use url::Url;

use crate::{
    auth::{Bearer, well_known},
    authz::Authz,
    error::ApiError,
    middleware as api_middleware, routes,
};

pub(crate) const REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");

#[derive(Clone)]
pub(crate) struct AppState(Arc<StateInner>);

pub(crate) struct StateInner {
    pub(crate) pool: PgPool,
    pub(crate) bearer: Bearer,
    pub(crate) authz: Authz,
    pub(crate) resource: Url,
    pub(crate) configured_issuer: Url,
    pub(crate) metadata_path: String,
    pub(crate) trusted_proxies: Vec<IpNet>,
    pub(crate) limits: api_middleware::RateLimits,
    max_body_size: usize,
}

impl Deref for AppState {
    type Target = StateInner;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// Configured HTTP API with shared authentication and request quotas.
#[derive(Clone)]
pub struct Api(AppState);

impl fmt::Debug for Api {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Api").finish_non_exhaustive()
    }
}

impl Api {
    /// Creates the application without contacting the identity provider.
    ///
    /// # Errors
    ///
    /// Returns an error if the verifier or bearer challenge cannot be configured.
    pub fn new(config: &ApiConfig, pool: PgPool, cache: Option<Redis>) -> anyhow::Result<Self> {
        let resource = config.public.api_url.clone();
        let metadata_url = well_known::metadata_url(&resource);
        anyhow::ensure!(
            !metadata_url.path().contains(['{', '}']),
            "public.api_url must percent-encode braces in the path"
        );
        let authz = Authz::new(pool.clone(), cache);
        let bearer = Bearer::new(&config.oidc, pool.clone(), &authz, &metadata_url)?;
        Ok(Self(AppState(Arc::new(StateInner {
            pool,
            bearer,
            authz,
            resource,
            configured_issuer: config.oidc.issuer.clone(),
            metadata_path: metadata_url.path().into(),
            trusted_proxies: config.api.trusted_proxies.clone(),
            limits: api_middleware::RateLimits::new(&config.api.rate_limit),
            max_body_size: config.api.max_body_size.get(),
        }))))
    }

    /// Builds the public router. Serve with socket connect information for client IP quotas.
    pub fn router(&self) -> Router {
        let state = &self.0;
        let mut router = routes::router().route(well_known::PATH, get(well_known::get));
        if state.metadata_path != well_known::PATH {
            router = router.route(&state.metadata_path, get(well_known::get));
        }

        router
            .fallback(|| async { ApiError::missing() })
            .method_not_allowed_fallback(routes::method_not_allowed)
            .layer(DefaultBodyLimit::disable())
            .layer(middleware::from_fn_with_state(
                state.clone(),
                api_middleware::access,
            ))
            // Rebox the limited body at the router boundary so the auth middleware
            // receives Axum's request type without buffering the request stream.
            .layer(RequestBodyLimitLayer::new(state.max_body_size))
            .layer(
                ServiceBuilder::new()
                    .layer(SetRequestIdLayer::new(REQUEST_ID, MakeRequestUuid))
                    .layer(PropagateRequestIdLayer::new(REQUEST_ID))
                    .layer(SetSensitiveRequestHeadersLayer::new([
                        header::AUTHORIZATION,
                        header::COOKIE,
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

    /// Periodically frees inactive rate-limit keys until shutdown.
    pub async fn rate_limit_cleanup(&self, shutdown: CancellationToken) {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = interval.tick() => self.0.limits.retain_recent(),
            }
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
