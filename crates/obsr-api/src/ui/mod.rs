//! Browser session, JSON and event endpoints, separate from bearer routes.

mod access;
mod auth;
mod cookie;
mod csrf;
pub(crate) mod events;
pub(crate) mod openapi;
pub(crate) mod problem;
mod return_to;
mod seal;
mod session;
pub(crate) mod sse;
mod v1;

use std::{sync::Arc, time::Duration};

use anyhow::Context;
use axum::{
    Router,
    http::{HeaderValue, StatusCode, header},
    middleware,
    response::{IntoResponse, Response},
    routing::get,
};
use moka::future::Cache;
use obsr_config::{components::ApiConfig, sections::DomainMode};
use obsr_db::auth::sessions::SessionHash;
use obsr_oidc::{RelyingParty, RelyingPartyConfig};
use tokio::sync::{Mutex, Semaphore};
use url::{Host, Url};
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::{app::AppState, auth::Bearer, error::ApiError};

pub(crate) use access::authenticate;
pub(crate) use session::cleanup;
pub(crate) use v1::commit::{CheckedEdit, SourceUpsert, commit_checked};
pub(crate) use v1::credentials::CredentialDeletion;
pub(crate) use v1::rebuild::{RebuildRequest, prepare_rebuild};

pub(super) const LOGIN_PATH: &str = "/ui-api/v1/auth/login";
pub(super) const CALLBACK_PATH: &str = "/ui-api/v1/auth/callback";
pub(super) const LOGOUT_PATH: &str = "/ui-api/v1/auth/logout";
pub(super) const LOGOUT_REDIRECT_PATH: &str = "/ui-api/v1/auth/logout/redirect";
pub(super) const SESSION_PATH: &str = "/ui-api/v1/session";
const COMPONENTS_PATH: &str = "/ui-api/v1/components";
const SEARCH_PATH: &str = "/ui-api/v1/search";

pub(crate) struct Bff {
    rp: RelyingParty,
    keys: seal::KeyRing,
    ui_base: Url,
    client_id: String,
    idle_timeout: Duration,
    max_lifetime: Duration,
    login_timeout: Duration,
    accounts: Cache<i64, Arc<session::Account>>,
    refresh_locks: Cache<SessionHash, Arc<Mutex<()>>>,
    refresh_permits: Semaphore,
}

impl Bff {
    pub(crate) fn new(config: &ApiConfig, bearer: &Bearer) -> anyhow::Result<Option<Self>> {
        let Some(web) = &config.oidc.web_client else {
            return Ok(None);
        };
        let ui_base = if config.public.domain_mode == DomainMode::Single {
            &config.public.api_url
        } else {
            config
                .public
                .ui_url
                .as_ref()
                .context("public.ui_url is required for BFF login")?
        };
        let local = match ui_base.host() {
            Some(Host::Domain(name)) => name.eq_ignore_ascii_case("localhost"),
            Some(Host::Ipv4(addr)) => addr.is_loopback(),
            Some(Host::Ipv6(addr)) => addr.is_loopback(),
            None => false,
        };
        anyhow::ensure!(
            ui_base.has_host()
                && ui_base.username().is_empty()
                && ui_base.password().is_none()
                && ui_base.path() == "/"
                && ui_base.query().is_none()
                && ui_base.fragment().is_none()
                && (ui_base.scheme() == "https" || (ui_base.scheme() == "http" && local)),
            "BFF public URL must be an HTTPS origin (HTTP only on loopback)"
        );
        let keys = web
            .session_keys
            .as_ref()
            .context("oidc.web_client.session_keys_file is required")?;
        Ok(Some(Self {
            rp: RelyingParty::new(
                Arc::clone(&bearer.verifier),
                RelyingPartyConfig {
                    client_id: web.client_id.clone(),
                    client_secret: web.client_secret.expose().into(),
                    redirect_uri: ui_base.join(CALLBACK_PATH)?,
                    scopes: web.scopes.clone(),
                    post_logout_redirect_uri: ui_base.clone(),
                },
            ),
            keys: seal::KeyRing::parse(keys.expose())?,
            ui_base: ui_base.clone(),
            client_id: web.client_id.clone(),
            idle_timeout: web.session.idle_timeout.as_std(),
            max_lifetime: web.session.max_lifetime.as_std(),
            login_timeout: web.session.login_timeout.as_std(),
            accounts: Cache::builder()
                .max_capacity(10_000)
                .time_to_live(config.oidc.identity_cache_ttl.as_std())
                .build(),
            refresh_locks: Cache::builder()
                .max_capacity(10_000)
                .time_to_idle(Duration::from_secs(60))
                .build(),
            refresh_permits: Semaphore::new(16),
        }))
    }
}

pub(crate) fn is_ui_path(path: &str) -> bool {
    path == "/ui-api" || path.starts_with("/ui-api/")
}

pub(crate) fn no_store(mut response: Response) -> Response {
    let headers = response.headers_mut();
    if headers
        .get(header::CACHE_CONTROL)
        .is_none_or(|value| value != "private, no-store")
    {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    response
}

#[derive(Debug)]
pub(crate) struct UiError(pub(crate) ApiError);

impl<T> From<T> for UiError
where
    ApiError: From<T>,
{
    fn from(error: T) -> Self {
        Self(ApiError::from(error))
    }
}

impl IntoResponse for UiError {
    fn into_response(self) -> Response {
        self.0.into_problem()
    }
}

fn documented() -> OpenApiRouter<AppState> {
    documented_business()
        .routes(routes!(access::current))
        .routes(routes!(auth::login))
        .routes(routes!(auth::logout))
}

pub(crate) fn documented_business() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(v1::components::get_components))
        .merge(v1::instance::router())
        .merge(v1::sources::router())
        .merge(v1::package_diff::router())
        .merge(v1::search::router())
        .merge(v1::delete::router())
        .merge(v1::keys::router())
        .merge(v1::binaries::router())
        .merge(v1::assignments::router())
        .merge(v1::flag_baseline::router())
        .merge(v1::create::router())
        .merge(v1::commit::router())
        .merge(v1::rebuild::router())
        .merge(v1::build_control::router())
        .merge(v1::meta::router())
        .merge(v1::resource_policy::router())
        .merge(v1::resource_pools::router())
        .merge(v1::resource_statistics::router())
        .merge(v1::resources::router())
        .merge(v1::results::router())
        .merge(v1::history::router())
        .merge(v1::logs::router())
        .merge(v1::services::router())
        .merge(v1::scc_policy::router())
        .merge(v1::scmsync::router())
        .merge(v1::yocto::router())
        .merge(v1::yocto_builds::router())
        .merge(v1::yocto_plans::router())
        .merge(v1::layers::router())
        .merge(v1::domains::router())
        .merge(v1::credentials::router())
        .merge(v1::egress::router())
}

pub(crate) fn router(state: &AppState) -> Router<AppState> {
    let (mut router, _) = documented().split_for_parts();
    if state.ui.is_some() {
        router = router
            .route(CALLBACK_PATH, get(auth::callback))
            .route(LOGOUT_REDIRECT_PATH, get(auth::logout_redirect));
    }
    protected(router, state).nest(
        "/ui-api",
        Router::new().fallback(|| async { no_store(ApiError::missing().into_problem()) }),
    )
}

pub(crate) fn uploads(state: &AppState) -> Router<AppState> {
    protected(documented_uploads(), state)
}

pub(crate) fn documented_uploads() -> Router<AppState> {
    v1::commit::uploads().split_for_parts().0
}

fn protected(router: Router<AppState>, state: &AppState) -> Router<AppState> {
    router
        .method_not_allowed_fallback(|| async {
            crate::routes::method_not_allowed().await.into_problem()
        })
        .route_layer(middleware::from_fn_with_state(state.clone(), authenticate))
        .layer(middleware::map_response(|response: Response| async {
            // Extractor rejections are plain text and may echo request data.
            if matches!(
                response.status(),
                StatusCode::BAD_REQUEST
                    | StatusCode::UNPROCESSABLE_ENTITY
                    | StatusCode::UNSUPPORTED_MEDIA_TYPE
            ) && response
                .extensions()
                .get::<crate::error::ErrorCode>()
                .is_none()
            {
                no_store(
                    ApiError::new(
                        StatusCode::BAD_REQUEST,
                        "invalid_request",
                        "Invalid path, query or JSON body",
                    )
                    .into_problem(),
                )
            } else {
                no_store(response)
            }
        }))
}
