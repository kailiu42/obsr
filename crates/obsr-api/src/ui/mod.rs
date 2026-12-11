//! Browser authentication, independent of the OBS XML bearer routes.

mod access;
mod auth;
mod cookie;
mod csrf;
pub(crate) mod problem;
mod return_to;
mod seal;
mod session;

use std::{sync::Arc, time::Duration};

use anyhow::Context;
use axum::{
    Router,
    http::{HeaderValue, header},
    middleware,
    response::Response,
    routing::{get, post},
};
use moka::future::Cache;
use obsr_config::{components::ApiConfig, sections::DomainMode};
use obsr_db::auth::sessions::SessionHash;
use obsr_oidc::{RelyingParty, RelyingPartyConfig};
use tokio::sync::{Mutex, Semaphore};
use url::{Host, Url};

use crate::{app::AppState, auth::Bearer, error::ApiError};

pub(crate) use access::authenticate;
pub(crate) use session::cleanup;

pub(super) const LOGIN_PATH: &str = "/ui-api/v1/auth/login";
pub(super) const CALLBACK_PATH: &str = "/ui-api/v1/auth/callback";
pub(super) const LOGOUT_PATH: &str = "/ui-api/v1/auth/logout";
pub(super) const LOGOUT_REDIRECT_PATH: &str = "/ui-api/v1/auth/logout/redirect";
pub(super) const SESSION_PATH: &str = "/ui-api/v1/session";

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
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

pub(crate) fn router(state: &AppState) -> Router<AppState> {
    let mut router = Router::new().route("/v1/session", get(access::current));
    if state.ui.is_some() {
        router = router
            .route("/v1/auth/login", get(auth::login))
            .route("/v1/auth/callback", get(auth::callback))
            .route("/v1/auth/logout", post(auth::logout))
            .route("/v1/auth/logout/redirect", get(auth::logout_redirect));
    }
    router
        .method_not_allowed_fallback(|| async {
            crate::routes::method_not_allowed().await.into_problem()
        })
        .route_layer(middleware::from_fn_with_state(state.clone(), authenticate))
        .fallback(|| async { ApiError::missing().into_problem() })
        .layer(middleware::map_response(|response| async {
            no_store(response)
        }))
}
