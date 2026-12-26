mod adapters;
pub(crate) mod dev;
mod diag;
mod downloads;
mod egress;
mod ops;
mod pages;
mod source;
mod transport;
mod writes;
pub(crate) use writes::conditional;

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use anyhow::Context;
use axum::{
    Json, Router,
    body::{Body, HttpBody as _, to_bytes},
    extract::Request,
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine as _};
use obsr_config::{components::McpConfig, sections::ApiOidcConfig};
use obsr_db::auth::users::{OidcIdentity, PgUsers, UserRepository};
use obsr_oidc::{TokenSource, VerifiedToken, Verifier, VerifierConfig};
use serde::Serialize;
use serde_json::Value;
use sqlx::PgPool;
use tower::ServiceExt as _;
use uuid::Uuid;

use crate::{
    app::{AppState, REQUEST_ID},
    auth::{AuthPolicy, Credential, Principal, PrincipalKind},
    authz::{Authz, Subject},
    middleware::audit::ClientIp,
    routes::instance::about_data,
};

use self::{ops::Adapter, transport::ListenerSettings};
pub(crate) use pages::PIN_HEADER;
pub use transport::McpListener;

type Params = BTreeMap<String, String>;

/// The request is a bounded MCP read and must use the pure backend paths.
#[derive(Clone, Copy, Default)]
pub(crate) struct PureRead;

#[derive(Clone, Copy)]
pub(crate) struct ConditionalWrite;

pub(crate) struct Mcp {
    listener: ListenerSettings,
    state: Arc<StateInner>,
}

struct StateInner {
    verifier: Verifier,
    rw_audience: String,
    ro_audience: String,
    client_logins: BTreeMap<String, String>,
    pool: PgPool,
    authz: Authz,
    catalog: ops::Catalog,
    writes: writes::Catalog,
    write_limits: governor::DefaultKeyedRateLimiter<i64>,
    chunk_limits: governor::DefaultKeyedRateLimiter<i64>,
    keys: pages::Keys,
    dev: Option<dev::DevDiagnostics>,
}

#[derive(Clone)]
struct Dispatch {
    auth: Arc<StateInner>,
    app: AppState,
    business: Router,
}

impl Mcp {
    pub(crate) fn new(
        config: &McpConfig,
        oidc: &ApiOidcConfig,
        pool: PgPool,
        authz: Authz,
        dev: Option<dev::DevDiagnostics>,
    ) -> anyhow::Result<Self> {
        let rw_audience = config.rw_audience().to_owned();
        let ro_audience = config.ro_audience().to_owned();
        let verifier = Verifier::new(VerifierConfig {
            issuer: oidc.issuer.clone(),
            audiences: vec![rw_audience.clone(), ro_audience.clone()],
            clock_skew: Duration::ZERO,
            jwks_cache_ttl: oidc.jwks_cache_ttl.as_std(),
            insecure_allow_http_issuer: oidc.insecure_allow_http_issuer,
            ca_file: oidc.ca_file.clone(),
            introspection: None,
        })
        .context("configure MCP OIDC verifier")?;
        let keys = config
            .cursor_keys()
            .context("MCP requires mcp.cursor_keys_file")?;
        Ok(Self {
            listener: ListenerSettings::from(config),
            state: Arc::new(StateInner {
                verifier,
                rw_audience,
                ro_audience,
                client_logins: oidc.client_logins.clone(),
                pool,
                authz,
                catalog: ops::Catalog::load()?,
                writes: writes::Catalog::load()?,
                write_limits: writes::rate_limits(),
                chunk_limits: governor::RateLimiter::keyed(governor::Quota::per_minute(
                    std::num::NonZeroU32::new(60).expect("nonzero quota"),
                )),
                keys: pages::Keys::new(keys.all()).context("configure MCP read keys")?,
                dev,
            }),
        })
    }

    pub(crate) async fn bind(&self, app: &AppState) -> anyhow::Result<McpListener> {
        let business = crate::routes::router()
            .merge(crate::ui::documented_business().split_for_parts().0)
            .merge(crate::routes::files::uploads())
            .merge(crate::routes::build::uploads())
            .merge(crate::ui::documented_uploads())
            .with_state(app.clone());
        let router = Router::new().fallback(egress::record).with_state(Dispatch {
            auth: Arc::clone(&self.state),
            app: app.clone(),
            business,
        });
        McpListener::bind(&self.listener, router).await
    }

    pub(crate) fn retain_recent(&self) {
        self.state.write_limits.retain_recent();
        self.state.chunk_limits.retain_recent();
        if let Some(dev) = &self.state.dev {
            dev.retain_recent();
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Mode {
    Rw,
    Ro,
}

impl Mode {
    const fn name(self) -> &'static str {
        match self {
            Self::Rw => "rw",
            Self::Ro => "ro",
        }
    }
}

#[derive(Clone, Copy)]
enum Read<'a> {
    Principal,
    About,
    Business(&'a ops::ReadOp),
}

#[derive(Serialize)]
struct PrincipalBody {
    subject_id: i64,
    admin: bool,
    dev_allowed: bool,
}

#[derive(Serialize)]
struct AboutBody {
    title: String,
    description: String,
    revision: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    commit: Option<String>,
}

struct Identity {
    principal: Principal,
    subject: Subject,
    body: PrincipalBody,
}

fn read_route<'a>(catalog: &'a ops::Catalog, path: &str) -> Option<(Mode, Read<'a>)> {
    let (mode, path) = path.strip_prefix("/internal/mcp/v1/")?.split_once('/')?;
    let mode = match mode {
        "rw" => Mode::Rw,
        "ro" => Mode::Ro,
        _ => return None,
    };
    let operation = match path {
        "principal" => Read::Principal,
        "instance/about" => Read::About,
        _ => {
            let (tool, action) = path.strip_prefix("read/")?.split_once('/')?;
            Read::Business(catalog.get(tool, action)?)
        }
    };
    Some((mode, operation))
}

fn write_route(catalog: &writes::Catalog, path: &str) -> Option<writes::WriteOp> {
    let (tool, action) = path
        .strip_prefix("/internal/mcp/v1/rw/write/")?
        .split_once('/')?;
    catalog.get(tool, action)
}

async fn dispatch(state: Dispatch, request: Request) -> Response {
    let path = request.uri().path();
    if request.method() == Method::POST
        && let Some(operation) = write_route(&state.auth.writes, path)
    {
        return crate::ui::no_store(writes::dispatch(&state, operation, request).await);
    }
    let operation = if request.method() == Method::GET {
        read_route(&state.auth.catalog, path)
    } else {
        None
    };
    let Some((mode, operation)) = operation else {
        return crate::ui::no_store(StatusCode::NOT_FOUND.into_response());
    };
    if matches!(operation, Read::Business(op) if op.adapter == Some(Adapter::DevDiagnostic))
        && state.auth.dev.is_none()
    {
        return crate::ui::no_store(StatusCode::NOT_FOUND.into_response());
    }
    let start = std::time::Instant::now();
    let (trace_id, result) = match trace_id(request.headers()) {
        Ok(id) => (id.unwrap_or_else(Uuid::new_v4), Ok(request)),
        Err(()) => (Uuid::new_v4(), Err(StatusCode::BAD_REQUEST)),
    };
    let mut subject_id = None;
    let result = async {
        let request = result?;
        let diagnostic = matches!(
            operation,
            Read::Business(op) if matches!(op.adapter, Some(Adapter::Diagnostic(_) | Adapter::DevDiagnostic))
        );
        let diagnostic_uri = diagnostic.then(|| request.uri().clone());
        let params = match operation {
            Read::Business(_) if diagnostic => None,
            Read::Business(op) => Some(op.params(request.uri().query())?),
            _ if request.uri().query().is_none() => None,
            _ => return Err(StatusCode::BAD_REQUEST),
        };
        let identity = read(&state.auth, mode, request).await?;
        subject_id = Some(identity.body.subject_id);
        if let Read::Business(op) = operation {
            let params = if let Some(uri) = diagnostic_uri {
                if !identity.body.admin
                    || op.adapter == Some(Adapter::DevDiagnostic) && !identity.body.dev_allowed
                {
                    return Err(StatusCode::FORBIDDEN);
                }
                op.params(uri.query())?
            } else {
                params.ok_or(StatusCode::INTERNAL_SERVER_ERROR)?
            };
            if let Err(error) = state.app.limits.check(Some(&identity.principal), None) {
                let response = error.into_response();
                let mut limited = response.status().into_response();
                if let Some(retry) = response.headers().get(header::RETRY_AFTER) {
                    limited
                        .headers_mut()
                        .insert(header::RETRY_AFTER, retry.clone());
                }
                return Ok(limited);
            }
            let read = pages::ReadRequest {
                mode: mode.name(),
                subject_id: identity.body.subject_id,
                tool: op.tool,
                action: op.action,
                params: &params,
                trace: trace_id,
            };
            if op.adapter == Some(Adapter::DevDiagnostic) {
                let dev = state.auth.dev.as_ref().ok_or(StatusCode::NOT_FOUND)?;
                dev.check_quota(mode, identity.body.subject_id)?;
                return pages::execute_native(read, &state.auth.keys, |limit, boundary| {
                    dev.fetch(op.action, &params, limit, boundary)
                })
                .await;
            }
            if let Some(Adapter::Diagnostic(adapter)) = op.adapter {
                let params = &params;
                let app = &state.app;
                return pages::execute_native(
                    read,
                    &state.auth.keys,
                    |limit, boundary| async move {
                        diag::fetch(
                            app,
                            &identity.subject,
                            adapter,
                            params,
                            limit,
                            boundary.as_deref(),
                            &trace_id.to_string(),
                        )
                        .await
                        .map(Into::into)
                    },
                )
                .await;
            }
            return pages::execute(read, &state.auth.keys, op.profile, |fetch| {
                fetch_business(&state, op, &identity, &params, trace_id, fetch)
            })
            .await;
        }
        Ok(match operation {
            Read::Principal => Json(identity.body).into_response(),
            Read::About => about(),
            Read::Business(_) => return Err(StatusCode::BAD_REQUEST),
        })
    }
    .await;
    let mut response = match result {
        Ok(response) => response,
        Err(status) => status.into_response(),
    };
    let (tool, action) = match operation {
        Read::Principal => ("obsr_instance_read", "current_principal"),
        Read::About => ("obsr_instance_read", "about"),
        Read::Business(op) => (op.tool, op.action),
    };
    if matches!(operation, Read::Business(op) if op.adapter == Some(Adapter::DevDiagnostic)) {
        tracing::info!(
            %trace_id, ?mode, tool, action, subject_id,
            status = response.status().as_u16(),
            bytes = response.body().size_hint().exact(),
            "MCP dev diagnostic read"
        );
    } else {
        tracing::info!(
            %trace_id, ?mode, tool, action, subject_id,
            status = response.status().as_u16(),
            bytes = response.body().size_hint().exact(),
            elapsed_ms = start.elapsed().as_millis(),
            "MCP internal read"
        );
    }
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn fetch_business(
    state: &Dispatch,
    op: &ops::ReadOp,
    identity: &Identity,
    params: &Params,
    trace_id: Uuid,
    fetch: pages::Fetch,
) -> Result<Response, StatusCode> {
    if let Some(adapter) = op.adapter {
        return match adapter {
            Adapter::About => Ok(about()),
            Adapter::CurrentPrincipal => Ok(Json(&identity.body).into_response()),
            Adapter::Diagnostic(_) | Adapter::DevDiagnostic => {
                Err(StatusCode::INTERNAL_SERVER_ERROR)
            }
            Adapter::Source(adapter) => {
                source::execute(&state.app, adapter, &identity.subject, params, fetch).await
            }
            Adapter::Backend(adapter) => {
                adapters::execute(
                    &state.app,
                    adapter,
                    identity.principal.clone(),
                    identity.subject.clone(),
                    params,
                )
                .await
            }
        };
    }
    let mut request = Request::new(Body::empty());
    *request.uri_mut() = op.uri(params)?;
    request.headers_mut().insert(
        REQUEST_ID,
        HeaderValue::from_str(&trace_id.to_string())
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
    );
    for (header, value) in [
        (header::RANGE, fetch.range),
        (header::IF_MATCH, fetch.if_match),
    ] {
        if let Some(value) = value {
            request.headers_mut().insert(
                header,
                HeaderValue::from_str(&value).map_err(|_| StatusCode::BAD_REQUEST)?,
            );
        }
    }
    request.extensions_mut().insert(identity.principal.clone());
    request.extensions_mut().insert(identity.subject.clone());
    request.extensions_mut().insert(ClientIp(None));
    request.extensions_mut().insert(AuthPolicy::Authenticated);
    request.extensions_mut().insert(PureRead);
    match Authz::uncached_read(state.business.clone().oneshot(request)).await {
        Ok(response) => Ok(response),
        Err(never) => match never {},
    }
}

fn about() -> Response {
    let about = about_data();
    Json(AboutBody {
        title: about.title,
        description: about.description,
        revision: about.revision,
        commit: about.commit,
    })
    .into_response()
}

async fn read(state: &StateInner, mode: Mode, request: Request) -> Result<Identity, StatusCode> {
    let (parts, body) = request.into_parts();
    if parts.uri.scheme().is_some()
        || parts.uri.authority().is_some()
        || !valid_headers(&parts.headers)
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    // No request body or auxiliary credentials are part of this API.
    to_bytes(body, 0)
        .await
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    authenticate(state, mode, &parts.headers).await
}

async fn authenticate(
    state: &StateInner,
    mode: Mode,
    headers: &HeaderMap,
) -> Result<Identity, StatusCode> {
    let compact = bearer(headers).ok_or(StatusCode::UNAUTHORIZED)?;
    let token = state.verifier.verify(compact).await.map_err(|error| {
        if error.is_unavailable() {
            StatusCode::SERVICE_UNAVAILABLE
        } else {
            StatusCode::UNAUTHORIZED
        }
    })?;
    let expected = match mode {
        Mode::Rw => &state.rw_audience,
        Mode::Ro => &state.ro_audience,
    };
    if token.source != TokenSource::Jwt
        || !matches!(token.audiences.as_slice(), [audience] if audience == expected)
        || !access_type(compact, &token.claims)
    {
        return Err(StatusCode::UNAUTHORIZED);
    }
    state.principal(token).await
}

impl StateInner {
    async fn principal(&self, token: VerifiedToken) -> Result<Identity, StatusCode> {
        let user = {
            let mut conn = self
                .pool
                .acquire()
                .await
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
            PgUsers
                .get_by_identity(
                    &mut conn,
                    OidcIdentity {
                        issuer: &token.issuer,
                        subject: &token.subject,
                    },
                )
                .await
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
                .filter(|user| user.suspended_at.is_none())
                .ok_or(StatusCode::FORBIDDEN)?
        };
        let kind = match token
            .client_id
            .as_ref()
            .and_then(|client| self.client_logins.get(client))
        {
            Some(login) if login == user.login.as_str() => PrincipalKind::Machine,
            Some(_) => return Err(StatusCode::FORBIDDEN),
            None if self
                .client_logins
                .values()
                .any(|login| login == user.login.as_str()) =>
            {
                return Err(StatusCode::FORBIDDEN);
            }
            None => PrincipalKind::Human,
        };
        let mut principal = Principal::User {
            user_id: user.id,
            login: user.login,
            global_roles: Vec::new(),
            kind,
            credential: Credential::Bearer(token),
        };
        let subject = self
            .authz
            .subject_uncached(&principal)
            .await
            .map_err(|error| match error.status() {
                StatusCode::FORBIDDEN => StatusCode::FORBIDDEN,
                _ => StatusCode::SERVICE_UNAVAILABLE,
            })?;
        if let Principal::User { global_roles, .. } = &mut principal {
            global_roles.extend_from_slice(subject.global_roles());
        }
        Ok(Identity {
            principal,
            body: PrincipalBody {
                subject_id: user.id,
                admin: subject.is_admin(),
                dev_allowed: self.dev.as_ref().is_some_and(|dev| dev.allows(&subject)),
            },
            subject,
        })
    }
}

fn valid_headers(headers: &HeaderMap) -> bool {
    headers.keys().all(|name| match name.as_str() {
        "authorization" | "x-request-id" | "host" | "accept" | "accept-encoding" | "user-agent"
        | "connection" => true,
        "content-length" => {
            let mut values = headers.get_all(name).iter();
            values.next().is_some_and(|value| value == "0") && values.next().is_none()
        }
        _ => false,
    })
}

fn trace_id(headers: &HeaderMap) -> Result<Option<Uuid>, ()> {
    let mut values = headers.get_all(&REQUEST_ID).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    let raw = value.as_bytes();
    if raw.len() != 36 || values.next().is_some() {
        return Err(());
    }
    Uuid::try_parse_ascii(raw).map(Some).map_err(|_| ())
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let (scheme, compact) = values.next()?.to_str().ok()?.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") || values.next().is_some() {
        return None;
    }
    let compact = compact.trim_start_matches(' ');
    let mut segments = compact.split('.');
    let valid = (&mut segments).take(3).filter(|part| {
        !part.is_empty()
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    });
    (valid.count() == 3 && segments.next().is_none()).then_some(compact)
}

fn access_type(verified_compact: &str, claims: &Value) -> bool {
    // The compact token has already passed signature and claims verification. Its
    // protected header can identify RFC 9068 tokens; Keycloak uses JWT/Bearer.
    let Some(header) = verified_compact
        .split_once('.')
        .and_then(|(part, _)| BASE64_URL_SAFE_NO_PAD.decode(part).ok())
        .and_then(|encoded| serde_json::from_slice::<Value>(&encoded).ok())
    else {
        return false;
    };
    let mut access = false;
    for (value, access_markers, neutral) in [
        (
            header.get("typ"),
            &["at+jwt", "application/at+jwt"][..],
            Some("JWT"),
        ),
        (claims.get("typ"), &["Bearer"][..], None),
        (claims.get("token_use"), &["access"][..], None),
    ] {
        if let Some(value) = value {
            let Some(value) = value.as_str() else {
                return false;
            };
            if access_markers
                .iter()
                .any(|marker| value.eq_ignore_ascii_case(marker))
            {
                access = true;
            } else if !neutral.is_some_and(|marker| value.eq_ignore_ascii_case(marker)) {
                return false;
            }
        }
    }
    access
}
