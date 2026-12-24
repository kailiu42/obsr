mod transport;

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use anyhow::Context;
use axum::{
    Json, Router,
    body::to_bytes,
    extract::{Request, State},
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
use uuid::Uuid;

use crate::{
    app::REQUEST_ID,
    auth::{Credential, Principal, PrincipalKind},
    authz::Authz,
    routes::instance::about_data,
};

use self::transport::ListenerSettings;
pub use transport::McpListener;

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
}

impl Mcp {
    pub(crate) fn new(
        config: &McpConfig,
        oidc: &ApiOidcConfig,
        pool: PgPool,
        authz: Authz,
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
        Ok(Self {
            listener: ListenerSettings::from(config),
            state: Arc::new(StateInner {
                verifier,
                rw_audience,
                ro_audience,
                client_logins: oidc.client_logins.clone(),
                pool,
                authz,
            }),
        })
    }

    pub(crate) async fn bind(&self) -> anyhow::Result<McpListener> {
        let router = Router::new()
            .fallback(dispatch)
            .with_state(Arc::clone(&self.state));
        McpListener::bind(&self.listener, router).await
    }
}

#[derive(Clone, Copy, Debug)]
enum Mode {
    Rw,
    Ro,
}

#[derive(Clone, Copy, Debug)]
enum Read {
    Principal,
    About,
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

async fn dispatch(State(state): State<Arc<StateInner>>, request: Request) -> Response {
    let (mode, operation) = match (request.method(), request.uri().path()) {
        (&Method::GET, "/internal/mcp/v1/rw/principal") => (Mode::Rw, Read::Principal),
        (&Method::GET, "/internal/mcp/v1/ro/principal") => (Mode::Ro, Read::Principal),
        (&Method::GET, "/internal/mcp/v1/rw/instance/about") => (Mode::Rw, Read::About),
        (&Method::GET, "/internal/mcp/v1/ro/instance/about") => (Mode::Ro, Read::About),
        _ => return StatusCode::NOT_FOUND.into_response(),
    };

    let start = std::time::Instant::now();
    let (trace_id, result) = match trace_id(request.headers()) {
        Ok(id) => (
            id.unwrap_or_else(Uuid::new_v4),
            read(&state, mode, request).await,
        ),
        Err(()) => (Uuid::new_v4(), Err(StatusCode::BAD_REQUEST)),
    };
    let mut subject_id = None;
    let mut response = match result {
        Ok(principal) => {
            subject_id = Some(principal.subject_id);
            match operation {
                Read::Principal => Json(principal).into_response(),
                Read::About => {
                    let about = about_data();
                    Json(AboutBody {
                        title: about.title,
                        description: about.description,
                        revision: about.revision,
                        commit: about.commit,
                    })
                    .into_response()
                }
            }
        }
        Err(status) => status.into_response(),
    };
    tracing::info!(
        %trace_id, ?mode, ?operation, subject_id,
        status = response.status().as_u16(),
        elapsed_ms = start.elapsed().as_millis(),
        "MCP internal read"
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn read(
    state: &StateInner,
    mode: Mode,
    request: Request,
) -> Result<PrincipalBody, StatusCode> {
    let (parts, body) = request.into_parts();
    if parts.uri.query().is_some()
        || parts.uri.scheme().is_some()
        || parts.uri.authority().is_some()
        || !valid_headers(&parts.headers)
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let compact = bearer(&parts.headers).ok_or(StatusCode::UNAUTHORIZED)?;
    // No request body or auxiliary credentials are part of this API.
    to_bytes(body, 0)
        .await
        .map_err(|_| StatusCode::BAD_REQUEST)?;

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
    async fn principal(&self, token: VerifiedToken) -> Result<PrincipalBody, StatusCode> {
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
        let subject = self
            .authz
            .subject_uncached(&Principal::User {
                user_id: user.id,
                login: user.login,
                global_roles: Vec::new(),
                kind,
                credential: Credential::Bearer(token),
            })
            .await
            .map_err(|error| match error.status() {
                StatusCode::FORBIDDEN => StatusCode::FORBIDDEN,
                _ => StatusCode::SERVICE_UNAVAILABLE,
            })?;
        Ok(PrincipalBody {
            subject_id: user.id,
            admin: subject.is_admin(),
            // Development diagnostics are not part of this listener.
            dev_allowed: false,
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
