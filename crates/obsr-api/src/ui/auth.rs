use std::time::Duration;

use axum::{
    Extension, Json,
    extract::{Query, State, rejection::QueryRejection},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use obsr_db::auth::{
    sessions::{
        LoginStateHash, NewLoginRequest, NewSession, PgSessions, SessionHash, SessionRepository,
        SessionTokens,
    },
    users::{PgUsers, UserRepository},
};
use obsr_oidc::RpError;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use url::Url;

use super::{
    Bff, LOGOUT_REDIRECT_PATH, access, cookie, return_to, seal,
    session::{self, LiveSession},
};
use crate::{
    app::AppState,
    auth::{Principal, PrincipalKind},
    error::ApiError,
};

const PKCE_LABEL: &[u8] = b"pkce";
const HANDOFF_LABEL: &[u8] = b"logout_handoff";
const HANDOFF_COOKIE: &str = "__Host-obsr_logout";
const HANDOFF_LIFETIME: Duration = Duration::from_secs(60);
// Leave room for the cookie name and attributes within browsers' 4096-byte limit.
const HANDOFF_LIMIT: usize = 3800;

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub(super) struct LoginQuery {
    /// Root-relative destination after login, up to 2048 UTF-8 bytes.
    /// Control characters and paths starting with `//` or `/\` are invalid.
    /// Invalid or omitted values are replaced by `/`.
    #[param(max_length = 2048)]
    return_to: Option<String>,
}

/// Begin login through a top-level browser navigation.
#[utoipa::path(
    get,
    path = super::LOGIN_PATH,
    operation_id = "beginLogin",
    params(LoginQuery),
    responses((status = 303, description = "Navigate to the identity provider",
        headers(("Location" = String, description = "Identity provider authorization URL"))))
)]
pub(super) async fn login(
    State(state): State<AppState>,
    query: Result<Query<LoginQuery>, QueryRejection>,
) -> Response {
    let Some(bff) = state.ui.as_ref() else {
        return ApiError::missing().into_problem();
    };
    let destination = return_to::validate(
        query
            .as_ref()
            .ok()
            .and_then(|query| query.return_to.as_deref()),
    );
    match begin_login(&state, bff, destination).await {
        Ok(response) => response,
        Err(error) => error.into_problem(),
    }
}

async fn begin_login(state: &AppState, bff: &Bff, destination: &str) -> Result<Response, ApiError> {
    let request = bff
        .rp
        .authorization_request()
        .await
        .map_err(|_| session::unavailable())?;
    let hash = LoginStateHash(seal::hash(&request.state));
    let verifier = bff
        .keys
        .seal(PKCE_LABEL, &hash.0, &request.pkce_verifier)
        .map_err(ApiError::internal)?;
    let mut tx = state.pool.begin().await.map_err(ApiError::internal)?;
    PgSessions
        .create_login_request(
            &mut tx,
            NewLoginRequest {
                state_hash: hash,
                pkce_verifier_sealed: &verifier,
                nonce: &request.nonce,
                return_to: destination,
                expires_at: OffsetDateTime::now_utc() + bff.login_timeout,
            },
        )
        .await
        .map_err(ApiError::internal)?;
    tx.commit().await.map_err(ApiError::internal)?;
    let mut response = redirect(&request.url);
    cookie::set(
        response.headers_mut(),
        cookie::LOGIN,
        request.state,
        bff.login_timeout,
    );
    Ok(response)
}

#[derive(Deserialize)]
pub(super) struct CallbackQuery {
    state: Option<String>,
    code: Option<String>,
    error: Option<String>,
}

pub(super) async fn callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<CallbackQuery>, QueryRejection>,
) -> Response {
    let Some(bff) = state.ui.as_ref() else {
        return ApiError::missing().into_problem();
    };
    let result = match query {
        Ok(Query(query)) => finish_login(&state, bff, &headers, query).await,
        Err(_) => Err("invalid_state"),
    };
    let mut response = match result {
        Ok(response) => response,
        Err(reason) => {
            tracing::info!(target: "obsr_api::audit", event = "ui_login", reason, "UI login rejected");
            let mut destination = bff.ui_base.clone();
            destination
                .query_pairs_mut()
                .append_pair("login_error", reason);
            redirect(&destination)
        }
    };
    cookie::clear(response.headers_mut(), cookie::LOGIN);
    response
}

async fn finish_login(
    state: &AppState,
    bff: &Bff,
    headers: &HeaderMap,
    query: CallbackQuery,
) -> Result<Response, &'static str> {
    let browser_state = cookie::read(headers, cookie::LOGIN)
        .ok()
        .flatten()
        .and_then(seal::token_bytes)
        .ok_or("invalid_state")?;
    let state_parameter = query.state.as_deref().ok_or("invalid_state")?;
    let response_state = seal::token_bytes(state_parameter).ok_or("invalid_state")?;
    aws_lc_rs::constant_time::verify_slices_are_equal(&browser_state, &response_state)
        .map_err(|_| "invalid_state")?;
    let hash = LoginStateHash(seal::hash(state_parameter));
    let mut tx = state.pool.begin().await.map_err(login_db)?;
    let request = PgSessions
        .take_login_request(&mut tx, hash)
        .await
        .map_err(login_db)?;
    tx.commit().await.map_err(login_db)?;
    let request = request.ok_or("login_expired")?;
    if query.error.is_some() {
        return Err("access_denied");
    }
    let code = query
        .code
        .as_deref()
        .filter(|code| !code.is_empty())
        .ok_or("invalid_grant")?;
    let verifier = bff
        .keys
        .open(PKCE_LABEL, &hash.0, &request.pkce_verifier_sealed)
        .map_err(|_| "invalid_state")?;
    let tokens = bff
        .rp
        .exchange_code(code, &verifier, &request.nonce)
        .await
        .map_err(|error| match error {
            RpError::InvalidGrant => "invalid_grant",
            _ if error.is_unavailable() => "idp_unavailable",
            _ => "invalid_token",
        })?;
    let id = tokens.id_token.as_ref().ok_or("invalid_token")?;
    let verified = session::verify(state, bff, &tokens)
        .await
        .map_err(login_identity)?;
    let now = OffsetDateTime::now_utc();
    let access_expires_at = session::access_expiry(now, tokens.expires_in, &verified);
    if access_expires_at <= now {
        return Err("invalid_token");
    }
    let Principal::User {
        user_id,
        login,
        kind: PrincipalKind::Human,
        ..
    } = state
        .bearer
        .identity
        .resolve(verified)
        .await
        .map_err(login_identity)?
    else {
        return Err("invalid_token");
    };
    let token = seal::encode(&seal::random().map_err(login_db)?);
    let hash = SessionHash(seal::hash(&token));
    let csrf_secret = seal::random().map_err(login_db)?;
    let refresh = tokens
        .refresh_token
        .as_deref()
        .map(|value| bff.keys.seal(session::REFRESH_LABEL, &hash.0, value))
        .transpose()
        .map_err(login_db)?;
    let id_token = bff
        .keys
        .seal(session::ID_TOKEN_LABEL, &hash.0, &id.raw)
        .map_err(login_db)?;
    let mut tx = state.pool.begin().await.map_err(login_db)?;
    if PgUsers
        .get_by_id(&mut tx, user_id)
        .await
        .map_err(login_db)?
        .is_none_or(|user| user.suspended_at.is_some())
    {
        return Err("inactive_user");
    }
    if let Ok(Some(old_hash)) = access::cookie_hash(headers) {
        PgSessions
            .revoke(&mut tx, old_hash)
            .await
            .map_err(login_db)?;
    }
    let expires_at = now + bff.max_lifetime;
    PgSessions
        .create(
            &mut tx,
            NewSession {
                id_hash: hash,
                user_id,
                csrf_secret: &csrf_secret,
                tokens: SessionTokens {
                    refresh_token_sealed: refresh.as_deref(),
                    id_token_sealed: Some(&id_token),
                    access_expires_at,
                    idp_sid: id.sid.as_deref(),
                },
                expires_at,
            },
        )
        .await
        .map_err(login_db)?;
    tx.commit().await.map_err(login_db)?;
    bff.accounts.invalidate(&user_id).await;
    tracing::info!(target: "obsr_api::audit", event = "ui_login", %login, "UI login completed");
    // Concatenate only after the configured origin; the path cannot override it.
    let path = return_to::validate(Some(&request.return_to));
    let destination = Url::parse(&format!("{}{}", bff.ui_base, &path[1..]))
        .unwrap_or_else(|_| bff.ui_base.clone());
    let mut response = redirect(&destination);
    let remaining = Duration::try_from(expires_at - OffsetDateTime::now_utc()).unwrap_or_default();
    cookie::set(response.headers_mut(), cookie::SESSION, token, remaining);
    Ok(response)
}

fn login_db(error: impl std::fmt::Display) -> &'static str {
    ApiError::internal(error);
    "idp_unavailable"
}

fn login_identity(error: ApiError) -> &'static str {
    match error.code() {
        "identity_provider_unavailable" | "uncaught_exception" => "idp_unavailable",
        "invalid_login" => "invalid_login",
        "login_conflict" => "login_conflict",
        "identity_conflict" => "identity_conflict",
        "inactive_user" => "inactive_user",
        _ => "invalid_token",
    }
}

#[derive(Serialize, utoipa::ToSchema)]
struct Logout {
    /// Top-level navigation destination: a local handoff, the UI or the identity provider.
    #[schema(format = "uri-reference")]
    logout_url: String,
}

/// End the current browser session.
#[utoipa::path(
    post,
    path = super::LOGOUT_PATH,
    operation_id = "logout",
    security((), ("sessionCookie" = [])),
    params(("X-CSRF-Token" = Option<String>, Header,
        description = "Required when a live session exists. Read the token from the current session.")),
    responses((status = 200, description = "Local session ended; navigate to the logout URL", body = Logout))
)]
pub(super) async fn logout(
    State(state): State<AppState>,
    live: Option<Extension<LiveSession>>,
) -> Response {
    let Some(bff) = state.ui.as_ref() else {
        return ApiError::missing().into_problem();
    };
    let mut logout_url = bff.ui_base.to_string();
    let mut handoff = None;
    if let Some(Extension(live)) = live {
        if let Err(error) = session::revoke(&state.pool, live.hash).await {
            return error.into_problem();
        }
        let hint = live.row.id_token_sealed.as_deref().and_then(|value| {
            bff.keys
                .open(session::ID_TOKEN_LABEL, &live.hash.0, value)
                .ok()
        });
        if let Some(hint) = hint.and_then(|hint| seal_handoff(bff, &hint)) {
            // IdP tokens are never returned in JSON. A top-level redirect takes the hint
            // from an encrypted HttpOnly cookie after the local session has been revoked.
            handoff = Some(hint);
            logout_url = LOGOUT_REDIRECT_PATH.into();
        } else if let Ok(Some(url)) = bff.rp.end_session_url(None).await {
            // The provider can still log out via client_id and user confirmation.
            logout_url = url.into();
        }
    }
    let mut response = Json(Logout { logout_url }).into_response();
    cookie::clear(response.headers_mut(), cookie::SESSION);
    if let Some(handoff) = handoff {
        cookie::set(
            response.headers_mut(),
            HANDOFF_COOKIE,
            handoff,
            HANDOFF_LIFETIME,
        );
    } else {
        cookie::clear(response.headers_mut(), HANDOFF_COOKIE);
    }
    response
}

fn seal_handoff(bff: &Bff, hint: &str) -> Option<String> {
    if hint.len() >= HANDOFF_LIMIT * 3 / 4 {
        return None;
    }
    let expires = (OffsetDateTime::now_utc() + HANDOFF_LIFETIME).unix_timestamp();
    let sealed = bff
        .keys
        .seal(HANDOFF_LABEL, &[0; 32], &format!("{expires}.{hint}"))
        .ok()?;
    let encoded = seal::encode(&sealed);
    (encoded.len() <= HANDOFF_LIMIT).then_some(encoded)
}

pub(super) async fn logout_redirect(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(bff) = state.ui.as_ref() else {
        return ApiError::missing().into_problem();
    };
    let mut destination = bff.ui_base.clone();
    // An HTTP client without Fetch Metadata still gets a redirect; browser fetch
    // requests cannot request a navigation mode or read this redirect's Location.
    let is_navigation = headers
        .get("sec-fetch-mode")
        .is_none_or(|mode| mode == "navigate");
    if !is_navigation {
        return ApiError::new(
            StatusCode::FORBIDDEN,
            "navigation_required",
            "Navigation required",
        )
        .into_problem();
    }
    if let Some(hint) = open_handoff(bff, &headers)
        && let Ok(Some(url)) = bff.rp.end_session_url(Some(&hint)).await
    {
        destination = url;
    }
    let mut response = redirect(&destination);
    cookie::clear(response.headers_mut(), HANDOFF_COOKIE);
    response
}

fn open_handoff(bff: &Bff, headers: &HeaderMap) -> Option<String> {
    let value = cookie::read_raw(headers, HANDOFF_COOKIE).ok().flatten()?;
    if value.len() > HANDOFF_LIMIT {
        return None;
    }
    let sealed = URL_SAFE_NO_PAD.decode(value).ok()?;
    let payload = bff.keys.open(HANDOFF_LABEL, &[0; 32], &sealed).ok()?;
    let (expiry, hint) = payload.split_once('.')?;
    let expiry = expiry.parse::<i64>().ok()?;
    (expiry > OffsetDateTime::now_utc().unix_timestamp()).then(|| hint.to_owned())
}

fn redirect(url: &Url) -> Response {
    let mut response = match HeaderValue::from_str(url.as_str()) {
        Ok(location) => (StatusCode::SEE_OTHER, [(header::LOCATION, location)]).into_response(),
        Err(_) => ApiError::new(
            StatusCode::BAD_GATEWAY,
            "idp_unavailable",
            "Invalid redirect destination",
        )
        .into_problem(),
    };
    response.headers_mut().insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("no-referrer"),
    );
    response
}
