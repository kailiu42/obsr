use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{OriginalUri, Request, State},
    http::{HeaderMap, Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use obsr_db::auth::sessions::{PgSessions, SessionHash, SessionRepository};
use obsr_model::types::{GlobalRole, Login};
use serde::Serialize;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use super::{
    Bff, CALLBACK_PATH, COMPONENTS_PATH, LOGIN_PATH, LOGOUT_PATH, LOGOUT_REDIRECT_PATH,
    SEARCH_PATH, SESSION_PATH, cookie, csrf, seal,
    session::{self, Account, LiveSession},
    sse,
};
use crate::{
    app::AppState,
    auth::{AuthPolicy, Principal},
    error::ApiError,
    middleware::audit::{ClientIp, LoginLabel},
};

pub(super) fn cookie_hash(headers: &HeaderMap) -> Result<Option<SessionHash>, ()> {
    cookie::read(headers, cookie::SESSION)
        .map(|token| token.map(|token| SessionHash(seal::hash(token))))
}

pub(crate) async fn authenticate(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Response {
    let path = request
        .extensions()
        .get::<OriginalUri>()
        .map_or_else(|| request.uri().path(), |original| original.0.path());
    let method = request.method();
    let safe = matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS);
    let current = path == SESSION_PATH && matches!(*method, Method::GET | Method::HEAD);
    let logout = path == LOGOUT_PATH && *method == Method::POST;
    let project_read =
        safe && (path == "/ui-api/v1/projects" || path.starts_with("/ui-api/v1/projects/"));
    let activity = if logout {
        Activity::Logout
    } else if project_read && sse::passive(path) {
        Activity::Stream
    } else {
        Activity::Active
    };
    let policy = request
        .extensions()
        .get::<AuthPolicy>()
        .copied()
        .unwrap_or(match path {
            LOGIN_PATH | CALLBACK_PATH | LOGOUT_REDIRECT_PATH | SESSION_PATH | LOGOUT_PATH => {
                AuthPolicy::Public
            }
            COMPONENTS_PATH if matches!(*method, Method::GET | Method::HEAD) => AuthPolicy::Public,
            SEARCH_PATH if safe => AuthPolicy::AnonymousIfAllowed,
            _ if project_read => AuthPolicy::AnonymousIfAllowed,
            _ => AuthPolicy::Authenticated,
        });
    let ip = request.extensions().get::<ClientIp>().and_then(|ip| ip.0);
    let bff = state.ui.as_ref();
    if !safe && bff.is_some_and(|bff| !csrf::same_origin(request.headers(), &bff.ui_base)) {
        return csrf_error().into_problem();
    }
    if policy == AuthPolicy::AnonymousOnly || (policy == AuthPolicy::Public && safe && !current) {
        if let Err(error) = state.limits.check(None, ip) {
            return error.into_problem();
        }
        if policy == AuthPolicy::AnonymousOnly {
            match state.authz.settings().await {
                Ok(settings) if settings.anonymous => {}
                Ok(_) => return ApiError::authentication_required().into_problem(),
                Err(error) => return error.into_problem(),
            }
        }
        request.extensions_mut().insert(Principal::Anonymous);
        return next.run(request).await;
    }

    let mut clear = false;
    let context = if let Some(bff) = bff {
        load(&state, bff, request.headers(), safe, activity, &mut clear).await
    } else {
        Ok(None)
    };
    let session = context.as_ref().ok().and_then(Option::as_ref);
    if activity == Activity::Stream {
        request
            .extensions_mut()
            .insert(sse::Client::new(&state, ip, session));
    }
    let principal = session.map(|(_, account)| account.principal());
    let result = match state.limits.check(principal.as_ref(), ip) {
        Err(error) => error.into_problem(),
        Ok(()) => match context {
            Err(error) => error.into_problem(),
            Ok(Some((live, account))) => {
                let login = account.user.login.clone();
                request.extensions_mut().insert(live);
                request.extensions_mut().insert(account);
                request
                    .extensions_mut()
                    .insert(principal.expect("live session has a principal"));
                let mut response = next.run(request).await;
                response.extensions_mut().insert(LoginLabel(login));
                response
            }
            Ok(None) => {
                let allowed = if current || logout || policy == AuthPolicy::Public {
                    Ok(true)
                } else if policy == AuthPolicy::AnonymousIfAllowed {
                    state
                        .authz
                        .settings()
                        .await
                        .map(|settings| settings.anonymous)
                } else {
                    Ok(false)
                };
                match allowed {
                    Ok(true) => {
                        request.extensions_mut().insert(Principal::Anonymous);
                        next.run(request).await
                    }
                    Ok(false) if clear => session::expired().into_problem(),
                    Ok(false) => ApiError::authentication_required().into_problem(),
                    Err(error) => error.into_problem(),
                }
            }
        },
    };
    let mut response = result;
    if clear && !logout {
        cookie::clear(response.headers_mut(), cookie::SESSION);
    }
    response
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Activity {
    Active,
    Stream,
    Logout,
}

async fn load(
    state: &AppState,
    bff: &Bff,
    headers: &HeaderMap,
    safe: bool,
    activity: Activity,
    clear: &mut bool,
) -> Result<Option<(LiveSession, Arc<Account>)>, ApiError> {
    let hash = match cookie_hash(headers) {
        Ok(Some(hash)) => hash,
        Ok(None) => return Ok(None),
        Err(()) => {
            *clear = true;
            return Ok(None);
        }
    };
    let row = {
        let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
        PgSessions
            .get_live(&mut conn, hash)
            .await
            .map_err(ApiError::internal)?
    };
    let Some(mut row) = row else {
        *clear = true;
        return Ok(None);
    };
    let now = OffsetDateTime::now_utc();
    if session::idle(bff, &row, now) {
        session::revoke(&state.pool, hash).await?;
        *clear = true;
        return Ok(None);
    }
    if !safe && !csrf::verify(headers, &row.csrf_secret, &hash.0) {
        return Err(csrf_error());
    }
    if activity != Activity::Logout && session::needs_refresh(&row, now) {
        row = session::refresh(state.clone(), hash, row.access_expires_at)
            .await
            .inspect_err(|error| {
                *clear = matches!(
                    error.status(),
                    StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
                );
            })?;
    }
    let account = match session::account(bff, &state.pool, row.user_id).await {
        Ok(account) => account,
        Err(error) if error.status() == StatusCode::FORBIDDEN => {
            session::revoke(&state.pool, hash).await?;
            *clear = true;
            return Err(error);
        }
        Err(error) => return Err(error),
    };
    if activity == Activity::Active && now - row.last_seen_at >= session::TOUCH_INTERVAL {
        let mut tx = state.pool.begin().await.map_err(ApiError::internal)?;
        PgSessions
            .touch(&mut tx, hash, session::TOUCH_INTERVAL)
            .await
            .map_err(ApiError::internal)?;
        tx.commit().await.map_err(ApiError::internal)?;
    }
    Ok(Some((
        LiveSession {
            hash,
            row: Arc::new(row),
        },
        account,
    )))
}

fn csrf_error() -> ApiError {
    ApiError::new(
        StatusCode::FORBIDDEN,
        "csrf_failed",
        "CSRF validation failed",
    )
}

#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = Session)]
struct SessionStatus<'a> {
    #[schema(required)]
    user: Option<SessionUser<'a>>,
    #[schema(required)]
    csrf_token: Option<String>,
    #[schema(required, format = DateTime)]
    expires_at: Option<String>,
    /// Login path when login is available and the browser is anonymous.
    #[schema(required, format = "uri-reference")]
    login_url: Option<&'static str>,
}

#[derive(Serialize, utoipa::ToSchema)]
struct SessionUser<'a> {
    #[schema(value_type = String)]
    login: &'a Login,
    #[schema(required)]
    realname: Option<&'a str>,
    #[schema(required)]
    email: Option<&'a str>,
    #[schema(value_type = Vec<String>)]
    global_roles: &'a [GlobalRole],
    /// Whether the user can administer the instance.
    #[schema(required = false)]
    is_admin: bool,
    /// Suggested home project when home creation is enabled.
    home_project: Option<String>,
}

/// Read the current browser session or the anonymous session state.
#[utoipa::path(
    get,
    path = SESSION_PATH,
    operation_id = "getSession",
    security((), ("sessionCookie" = [])),
    responses((status = 200, description = "Current session state", body = SessionStatus<'_>))
)]
pub(super) async fn current(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    live: Option<Extension<LiveSession>>,
    account: Option<Extension<Arc<Account>>>,
) -> Response {
    let (Some(Extension(live)), Some(Extension(account))) = (live, account) else {
        return Json(SessionStatus {
            user: None,
            csrf_token: None,
            expires_at: None,
            login_url: state.ui.as_ref().map(|_| LOGIN_PATH),
        })
        .into_response();
    };
    let expires = match live.row.expires_at.format(&Rfc3339) {
        Ok(expires) => expires,
        Err(error) => return ApiError::internal(error).into_problem(),
    };
    let is_admin = match state.authz.subject(&principal).await {
        Ok(subject) => subject.is_admin(),
        Err(error) => return error.into_problem(),
    };
    let home_project = match state.authz.settings().await {
        Ok(settings) => settings
            .allow_user_to_create_home_project
            .then(|| format!("home:{}", account.user.login)),
        Err(error) => return error.into_problem(),
    };
    Json(SessionStatus {
        user: Some(SessionUser {
            home_project,
            login: &account.user.login,
            realname: account.user.realname.as_deref(),
            email: account.user.email.as_deref(),
            global_roles: &account.roles,
            is_admin,
        }),
        csrf_token: Some(csrf::token(&live.row.csrf_secret, &live.hash.0)),
        expires_at: Some(expires),
        login_url: None,
    })
    .into_response()
}
