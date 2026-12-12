pub(crate) mod audit;
pub(crate) mod body_limit;
mod rate_limit;
pub(crate) mod trace;

use axum::{
    extract::{Request, State},
    http::Method,
    middleware::Next,
    response::{IntoResponse, Response},
};

use crate::{
    app::AppState,
    auth::{AuthPolicy, Principal, well_known},
    authz::Subject,
    cmd,
};

pub(crate) use rate_limit::RateLimits;

pub(crate) async fn access(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Response {
    let client_ip = request
        .extensions()
        .get::<audit::ClientIp>()
        .and_then(|ip| ip.0);
    let policy = policy(&state, &request);
    let principal = state
        .bearer
        .authenticate(policy, request.headers(), &state.authz)
        .await;
    let limited = state.limits.check(principal.as_ref().ok(), client_ip);
    let login = match &principal {
        Ok(Principal::User { login, .. }) => Some(audit::LoginLabel(login.clone())),
        _ => None,
    };
    let mut response = match (principal, limited) {
        (_, Err(limit)) => limit.into_response(),
        (Err(error), Ok(())) => error.into_response(),
        (Ok(principal), Ok(())) => {
            let subject = if policy == AuthPolicy::Public {
                Ok(Subject::public())
            } else {
                state.authz.subject(&principal).await
            };
            match subject {
                Ok(subject) => {
                    request.extensions_mut().insert(subject);
                    request.extensions_mut().insert(principal);
                    next.run(request).await
                }
                Err(error) => error.into_response(),
            }
        }
    };
    if let Some(login) = login {
        response.extensions_mut().insert(login);
    }
    response
}

fn policy(state: &AppState, request: &Request) -> AuthPolicy {
    let path = request.uri().path();
    if ((request.method() == Method::GET || request.method() == Method::HEAD)
        && (path == "/about" || path == well_known::PATH || path == state.metadata_path))
        || cmd::is_public_registration(request.method(), path, request.uri().query())
    {
        AuthPolicy::Public
    } else if path == "/public" || path.starts_with("/public/") {
        AuthPolicy::AnonymousOnly
    } else {
        request
            .extensions()
            .get::<AuthPolicy>()
            .copied()
            .unwrap_or_default()
    }
}
