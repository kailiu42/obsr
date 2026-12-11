use axum::{
    Json,
    extract::State,
    http::{HeaderValue, header},
    response::IntoResponse,
};
use serde::Serialize;
use url::Url;

use crate::app::AppState;

pub(crate) const PATH: &str = "/.well-known/oauth-protected-resource";

pub(crate) fn metadata_url(resource: &Url) -> Url {
    let mut url = resource.clone();
    url.set_query(None);
    url.set_fragment(None);
    let suffix = if resource.path() == "/" {
        ""
    } else {
        resource.path()
    };
    url.set_path(&format!("{PATH}{suffix}"));
    url
}

#[derive(Serialize)]
struct Metadata<'a> {
    resource: &'a str,
    authorization_servers: [&'a str; 1],
    bearer_methods_supported: [&'static str; 1],
    resource_name: &'static str,
}

pub(crate) async fn get(State(state): State<AppState>) -> impl IntoResponse {
    let verifier = &state.bearer.verifier;
    let discovered;
    let issuer = if let Some(issuer) = verifier.cached_issuer() {
        issuer
    } else {
        discovered = verifier.discovered_issuer().await.ok();
        discovered
            .as_deref()
            .unwrap_or(state.configured_issuer.as_str())
    };
    let body = Json(Metadata {
        resource: state.resource.as_str(),
        authorization_servers: [issuer],
        bearer_methods_supported: ["header"],
        resource_name: "OBSR API",
    })
    .into_response();
    (
        [(
            header::CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=3600"),
        )],
        body,
    )
}
