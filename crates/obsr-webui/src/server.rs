use std::{
    collections::BTreeMap,
    convert::Infallible,
    path::{Component, Path},
    sync::Arc,
};

use anyhow::Context;
use axum::{
    Router,
    extract::{Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, Response as HttpResponse, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
};
use obsr_telemetry::{ComponentStatus, Health, MetricsHandle};
use percent_encoding::percent_decode_str;
use tower::{ServiceExt, service_fn};
use tower_http::{
    compression::CompressionLayer,
    services::{ServeDir, ServeFile, fs::ServeFileSystemResponseBody},
    set_header::SetResponseHeader,
};

const HEADER_CONFIG: &str = include_str!("../../../webui/security-headers.json");
const INDEX: &str = "index.html";

mod build {
    include!(concat!(env!("OUT_DIR"), "/component.rs"));
}

pub(crate) fn security_headers() -> anyhow::Result<Arc<HeaderMap>> {
    Ok(Arc::new(parse_headers(HEADER_CONFIG)?))
}

fn parse_headers(json: &str) -> anyhow::Result<HeaderMap> {
    let entries: BTreeMap<String, String> =
        serde_json::from_str(json).context("parse security-headers.json")?;
    let mut headers = HeaderMap::with_capacity(entries.len());
    for (name, value) in entries {
        let header = HeaderName::from_bytes(name.as_bytes())
            .with_context(|| format!("invalid security header name {name:?}"))?;
        let value = HeaderValue::from_str(&value)
            .with_context(|| format!("invalid value for security header {name:?}"))?;
        headers.insert(header, value);
    }
    Ok(headers)
}

fn with_security_headers(router: Router, headers: Arc<HeaderMap>) -> Router {
    async fn set_headers(
        State(headers): State<Arc<HeaderMap>>,
        request: Request,
        next: Next,
    ) -> Response {
        let mut response = next.run(request).await;
        for (name, value) in &*headers {
            response.headers_mut().insert(name, value.clone());
        }
        response
    }

    router.layer(middleware::from_fn_with_state(headers, set_headers))
}

pub(crate) fn public_router(root: &Path, headers: Arc<HeaderMap>) -> Router {
    let files = ServeDir::new(root).append_index_html_on_directories(false);
    let assets = SetResponseHeader::overriding(
        files.clone(),
        header::CACHE_CONTROL,
        cache_control("public, max-age=31536000, immutable"),
    );
    let pages = SetResponseHeader::overriding(
        files.fallback(ServeFile::new(root.join(INDEX))),
        header::CACHE_CONTROL,
        cache_control("no-cache"),
    );
    let services = Arc::new((assets, pages));

    let router = Router::new()
        .fallback_service(service_fn(move |request: Request| {
            let services = Arc::clone(&services);
            async move {
                let (assets, pages) = &*services;
                let response = match file_route(request.uri().path()) {
                    Some(FileRoute::Assets) => assets.clone().oneshot(request).await?,
                    Some(FileRoute::Page) => pages.clone().oneshot(request).await?,
                    None => return Ok::<_, Infallible>(StatusCode::NOT_FOUND.into_response()),
                };
                Ok(response.into_response())
            }
        }))
        .layer(CompressionLayer::new());
    with_security_headers(router, headers)
}

fn cache_control(
    directive: &'static str,
) -> impl FnMut(&HttpResponse<ServeFileSystemResponseBody>) -> Option<HeaderValue> + Clone {
    move |response| {
        let status = response.status();
        (status.is_success() || status == StatusCode::NOT_MODIFIED)
            .then(|| HeaderValue::from_static(directive))
    }
}

enum FileRoute {
    Assets,
    Page,
}

fn file_route(path: &str) -> Option<FileRoute> {
    // Classify the same decoded path ServeDir will use so noncanonical spellings cannot
    // bypass the reserved namespaces or turn a rejected traversal into an SPA response.
    let decoded = percent_decode_str(path.trim_start_matches('/'))
        .decode_utf8()
        .ok()?;
    if decoded.contains(['\\', '\0']) {
        return None;
    }
    let path = Path::new(decoded.as_ref());
    if path.strip_prefix(".").unwrap_or(path) == Path::new("internal/status") {
        return None;
    }
    let mut first = None;
    for component in path.components() {
        match component {
            Component::Normal(name) => {
                first.get_or_insert(name);
            }
            Component::CurDir => {}
            _ => return None,
        }
    }
    match first.and_then(|name| name.to_str()) {
        Some("assets") => Some(FileRoute::Assets),
        Some("ui-api") => None,
        _ => Some(FileRoute::Page),
    }
}

pub(crate) async fn admin_router(
    root: &Path,
    metrics: Option<MetricsHandle>,
    headers: Arc<HeaderMap>,
) -> Router {
    let health = Health::new();
    let readiness = health.component("webui-assets");
    let index = root.join(INDEX);
    match tokio::fs::metadata(&index).await {
        Ok(metadata) if metadata.is_file() => readiness.set(true),
        Ok(_) => tracing::warn!(path = %index.display(), "Web UI index is not a file"),
        Err(error) => tracing::warn!(path = %index.display(), %error, "Web UI index unavailable"),
    }
    let component = ComponentStatus::new(
        health,
        "webui",
        build::VERSION,
        build::GIT_COMMIT,
        build::CRATES,
    );
    with_security_headers(component.admin_router(metrics), headers)
}

#[cfg(test)]
mod tests;
