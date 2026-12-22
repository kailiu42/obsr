use std::fs;

use anyhow::Result;
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{HeaderValue, Method, Request, StatusCode, header},
    response::Response,
};
use tower::ServiceExt;

use super::{admin_router, parse_headers, public_router, security_headers};

const HTML: &str = "<!doctype html><title>OBSR</title>";
const ASSET_LINE: &str = "console.log('OBSR Web UI');\n";
const ASSET_PATH: &str = "/assets/app-a1b2c3.js";

fn fixture() -> Result<(tempfile::TempDir, Router)> {
    let dir = tempfile::tempdir()?;
    fs::create_dir(dir.path().join("assets"))?;
    fs::write(dir.path().join("index.html"), HTML)?;
    fs::write(
        dir.path().join("assets/app-a1b2c3.js"),
        ASSET_LINE.repeat(64),
    )?;
    fs::write(dir.path().join("robots.txt"), "User-agent: *\n")?;
    let app = public_router(dir.path(), security_headers()?);
    Ok((dir, app))
}

async fn request(
    app: &Router,
    method: Method,
    path: &str,
    accept_encoding: Option<&str>,
) -> Result<Response> {
    let mut request = Request::builder().method(method).uri(path);
    if let Some(encoding) = accept_encoding {
        request = request.header(header::ACCEPT_ENCODING, encoding);
    }
    Ok(app.clone().oneshot(request.body(Body::empty())?).await?)
}

#[tokio::test]
async fn serves_spa_shell_and_real_files_without_immutable_caching() -> Result<()> {
    let (_dir, app) = fixture()?;
    for path in ["/", "/index.html", "/project/show/demo?tab=packages"] {
        let response = request(&app, Method::GET, path, None).await?;
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-cache");
        assert_eq!(response.headers()[header::CONTENT_TYPE], "text/html");
        assert_eq!(to_bytes(response.into_body(), 1024).await?, HTML);
    }

    let response = request(&app, Method::GET, "/robots.txt", None).await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        to_bytes(response.into_body(), 1024).await?,
        "User-agent: *\n"
    );
    let response = request(&app, Method::POST, "/project/show/demo", None).await?;
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    Ok(())
}

#[tokio::test]
async fn only_existing_assets_are_immutable() -> Result<()> {
    let (_dir, app) = fixture()?;
    for path in [ASSET_PATH, "/%61ssets/app-a1b2c3.js"] {
        let response = request(&app, Method::GET, path, None).await?;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CACHE_CONTROL],
            "public, max-age=31536000, immutable"
        );
        assert_eq!(
            to_bytes(response.into_body(), 4096).await?,
            ASSET_LINE.repeat(64).as_str()
        );
    }

    for path in ["/assets", "/assets/", "/assets/missing.js"] {
        let response = request(&app, Method::GET, path, None).await?;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
        assert!(!response.headers().contains_key(header::CACHE_CONTROL));
        assert!(to_bytes(response.into_body(), 1024).await?.is_empty());
    }
    Ok(())
}

#[tokio::test]
async fn never_serves_content_under_ui_api() -> Result<()> {
    let (dir, app) = fixture()?;
    fs::create_dir_all(dir.path().join("ui-api/v1"))?;
    fs::write(dir.path().join("ui-api/v1/session"), "not an API response")?;

    for path in [
        "/ui-api",
        "/ui-api/",
        "/ui-api/v1/session",
        "/%75i-api/v1/session",
    ] {
        for method in [Method::GET, Method::POST, Method::OPTIONS] {
            let response = request(&app, method, path, None).await?;
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
            assert!(to_bytes(response.into_body(), 1024).await?.is_empty());
        }
    }
    Ok(())
}

#[tokio::test]
async fn rejects_paths_outside_the_static_root() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path().join("dist");
    fs::create_dir_all(root.join("assets"))?;
    fs::write(root.join("index.html"), HTML)?;
    fs::write(dir.path().join("private.txt"), "outside the static root")?;
    let app = public_router(&root, security_headers()?);

    for path in [
        "/../private.txt",
        "/%2e%2e/private.txt",
        "/assets/..%2f..%2fprivate.txt",
        "/assets/%2e%2e%5c%2e%2e%5cprivate.txt",
    ] {
        let response = request(&app, Method::GET, path, None).await?;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
        assert!(to_bytes(response.into_body(), 1024).await?.is_empty());
    }
    Ok(())
}

#[tokio::test]
async fn head_sends_representation_headers_without_a_body() -> Result<()> {
    let (_dir, app) = fixture()?;
    for path in ["/project/show/demo", ASSET_PATH] {
        let get = request(&app, Method::GET, path, None).await?;
        let head = request(&app, Method::HEAD, path, None).await?;
        assert_eq!(head.status(), StatusCode::OK);
        for name in [
            header::CONTENT_LENGTH,
            header::CONTENT_TYPE,
            header::CACHE_CONTROL,
        ] {
            assert_eq!(head.headers()[&name], get.headers()[&name]);
        }
        assert!(to_bytes(head.into_body(), 1024).await?.is_empty());
    }
    Ok(())
}

#[tokio::test]
async fn negotiates_gzip_brotli_and_identity() -> Result<()> {
    let (_dir, app) = fixture()?;
    let content = ASSET_LINE.repeat(64);
    for (accept, expected) in [
        (Some("gzip"), Some("gzip")),
        (Some("br, gzip;q=0.5"), Some("br")),
        (Some("br;q=0, gzip;q=0"), None),
        (None, None),
    ] {
        let response = request(&app, Method::GET, ASSET_PATH, accept).await?;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::VARY], "accept-encoding");
        let encoding = response
            .headers()
            .get(header::CONTENT_ENCODING)
            .map(HeaderValue::to_str)
            .transpose()?;
        assert_eq!(encoding, expected);
        let body = to_bytes(response.into_body(), 4096).await?;
        if expected.is_some() {
            assert!(!body.is_empty());
            assert!(body.len() < content.len());
        } else {
            assert_eq!(body, content.as_str());
        }
    }
    Ok(())
}

#[tokio::test]
async fn security_policy_applies_to_files_fallback_and_errors() -> Result<()> {
    let (_dir, app) = fixture()?;
    let headers = security_headers()?;
    let csp = headers["content-security-policy"].to_str()?;
    assert!(csp.contains("frame-ancestors 'none'"));
    assert!(!csp.contains("unsafe-inline"));

    for (method, path) in [
        (Method::GET, ASSET_PATH),
        (Method::GET, "/project/show/demo"),
        (Method::GET, "/assets/missing.js"),
        (Method::POST, "/ui-api/v1/auth/logout"),
        (Method::POST, "/"),
    ] {
        let response = request(&app, method, path, None).await?;
        for (name, value) in &*headers {
            assert_eq!(&response.headers()[name], value, "{path}: {name}");
        }
    }
    Ok(())
}

#[test]
fn rejects_malformed_embedded_security_policy() {
    for json in [
        r#"{"content-security-policy":false}"#,
        r#"{"invalid header name":"deny"}"#,
        r#"{"x-test":"invalid\nvalue"}"#,
    ] {
        assert!(parse_headers(json).is_err(), "{json}");
    }
}

#[tokio::test]
async fn readiness_requires_a_regular_index_file_at_startup() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let index = dir.path().join("index.html");
    let headers = security_headers()?;
    let assert_statuses = async |ready: StatusCode, component_status: &str| -> Result<()> {
        let admin = admin_router(dir.path(), None, headers.clone()).await;
        let response = request(&admin, Method::GET, "/livez", None).await?;
        assert_eq!(response.status(), StatusCode::OK);
        let response = request(&admin, Method::GET, "/readyz", None).await?;
        assert_eq!(response.status(), ready);
        assert_eq!(
            response.headers()["content-security-policy"],
            headers["content-security-policy"]
        );
        let response = request(&admin, Method::GET, "/internal/status", None).await?;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()["content-security-policy"],
            headers["content-security-policy"]
        );
        let bytes = to_bytes(response.into_body(), 4096).await?;
        let report: serde_json::Value = serde_json::from_slice(&bytes)?;
        assert_eq!(report["name"], "webui");
        assert_eq!(report["status"], component_status);
        let crates = report["crates"].as_array().expect("component crates array");
        assert!(crates.iter().any(|entry| entry["name"] == "obsr-telemetry"));
        assert!(
            !crates
                .iter()
                .any(|entry| entry["name"] == "obsr-backend-server")
        );
        Ok(())
    };

    assert_statuses(StatusCode::SERVICE_UNAVAILABLE, "degraded").await?;
    fs::create_dir(&index)?;
    assert_statuses(StatusCode::SERVICE_UNAVAILABLE, "degraded").await?;
    fs::remove_dir(&index)?;
    fs::write(index, HTML)?;
    assert_statuses(StatusCode::OK, "healthy").await
}

#[tokio::test]
async fn component_status_is_not_served_from_the_public_files_or_spa_fallback() -> Result<()> {
    let (dir, app) = fixture()?;
    fs::create_dir(dir.path().join("internal"))?;
    fs::write(
        dir.path().join("internal/status"),
        "not the status endpoint",
    )?;
    for path in [
        "/internal/status",
        "/%69nternal/status",
        "/internal//status",
    ] {
        let response = request(&app, Method::GET, path, None).await?;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
    }
    let response = request(&app, Method::GET, "/internal/other", None).await?;
    assert_eq!(to_bytes(response.into_body(), 1024).await?, HTML);
    Ok(())
}
