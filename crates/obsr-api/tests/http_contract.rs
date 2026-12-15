#[path = "support/backend.rs"]
mod backend;
#[path = "support/xml.rs"]
pub mod xml;

use backend::sources;
use xml::validate;

use std::{
    fs,
    net::SocketAddr,
    num::{NonZeroU32, NonZeroUsize},
};

use axum::{
    Router,
    body::{Body, Bytes, to_bytes},
    extract::ConnectInfo,
    http::{Method, Request, StatusCode, header},
    response::Response,
};
use obsr_api::{Api, auth::AuthPolicy, authz::Authz};
use obsr_config::{EnvSource, FileSource, LoadOptions, components::ApiConfig};
use obsr_db::{
    auth::users::{PgUsers, Suspension, UserRepository},
    config::{ConfigurationRepository, PgConfiguration},
    testing::{TestDb, TestRedis},
};
use serde_json::json;
use tower::ServiceExt;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{body_string_contains, method, path},
};

fn config(issuer: &str, resource: &str) -> ApiConfig {
    let directory = tempfile::tempdir().expect("isolated config directory");
    let config_file = directory.path().join("api.yaml");
    let secret = directory.path().join("introspection-secret");
    fs::write(&secret, "local-test-credential").expect("test secret");
    fs::write(
        &config_file,
        format!(
            "\
database: {{url: 'postgres://unused@localhost/unused'}}
redis: {{url: 'redis://localhost:6379'}}
public:
  domain_mode: single
  api_url: '{resource}'
api:
  rate_limit:
    enabled: false
oidc:
  issuer: '{issuer}'
  insecure_allow_http_issuer: true
  audiences: [obsr-api]
  clock_skew: '0s'
  jwks_cache_ttl: '10m'
  introspection:
    client_id: local-test
    client_secret_file: '{}'
",
            secret.display()
        ),
    )
    .expect("test config");
    obsr_config::load(&LoadOptions {
        file: FileSource::Path(config_file),
        env: EnvSource::None,
        ..LoadOptions::default()
    })
    .expect("valid API test config")
}

fn api(config: &ApiConfig, db: &TestDb) -> Api {
    Api::new(config, db.db().pool().clone(), None, sources(db)).expect("assemble API")
}

async fn idp() -> (MockServer, String) {
    let server = MockServer::start().await;
    let issuer = format!("{}/realm/", server.uri());
    Mock::given(method("GET"))
        .and(path("/realm/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "issuer": issuer,
            "jwks_uri": format!("{}/jwks", server.uri()),
            "introspection_endpoint": format!("{}/introspect", server.uri()),
        })))
        .expect(1)
        .mount(&server)
        .await;
    (server, issuer)
}

async fn request(
    router: &Router,
    method: Method,
    uri: &str,
    authorization: Option<&str>,
    body: impl Into<Body>,
) -> Response {
    let mut request = Request::builder().method(method).uri(uri);
    if let Some(authorization) = authorization {
        request = request.header(header::AUTHORIZATION, authorization);
    }
    router
        .clone()
        .oneshot(request.body(body.into()).expect("HTTP request"))
        .await
        .expect("infallible API router")
}

async fn bytes(response: Response) -> Bytes {
    to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("read API response")
}

async fn assert_status(response: Response, expected: StatusCode, code: &str) {
    assert_eq!(response.status(), expected);
    assert_eq!(
        response.headers()[header::CONTENT_TYPE],
        "application/xml; charset=utf-8"
    );
    if expected.is_client_error() || expected.is_server_error() {
        assert_eq!(response.headers()["x-opensuse-errorcode"], code);
    }
    let doc = bytes(response).await;
    validate(&doc, "status.rng");
    let status: obsr_model::xml::ApiStatus =
        obsr_model::xml::from_str(std::str::from_utf8(&doc).expect("status is UTF-8"))
            .expect("OBS status");
    assert_eq!(status.code, code);
}

#[tokio::test]
async fn bearer_challenge_and_metadata_use_the_public_resource() {
    let (server, discovered) = idp().await;
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .and(body_string_contains("token=expired"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "active": true,
            "sub": "alice",
            "exp": 1,
        })))
        .expect(1)
        .mount(&server)
        .await;
    let db = TestDb::start().await;
    let router = api(
        &config(
            discovered.trim_end_matches('/'),
            "https://api.example.test/obs/",
        ),
        &db,
    )
    .router();

    for authorization in [None, Some("Basic dGVzdDp0ZXN0")] {
        let response = request(
            &router,
            Method::GET,
            "/person/alice",
            authorization,
            Body::empty(),
        )
        .await;
        assert_eq!(
            response.headers()[header::WWW_AUTHENTICATE],
            "Bearer realm=\"obsr\", resource_metadata=\"https://api.example.test/.well-known/oauth-protected-resource/obs/\""
        );
        assert!(response.headers().contains_key("x-request-id"));
        assert_status(
            response,
            StatusCode::UNAUTHORIZED,
            "authentication_required",
        )
        .await;
    }
    let response = request(
        &router,
        Method::GET,
        "/group",
        Some("Bearer expired"),
        Body::empty(),
    )
    .await;
    assert!(
        response.headers()[header::WWW_AUTHENTICATE]
            .to_str()
            .expect("challenge")
            .contains("error=\"invalid_token\"")
    );
    assert_status(
        response,
        StatusCode::UNAUTHORIZED,
        "authentication_required",
    )
    .await;

    for path in [
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/obs/",
    ] {
        let response = request(&router, Method::GET, path, None, Body::empty()).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CACHE_CONTROL],
            "public, max-age=3600"
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&bytes(response).await).expect("RFC 9728"),
            json!({
                "resource": "https://api.example.test/obs/",
                "authorization_servers": [discovered],
                "bearer_methods_supported": ["header"],
                "resource_name": "OBSR API"
            }),
        );
    }
}

#[tokio::test]
async fn provider_failure_is_retryable_not_an_authentication_challenge() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(503))
        .expect(1)
        .mount(&server)
        .await;
    let db = TestDb::start().await;
    let router = api(&config(&server.uri(), "https://api.example.test"), &db).router();
    let response = request(
        &router,
        Method::GET,
        "/group",
        Some("Bearer opaque"),
        Body::empty(),
    )
    .await;
    assert!(response.headers().contains_key(header::RETRY_AFTER));
    assert!(!response.headers().contains_key(header::WWW_AUTHENTICATE));
    assert_status(
        response,
        StatusCode::SERVICE_UNAVAILABLE,
        "identity_provider_unavailable",
    )
    .await;
}

#[tokio::test]
async fn oversized_body_and_failed_auth_quota_preserve_obs_error_wire_format() {
    let mut config = config("https://issuer.example.test/", "https://api.example.test");
    config.api.max_body_size = NonZeroUsize::new(8).expect("nonzero limit");
    config.api.rate_limit.enabled = true;
    config.api.rate_limit.anonymous.per_second = NonZeroU32::MIN;
    config.api.rate_limit.anonymous.burst = NonZeroU32::MIN;
    let db = TestDb::start().await;
    let router = api(&config, &db).router();
    let oversized = router
        .clone()
        .oneshot(
            Request::put("/person/alice")
                .header(header::CONTENT_LENGTH, "9")
                .header("x-request-id", "caller-request")
                .body(Body::from("123456789"))
                .expect("request"),
        )
        .await
        .expect("infallible router");
    assert_eq!(oversized.headers()["x-request-id"], "caller-request");
    assert_status(
        oversized,
        StatusCode::PAYLOAD_TOO_LARGE,
        "request_too_large",
    )
    .await;

    // The two PUTs have the same segment count. Only uploads may bypass
    // the XML byte limit, and they must still pass bearer authentication.
    for (path, status, code) in [
        (
            "/source/test/pkg/_meta",
            StatusCode::PAYLOAD_TOO_LARGE,
            "request_too_large",
        ),
        (
            "/source/test/pkg/archive",
            StatusCode::UNAUTHORIZED,
            "authentication_required",
        ),
    ] {
        let response = router
            .clone()
            .oneshot(
                Request::put(path)
                    .header(header::CONTENT_LENGTH, "9")
                    .body(Body::from("123456789"))
                    .expect("source PUT"),
            )
            .await
            .expect("infallible router");
        assert_status(response, status, code).await;
    }

    let client = "192.0.2.10:1000"
        .parse::<SocketAddr>()
        .expect("socket address");
    // Webhook POSTs bypass Bearer, but not the streaming limit or client IP quota.
    let webhook = |body| {
        Request::post("/trigger/webhook")
            .extension(ConnectInfo(
                "192.0.2.12:1000".parse::<SocketAddr>().expect("socket"),
            ))
            .body(body)
            .expect("webhook request")
    };
    let oversized = router
        .clone()
        .oneshot(webhook(Body::from("123456789")))
        .await
        .expect("webhook");
    let limited = router
        .clone()
        .oneshot(webhook(Body::empty()))
        .await
        .expect("webhook");
    assert_status(
        oversized,
        StatusCode::PAYLOAD_TOO_LARGE,
        "request_too_large",
    )
    .await;
    assert_status(limited, StatusCode::TOO_MANY_REQUESTS, "too_many_requests").await;

    let make_request = |peer| {
        Request::get("/person/alice")
            .extension(ConnectInfo(peer))
            .header(header::AUTHORIZATION, "Basic dGVzdDp0ZXN0")
            .body(Body::empty())
            .expect("request")
    };
    let first = router
        .clone()
        .oneshot(make_request(client))
        .await
        .expect("request");
    let limited = router
        .clone()
        .oneshot(make_request(client))
        .await
        .expect("request");
    let other = router
        .oneshot(make_request("192.0.2.11:1000".parse().expect("socket")))
        .await
        .expect("request");
    assert_eq!(first.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(other.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(limited.headers()[header::RETRY_AFTER], "1");
    assert_status(limited, StatusCode::TOO_MANY_REQUESTS, "too_many_requests").await;
}

#[tokio::test]
async fn authenticated_identity_routes_and_unsupported_operations_match_obs_xml() {
    let db = TestDb::start().await;
    let (server, issuer) = idp().await;
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .and(body_string_contains("token=active"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "active": true,
            "sub": "alice-id",
            "preferred_username": "alice",
            "name": "Alice & Build",
            "email": "alice@example.test",
            "groups": ["build", "testing"]
        })))
        .expect(1)
        .mount(&server)
        .await;
    let mut config = config(&issuer, "https://api.example.test");
    config.api.max_body_size = NonZeroUsize::new(512).expect("nonzero limit");
    let router = api(&config, &db).router();

    let mut profile = String::new();
    for (uri, schema, snippet) in [
        ("/person/alice", "user.rng", "<watchlist"),
        ("/person/alice/group", "directory.xsd", "name=\"testing\""),
        ("/group?prefix=b", "directory.xsd", "count=\"1\""),
        (
            "/group?login=alice&prefix=t",
            "directory.xsd",
            "name=\"testing\"",
        ),
        ("/group/build", "group.rng", "userid=\"alice\""),
    ] {
        let response = request(
            &router,
            Method::GET,
            uri,
            Some("Bearer active"),
            Body::empty(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK, "{uri}");
        let doc = bytes(response).await;
        validate(&doc, schema);
        let xml = std::str::from_utf8(&doc).expect("response encoding");
        assert!(xml.contains(snippet), "{uri}: {xml}");
        if uri == "/person/alice" {
            assert!(xml.contains("Alice &amp; Build"), "{xml}");
            profile = xml.to_owned();
        }
    }

    for (method, uri, authorization) in [
        (Method::POST, "/person?cmd=register", None),
        (Method::POST, "/person/register", None),
        (Method::PUT, "/person/register", None),
        (
            Method::POST,
            "/person/alice?cmd=change_password",
            Some("Bearer active"),
        ),
        (Method::PUT, "/person/changepasswd", Some("Bearer active")),
        (
            Method::POST,
            "/person/alice?cmd=lock",
            Some("Bearer active"),
        ),
        (
            Method::POST,
            "/person/alice?cmd=delete",
            Some("Bearer active"),
        ),
        (Method::PUT, "/group/build", Some("Bearer active")),
        (Method::DELETE, "/group/build", Some("Bearer active")),
        (
            Method::POST,
            "/group/build?cmd=add_user",
            Some("Bearer active"),
        ),
        (
            Method::POST,
            "/group/build?cmd=remove_user",
            Some("Bearer active"),
        ),
        (
            Method::POST,
            "/group/build?cmd=set_email",
            Some("Bearer active"),
        ),
    ] {
        let response = request(&router, method, uri, authorization, Body::empty()).await;
        assert_status(response, StatusCode::FORBIDDEN, "unsupported").await;
    }

    let response = request(
        &router,
        Method::PUT,
        "/person/alice",
        Some("Bearer active"),
        " ".repeat(513),
    )
    .await;
    assert_status(response, StatusCode::PAYLOAD_TOO_LARGE, "request_too_large").await;
    let response = request(
        &router,
        Method::PUT,
        "/person/alice",
        Some("Bearer active"),
        profile.replace("Alice &amp; Build", "New name"),
    )
    .await;
    assert_status(response, StatusCode::FORBIDDEN, "unsupported").await;
    let response = request(
        &router,
        Method::PUT,
        "/person/alice",
        Some("Bearer active"),
        profile,
    )
    .await;
    assert_status(response, StatusCode::OK, "ok").await;
}

#[tokio::test]
async fn anonymous_policy_depends_on_persisted_configuration() {
    let db = TestDb::start().await;
    let config = config("https://issuer.example.test/", "https://api.example.test");
    let pool = db.db().pool();
    for anonymous in [false, true] {
        let mut tx = pool
            .begin()
            .await
            .expect("update instance settings transaction");
        let mut settings = PgConfiguration
            .get(&mut tx)
            .await
            .expect("read instance settings");
        settings.anonymous = anonymous;
        PgConfiguration
            .update(&mut tx, &settings)
            .await
            .expect("set anonymous policy");
        tx.commit().await.expect("commit settings");
        let router = api(&config, &db).router();
        let response = router
            .clone()
            .oneshot(
                Request::get("/group")
                    .extension(AuthPolicy::AnonymousIfAllowed)
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("infallible router");
        if anonymous {
            // The anonymous request reaches the read endpoint; the policy is not inferred from its URL.
            assert_eq!(response.status(), StatusCode::OK);
        } else {
            assert_status(
                response,
                StatusCode::UNAUTHORIZED,
                "authentication_required",
            )
            .await;
        }
        for uri in ["/public", "/public/source/example"] {
            let response = request(
                &router,
                Method::GET,
                uri,
                Some("Bearer ignored"),
                Body::empty(),
            )
            .await;
            if anonymous {
                // No public content handler is installed yet, but no credential was verified.
                assert_status(response, StatusCode::NOT_FOUND, "not_found").await;
            } else {
                assert_status(
                    response,
                    StatusCode::UNAUTHORIZED,
                    "authentication_required",
                )
                .await;
            }
        }
        for uri in ["/publicity", "/group"] {
            let response = request(&router, Method::GET, uri, None, Body::empty()).await;
            assert_status(
                response,
                StatusCode::UNAUTHORIZED,
                "authentication_required",
            )
            .await;
        }
    }
}

#[tokio::test]
async fn suspension_invalidates_a_previously_authenticated_request() {
    let db = TestDb::start().await;
    let cache = TestRedis::start().await;
    let pool = db.db().pool();
    let (server, issuer) = idp().await;
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .and(body_string_contains("token=active"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "active": true,
            "sub": "alice-id",
            "preferred_username": "alice",
        })))
        .expect(1)
        .mount(&server)
        .await;
    let config = config(&issuer, "https://api.example.test");
    let router = Api::new(
        &config,
        pool.clone(),
        Some(cache.redis().clone()),
        sources(&db),
    )
    .expect("configure cached API")
    .router();
    let get_group = || {
        request(
            &router,
            Method::GET,
            "/group",
            Some("Bearer active"),
            Body::empty(),
        )
    };
    assert_eq!(get_group().await.status(), StatusCode::OK);

    let mut tx = pool.begin().await.expect("begin suspension");
    let alice = PgUsers
        .get_by_login(&mut tx, &"alice".parse().expect("valid login"))
        .await
        .expect("load user")
        .expect("provisioned by authentication");
    PgUsers
        .set_suspended(&mut tx, alice.id, Suspension::Suspend)
        .await
        .expect("suspend user");
    let writer = Authz::new(pool.clone(), Some(cache.redis().clone()));
    writer
        .commit_and_invalidate(tx)
        .await
        .expect("commit suspension");

    assert_status(get_group().await, StatusCode::FORBIDDEN, "inactive_user").await;
}
