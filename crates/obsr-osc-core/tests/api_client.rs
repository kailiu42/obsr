use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use obsr_osc_core::api::{ApiClient, ApiError, ApiUrl, QueryValue, RequestBody, RetryPolicy};
use obsr_osc_core::config::Config;
use reqwest::Method;
use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderValue};
use tempfile::TempDir;
use tokio::net::TcpSocket;
use url::Url;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

fn client(api: &str, dir: &TempDir, host_options: &str) -> ApiClient {
    let config_path = dir.path().join("oscrc");
    std::fs::write(
        &config_path,
        format!("[general]\napiurl={api}\n[{api}]\noidc_token_store=file\n{host_options}\n"),
    )
    .expect("write oscrc");
    let host = Config::load(Some(&config_path), Some(api), &[], None)
        .expect("load oscrc")
        .active;
    ApiClient::secondary(host, dir.path().join("tokens"))
        .expect("make API client")
        .with_retry_policy(RetryPolicy::new(
            Duration::from_millis(20),
            Duration::from_millis(50),
        ))
}

#[test]
fn quotes_obs_paths_and_rails_query_pairs() {
    let base = ApiUrl::new(Url::parse("https://example.test/obs%20api").expect("parse URL"))
        .expect("valid base");
    let url = base
        .join(
            &["/source/", "home:Käse/sub", "foo?bar%"],
            &[
                ("file", QueryValue::List(&["a b", "b+c"])),
                ("expand", QueryValue::Bool(false)),
                ("repository", QueryValue::Repeated(&["a", "b"])),
                ("rev", QueryValue::Number(3)),
                ("search", QueryValue::Text("*~")),
            ],
        )
        .expect("join OBS path");
    assert_eq!(
        url.as_str(),
        "https://example.test/obs%2520api/source/home:K%C3%A4se/sub/foo%3Fbar%25?expand=0&repository=a&repository=b&rev=3&search=%2A~&file%5B%5D=a+b&file%5B%5D=b%2Bc"
    );
    assert_eq!(
        base.join(&["source"], &[("unused", QueryValue::List(&[]))])
            .expect("path")
            .query(),
        None
    );
    assert!(base.join(&["../source"], &[]).is_err());
    assert_eq!(
        base.resolve("//source").expect("relative URL").host_str(),
        Some("example.test")
    );
    assert_eq!(
        base.resolve("home:user").expect("OBS project name").path(),
        "/obs%20api/home:user"
    );
    assert!(base.resolve("https://user:secret@example.test/").is_err());
}

#[tokio::test]
async fn strips_credentials_after_origin_change_but_not_for_same_origin() {
    let api = MockServer::start().await;
    let external = MockServer::start().await;
    let dir = tempfile::tempdir().expect("tempdir");
    let client = client(
        &api.uri(),
        &dir,
        "allow_http=1\nhttp_headers=Authorization: Bearer configured-token\n    X-Private: secret",
    );
    Mock::given(path("/local"))
        .and(header("authorization", "Bearer configured-token"))
        .respond_with(ResponseTemplate::new(302).insert_header("location", "/switch"))
        .expect(1)
        .mount(&api)
        .await;
    Mock::given(path("/switch"))
        .and(header("authorization", "Bearer configured-token"))
        .respond_with(
            ResponseTemplate::new(302)
                .insert_header("location", format!("{}/public", external.uri())),
        )
        .expect(1)
        .mount(&api)
        .await;
    Mock::given(path("/public"))
        .and(|r: &wiremock::Request| {
            !r.headers.contains_key("authorization") && !r.headers.contains_key("x-private")
        })
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"external"))
        .expect(1)
        .mount(&external)
        .await;
    let url = Url::parse(&format!("{}/local", api.uri())).expect("request URL");
    let response = client
        .send(
            Method::GET,
            url,
            &HeaderMap::new(),
            &RequestBody::Empty,
            None,
        )
        .await
        .expect("follow redirects");
    assert_eq!(
        response.bytes().await.expect("read payload"),
        b"external".as_slice()
    );
}

#[tokio::test]
async fn unconfigured_plain_http_is_refused_without_a_request() {
    let server = MockServer::start().await;
    let api = ApiClient::anonymous().expect("make anonymous client");
    let result = api
        .send(
            Method::GET,
            Url::parse(&server.uri()).expect("parse URL"),
            &HeaderMap::new(),
            &RequestBody::Empty,
            None,
        )
        .await;
    assert!(matches!(result, Err(ApiError::PlainHttp(_))));
    assert!(
        server
            .received_requests()
            .await
            .expect("server history")
            .is_empty()
    );
}

#[tokio::test]
async fn sends_osc_content_type_defaults_without_overriding_explicit_headers() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().expect("tempdir");
    let api = server.uri();
    let client = client(&api, &dir, "allow_http=1");
    let mut custom = HeaderMap::new();
    custom.insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    let default = HeaderMap::new();
    let xml = RequestBody::bytes(b"<directory/>".to_vec());
    for (verb, endpoint, headers, body, expected) in [
        (
            Method::POST,
            "/empty",
            &default,
            &RequestBody::Empty,
            "application/x-www-form-urlencoded",
        ),
        (
            Method::POST,
            "/post",
            &default,
            &xml,
            "application/xml; charset=utf-8",
        ),
        (
            Method::PUT,
            "/put",
            &default,
            &xml,
            "application/xml; charset=utf-8",
        ),
        (
            Method::POST,
            "/override",
            &custom,
            &RequestBody::Empty,
            "text/plain",
        ),
    ] {
        Mock::given(method(verb.as_str()))
            .and(path(endpoint))
            .and(header("content-type", expected))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;
        let url = Url::parse(&format!("{api}{endpoint}")).expect("request URL");
        client
            .send(verb, url, headers, body, None)
            .await
            .expect("server accepts content type");
    }
}

#[tokio::test]
async fn retries_get_but_does_not_replay_post_on_gateway_errors() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().expect("tempdir");
    let client = client(&server.uri(), &dir, "allow_http=1\nhttp_retries=1");
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(502))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(503))
        .expect(1)
        .mount(&server)
        .await;
    let url = Url::parse(&server.uri()).expect("parse URL");
    let headers = HeaderMap::new();
    assert!(
        client
            .send(
                Method::GET,
                url.clone(),
                &headers,
                &RequestBody::Empty,
                None
            )
            .await
            .is_ok()
    );
    assert!(matches!(
        client
            .send(
                Method::POST,
                url,
                &headers,
                &RequestBody::bytes(b"change".to_vec()),
                None
            )
            .await,
        Err(ApiError::Http {
            code: reqwest::StatusCode::SERVICE_UNAVAILABLE,
            ..
        })
    ));
}

#[tokio::test]
async fn persistent_gateway_errors_use_capped_exponential_backoff() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().expect("tempdir");
    let client = client(&server.uri(), &dir, "allow_http=1\nhttp_retries=3");
    let attempts = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&attempts);
    Mock::given(method("GET"))
        .respond_with(move |_: &Request| {
            recorded
                .lock()
                .expect("attempt timestamps")
                .push(Instant::now());
            ResponseTemplate::new(502)
        })
        .mount(&server)
        .await;

    let result = tokio::time::timeout(
        REQUEST_TIMEOUT,
        client.send(
            Method::GET,
            Url::parse(&server.uri()).expect("parse URL"),
            &HeaderMap::new(),
            &RequestBody::Empty,
            None,
        ),
    )
    .await
    .expect("GET retries should finish within the test timeout");

    assert!(
        matches!(
            result,
            Err(ApiError::Http {
                code: reqwest::StatusCode::BAD_GATEWAY,
                ..
            })
        ),
        "expected final 502, got {result:?}"
    );
    let attempts = attempts.lock().expect("attempt timestamps");
    assert_eq!(attempts.len(), 4, "expected one GET and three retries");
    for (i, (pair, minimum_ms)) in attempts.windows(2).zip([20, 40, 50]).enumerate() {
        let gap = pair[1].duration_since(pair[0]);
        assert!(
            gap >= Duration::from_millis(minimum_ms),
            "retry {} arrived after {gap:?}, expected at least {minimum_ms} ms",
            i + 1
        );
    }
}

#[tokio::test]
async fn retry_after_header_delays_head_retry_up_to_the_cap() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().expect("tempdir");
    let client = client(&server.uri(), &dir, "allow_http=1\nhttp_retries=1");
    let attempts = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&attempts);
    Mock::given(method("HEAD"))
        .respond_with(move |_: &Request| {
            let first_attempt = {
                let mut attempts = recorded.lock().expect("attempt timestamps");
                let first_attempt = attempts.is_empty();
                attempts.push(Instant::now());
                first_attempt
            };
            if first_attempt {
                ResponseTemplate::new(503).insert_header("retry-after", "7")
            } else {
                ResponseTemplate::new(204)
            }
        })
        .mount(&server)
        .await;

    let response = tokio::time::timeout(
        REQUEST_TIMEOUT,
        client.send(
            Method::HEAD,
            Url::parse(&server.uri()).expect("parse URL"),
            &HeaderMap::new(),
            &RequestBody::Empty,
            None,
        ),
    )
    .await
    .expect("Retry-After should be capped below the test timeout")
    .expect("HEAD should succeed after retry");

    assert_eq!(response.status(), reqwest::StatusCode::NO_CONTENT);
    let attempts = attempts.lock().expect("attempt timestamps");
    let [first, second] = attempts.as_slice() else {
        panic!("expected two HEAD attempts, got {attempts:?}");
    };
    let gap = second.duration_since(*first);
    assert!(
        gap >= Duration::from_millis(50),
        "HEAD retry arrived after {gap:?}, expected at least 50 ms with Retry-After"
    );
}

#[tokio::test]
async fn connection_refused_retries_back_off_before_returning_transport_error() {
    // Keep the address reserved without listening so each connection is refused.
    let socket = TcpSocket::new_v4().expect("create TCP socket");
    socket
        .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("reserve loopback port");
    let api = format!("http://{}", socket.local_addr().expect("local address"));
    let dir = tempfile::tempdir().expect("tempdir");
    let client = client(&api, &dir, "allow_http=1\nhttp_retries=3");
    let url = Url::parse(&api).expect("parse URL");

    let start = Instant::now();
    let result = tokio::time::timeout(
        REQUEST_TIMEOUT,
        client.send(
            Method::GET,
            url,
            &HeaderMap::new(),
            &RequestBody::Empty,
            None,
        ),
    )
    .await
    .expect("connection retries should finish within the test timeout");
    let elapsed = start.elapsed();

    assert!(
        matches!(result, Err(ApiError::Transport(ref error)) if error.is_connect()),
        "expected a transport connection error, got {result:?}"
    );
    assert!(
        elapsed >= Duration::from_millis(20 + 40 + 50),
        "connection retries finished after {elapsed:?}, expected at least 110 ms"
    );
}
