use obsr_osc_core::api::{ApiClient, ApiError, ApiUrl, QueryValue, RequestBody};
use obsr_osc_core::config::Config;
use reqwest::Method;
use reqwest::header::HeaderMap;
use tempfile::TempDir;
use url::Url;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn client(server: &MockServer, dir: &TempDir, host_options: &str) -> ApiClient {
    let api = server.uri();
    let config_path = dir.path().join("oscrc");
    std::fs::write(
        &config_path,
        format!("[general]\napiurl={api}\n[{api}]\noidc_token_store=file\n{host_options}\n"),
    )
    .expect("write oscrc");
    let host = Config::load(Some(&config_path), Some(&api), &[], None)
        .expect("load oscrc")
        .active;
    ApiClient::secondary(host, dir.path().join("tokens")).expect("make API client")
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
        &api,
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
async fn retries_get_but_does_not_replay_post_on_gateway_errors() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().expect("tempdir");
    let client = client(&server, &dir, "allow_http=1\nhttp_retries=1");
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
