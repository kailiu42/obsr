use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use obsr_osc_core::api::{ApiClient, ApiError, RetryPolicy};
use obsr_osc_core::config::Config;
use obsr_osc_core::remote::Remote;
use obsr_osc_core::remote::build::{LogTarget, ResultsQuery, validate_binary_name};
use reqwest::StatusCode;
use tempfile::TempDir;
use tokio::time::timeout;
use url::Url;
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

const INITIAL_DELAY: Duration = Duration::from_millis(20);
const MAX_DELAY: Duration = Duration::from_millis(40);
const TEST_TIMEOUT: Duration = Duration::from_secs(2);
const RESULT_PATH: &str = "/build/testproject/_result";
const RESULT_XML: &[u8] = include_bytes!("data/upstream-wc/results_fixtures/result.xml");

#[test]
fn only_single_file_components_are_downloadable() {
    for name in [
        "", ".", "..", "/tmp/pkg", "a/", "a/b", "..\\pkg", "a\nb", "a\0b",
    ] {
        assert!(validate_binary_name(name).is_err(), "{name:?}");
    }
    validate_binary_name("libc++-1.x86_64.rpm").expect("valid RPM name");
}

#[tokio::test]
async fn binary_replacement_requires_a_complete_response() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().expect("tempdir");
    let (client, url) = client(&server, &dir, 0);
    let remote = Remote::new(&client, &url).expect("make remote");
    let target = LogTarget {
        project: "P",
        repository: "R",
        arch: "a",
        package: "K:f",
    };
    let dest = dir.path().join("pkg.rpm");
    std::fs::write(&dest, b"previous").expect("seed destination");
    Mock::given(method("GET"))
        .and(path("/build/P/R/a/K:f/pkg.rpm"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"new"))
        .expect(3)
        .mount(&server)
        .await;
    for size in [2, 4] {
        let error = remote
            .download_binary(target, "pkg.rpm", &dest, Some(size))
            .await
            .expect_err("wrong listing size");
        assert!(error.to_string().contains("size mismatch"), "{error}");
        assert_eq!(std::fs::read(&dest).expect("old destination"), b"previous");
    }
    remote
        .download_binary(target, "pkg.rpm", &dest, Some(3))
        .await
        .expect("complete download");
    assert_eq!(std::fs::read(&dest).expect("new destination"), b"new");
}

fn client(server: &MockServer, dir: &TempDir, retries: u32) -> (ApiClient, Url) {
    let uri = server.uri();
    let config_path = dir.path().join("oscrc");
    std::fs::write(
        &config_path,
        format!(
            "[general]\napiurl={uri}\n[{uri}]\nallow_http=1\noidc_token_store=file\nhttp_retries={retries}\n"
        ),
    )
    .expect("write oscrc");
    let host = Config::load(Some(&config_path), Some(&uri), &[], None)
        .expect("load oscrc")
        .active;
    let client = ApiClient::secondary(host, dir.path().join("tokens"))
        .expect("make API client")
        .with_retry_policy(RetryPolicy::new(INITIAL_DELAY, MAX_DELAY));
    (client, Url::parse(&uri).expect("parse server URL"))
}

#[tokio::test]
async fn long_poll_restarts_after_gateway_errors_with_capped_backoff() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().expect("tempdir");
    let (client, url) = client(&server, &dir, 0);
    let remote = Remote::new(&client, &url).expect("make remote");
    let old_state = "c57e2ee592dbbf26ebf19cc4f1bc1e83";
    let arrivals = Arc::new(Mutex::new(Vec::with_capacity(4)));
    let request_times = Arc::clone(&arrivals);
    Mock::given(method("GET"))
        .and(path(RESULT_PATH))
        .and(query_param("oldstate", old_state))
        .respond_with(move |_: &Request| {
            let request_number = {
                let mut times = request_times.lock().expect("lock request times");
                times.push(Instant::now());
                times.len()
            };
            match request_number {
                1 | 2 => ResponseTemplate::new(504),
                3 => ResponseTemplate::new(502),
                4 => ResponseTemplate::new(200).set_body_bytes(RESULT_XML),
                _ => ResponseTemplate::new(500),
            }
        })
        .mount(&server)
        .await;

    let mut filters = ResultsQuery::default();
    filters.old_state = Some(old_state);
    let page = timeout(TEST_TIMEOUT, remote.results("testproject", &filters))
        .await
        .expect("long poll should finish")
        .expect("fetch build results after restarting the poll");

    assert_eq!(page.xml.as_ref(), RESULT_XML);
    assert_eq!(
        page.results.state.expect("result fingerprint").as_str(),
        "f1cfebfd13354bcb8e792cb85f6218d8"
    );
    let requests = server.received_requests().await.expect("recorded requests");
    assert_eq!(
        requests.len(),
        4,
        "three restarts after the initial request"
    );
    let times = arrivals.lock().expect("lock request times");
    for (index, minimum) in [INITIAL_DELAY, MAX_DELAY, MAX_DELAY]
        .into_iter()
        .enumerate()
    {
        let elapsed = times[index + 1].duration_since(times[index]);
        assert!(
            elapsed >= minimum,
            "restart {} waited {elapsed:?}, expected at least {minimum:?}",
            index + 1
        );
    }
}

#[tokio::test]
async fn one_shot_results_return_gateway_error_after_request_retries() {
    const ERROR_XML: &[u8] =
        b"<status code=\"bad_gateway\"><summary>upstream unavailable</summary></status>";

    let server = MockServer::start().await;
    let dir = tempfile::tempdir().expect("tempdir");
    let (client, url) = client(&server, &dir, 1);
    let remote = Remote::new(&client, &url).expect("make remote");
    Mock::given(method("GET"))
        .and(path(RESULT_PATH))
        .respond_with(ResponseTemplate::new(502).set_body_bytes(ERROR_XML))
        .mount(&server)
        .await;

    let error = timeout(
        TEST_TIMEOUT,
        remote.results("testproject", &ResultsQuery::default()),
    )
    .await
    .expect("one-shot results should stop after request retries")
    .expect_err("persistent gateway errors should reach the caller");

    assert!(
        matches!(
            error,
            ApiError::Http {
                code: StatusCode::BAD_GATEWAY,
                ..
            }
        ),
        "expected a typed HTTP 502 error, got {error:?}"
    );
    assert_eq!(error.summary(), Some("upstream unavailable"));
    assert_eq!(error.http_body(), Some(ERROR_XML));
    let requests = server.received_requests().await.expect("recorded requests");
    assert_eq!(requests.len(), 2, "one retry without restarting the poll");
}
