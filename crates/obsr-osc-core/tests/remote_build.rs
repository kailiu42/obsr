use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use obsr_model::types::IsolationPolicy;
use obsr_osc_core::api::{ApiClient, ApiError, RetryPolicy};
use obsr_osc_core::config::Config;
use obsr_osc_core::local_build::deps::{BuildDependencies, DependencyOptions};
use obsr_osc_core::local_build::recipe::Kind;
use obsr_osc_core::remote::Remote;
use obsr_osc_core::remote::build::{LogTarget, ResultsQuery, validate_binary_name};
use reqwest::StatusCode;
use sha2::{Digest as _, Sha256};
use tempfile::TempDir;
use tokio::time::timeout;
use url::Url;
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

const INITIAL_DELAY: Duration = Duration::from_millis(20);
const MAX_DELAY: Duration = Duration::from_millis(40);
const TEST_TIMEOUT: Duration = Duration::from_secs(2);
const RESULT_PATH: &str = "/build/testproject/_result";
const RESULT_XML: &[u8] = include_bytes!("data/upstream-wc/results_fixtures/result.xml");

#[tokio::test]
async fn alpine_dependencies_download_as_one_batch_and_report_offline_cache_damage() {
    const LIST: &str = "/build/Alpine/standard/x86_64/busybox";
    const BUSYBOX: &str = "busybox-1.37.0-r24.apk";
    const BINSH: &str = "busybox-binsh-1.37.0-r24.apk";
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let (client, url) = client(&server, &dir, 0);
    let remote = Remote::new(&client, &url).unwrap();
    Mock::given(method("GET"))
        .and(path(LIST))
        .and(|request: &Request| request.url.query().is_none())
        .respond_with(ResponseTemplate::new(200).set_body_raw(
            format!(
                "<binarylist><binary filename='{BUSYBOX}'/><binary filename='{BINSH}'/>\
                 <binary filename='busybox-binsh-1.37.0-r25.apk'/></binarylist>"
            ),
            "application/xml",
        ))
        .expect(1)
        .mount(&server)
        .await;
    let mut archive = Vec::new();
    for (name, body) in [
        (
            BUSYBOX,
            include_bytes!("../../obsr-solv/difftest/corpus/busybox-1.37.0-r24.apk").as_slice(),
        ),
        (
            BINSH,
            include_bytes!("../../obsr-solv/difftest/corpus/busybox-binsh-1.37.0-r24.apk")
                .as_slice(),
        ),
        ("TRAILER!!!", &[]),
    ] {
        archive.extend_from_slice(b"070701");
        for field in [
            0,
            0o100644,
            0,
            0,
            1,
            0,
            body.len(),
            0,
            0,
            0,
            0,
            name.len() + 1,
            0,
        ] {
            archive.extend_from_slice(format!("{field:08x}").as_bytes());
        }
        archive.extend_from_slice(name.as_bytes());
        archive.resize((archive.len() + 1).next_multiple_of(4), 0);
        archive.extend_from_slice(body);
        archive.resize(archive.len().next_multiple_of(4), 0);
    }
    Mock::given(method("GET"))
        .and(path(LIST))
        .and(query_param("view", "cpio"))
        .and(|request: &Request| {
            request
                .url
                .query_pairs()
                .filter(|(key, _)| key == "binary")
                .map(|(_, name)| name)
                .eq([BUSYBOX, BINSH])
        })
        .respond_with(ResponseTemplate::new(200).set_body_bytes(archive))
        .expect(1)
        .mount(&server)
        .await;
    let deps = BuildDependencies::parse(
        br#"<buildinfo><arch>x86_64</arch>
        <bdep name="busybox" project="Alpine" repository="standard" package="busybox"
              arch="x86_64" version="1.37.0" release="r24" preinstall="1"
              hdrmd5="1a14a4e11916eec2f491772273b6c820"/>
        <bdep name="busybox-binsh" project="Alpine" repository="standard" package="busybox"
              arch="noarch" version="1.37.0" release="r24" vminstall="1"
              hdrmd5="68da2315549125ed1316d027f55e8150"/>
        </buildinfo>"#,
    )
    .unwrap();
    let offline = || DependencyOptions {
        remote: None,
        api_url: url.as_str(),
        cache_dir: dir.path(),
        build_arch: "x86_64",
        verify_signatures: false,
    };
    let downloaded = deps
        .prepare(
            DependencyOptions {
                remote: Some(&remote),
                ..offline()
            },
            Kind::Alpine,
        )
        .await
        .unwrap();
    let [busybox, binsh] = downloaded.packages() else {
        panic!("expected busybox followed by busybox-binsh");
    };
    assert_eq!(busybox.name, "busybox");
    assert_eq!(busybox.selection.preinstall, Some(true));
    assert_eq!(busybox.path.file_name().unwrap(), BUSYBOX);
    assert_eq!(binsh.name, "busybox-binsh");
    assert_eq!(binsh.selection.vminstall, Some(true));
    assert_eq!(binsh.path.file_name().unwrap(), BINSH);
    let staged = dir.path().join(BINSH);
    std::fs::copy(&binsh.path, &staged).unwrap();
    let digest = Sha256::digest(std::fs::read(&staged).unwrap()).into();
    assert_eq!(
        binsh
            .verify_archived_copy(Kind::Alpine, &staged, "x86_64", &digest)
            .unwrap(),
        "noarch"
    );
    assert!(
        binsh
            .verify_archived_copy(Kind::Alpine, &staged, "x86_64", &[0; 32])
            .unwrap_err()
            .to_string()
            .contains("SHA-256 mismatch")
    );

    let cached = deps.prepare(offline(), Kind::Alpine).await.unwrap();
    assert!(
        cached
            .packages()
            .iter()
            .map(|package| &package.path)
            .eq([&busybox.path, &binsh.path])
    );
    std::fs::remove_file(&busybox.path).unwrap();
    std::fs::write(&binsh.path, b"tampered").unwrap();
    assert_eq!(
        binsh
            .verify_archived_copy(Kind::Alpine, &staged, "x86_64", &digest)
            .unwrap(),
        "noarch"
    );
    let renamed = dir.path().join("renamed.apk");
    std::fs::rename(staged, &renamed).unwrap();
    assert!(
        binsh
            .verify_archived_copy(Kind::Alpine, &renamed, "x86_64", &digest)
            .unwrap_err()
            .to_string()
            .contains("filename")
    );
    let error = deps
        .prepare(offline(), Kind::Alpine)
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("Alpine/standard/x86_64/busybox/busybox:"));
    assert!(
        error.contains(
            "Alpine/standard/x86_64/busybox/busybox-binsh: cached package SHA-256 mismatch"
        )
    );
    assert_eq!(server.received_requests().await.unwrap().len(), 2);
}

#[tokio::test]
async fn build_isolation_fetches_each_current_policy_with_bearer_auth() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().expect("tempdir");
    let (client, url) = client_with_config(
        &server,
        &dir,
        0,
        "http_headers=Authorization: Bearer policy-test-token\n",
    );
    let remote = Remote::new(&client, &url).expect("make remote");
    let requests = AtomicUsize::new(0);
    Mock::given(method("GET"))
        .and(path("/obsr/v1/projects/P/packages/pkg/build-isolation"))
        .and(header("authorization", "Bearer policy-test-token"))
        .and(header("accept", "application/json"))
        .and(|request: &Request| request.url.query().is_none() && request.body.is_empty())
        .respond_with(move |_: &Request| {
            let body = match requests.fetch_add(1, Ordering::Relaxed) {
                0 => r#"{"isolation_policy":"any"}"#,
                1 => r#"{"isolation_policy":"vm"}"#,
                2 => r#"{"isolation_policy":"kvm"}"#,
                _ => return ResponseTemplate::new(500),
            };
            ResponseTemplate::new(200).set_body_raw(body, "application/json")
        })
        .expect(3)
        .mount(&server)
        .await;

    for expected in [
        IsolationPolicy::Any,
        IsolationPolicy::Vm,
        IsolationPolicy::Kvm,
    ] {
        let actual = remote
            .build_isolation("P", "pkg")
            .await
            .expect("fetch current build isolation");
        assert_eq!(actual, expected);
    }
}

#[tokio::test]
async fn build_isolation_propagates_http_errors_without_a_policy() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().expect("tempdir");
    let (client, url) = client_with_config(
        &server,
        &dir,
        0,
        "http_headers=Authorization: Bearer policy-test-token\n",
    );
    let remote = Remote::new(&client, &url).expect("make remote");
    for (package, status) in [
        ("unauthorized", StatusCode::UNAUTHORIZED),
        ("missing", StatusCode::NOT_FOUND),
    ] {
        Mock::given(method("GET"))
            .and(path(format!(
                "/obsr/v1/projects/P/packages/{package}/build-isolation"
            )))
            .respond_with(
                ResponseTemplate::new(status.as_u16())
                    .set_body_raw(r#"{"isolation_policy":"any"}"#, "application/json"),
            )
            .expect(1)
            .mount(&server)
            .await;

        let result = remote.build_isolation("P", package).await;
        assert!(
            matches!(result, Err(ApiError::Http { code, .. }) if code == status),
            "expected HTTP {status}, got {result:?}"
        );
    }
}

#[tokio::test]
async fn build_isolation_rejects_invalid_policy_json() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().expect("tempdir");
    let (client, url) = client(&server, &dir, 0);
    let remote = Remote::new(&client, &url).expect("make remote");
    for (package, body) in [
        ("unknown", r#"{"isolation_policy":"VM"}"#),
        ("missing", "{}"),
        ("wrong-type", r#"{"isolation_policy":null}"#),
        ("enum-object", r#"{"isolation_policy":{"any":null}}"#),
        ("array", r#"["any"]"#),
        ("extra", r#"{"isolation_policy":"any","extra":true}"#),
        (
            "duplicate",
            r#"{"isolation_policy":"any","isolation_policy":"kvm"}"#,
        ),
    ] {
        Mock::given(method("GET"))
            .and(path(format!(
                "/obsr/v1/projects/P/packages/{package}/build-isolation"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_raw(body, "application/json"))
            .expect(1)
            .mount(&server)
            .await;

        let result = remote.build_isolation("P", package).await;
        assert!(
            matches!(&result, Err(ApiError::Io(error)) if error.kind() == io::ErrorKind::InvalidData),
            "expected invalid policy data for {body}, got {result:?}"
        );
    }
}

#[tokio::test]
async fn build_isolation_encodes_project_and_package_path_components() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().expect("tempdir");
    let (client, url) = client(&server, &dir, 0);
    let remote = Remote::new(&client, &url).expect("make remote");
    Mock::given(method("GET"))
        .and(|request: &Request| {
            request.url.path()
                == "/obsr/v1/projects/home:foo%2Bbar/packages/pkg%2Bsub/build-isolation"
        })
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(r#"{"isolation_policy":"kvm"}"#, "application/json"),
        )
        .expect(1)
        .mount(&server)
        .await;

    let policy = remote
        .build_isolation("home:foo+bar", "pkg+sub")
        .await
        .expect("fetch build isolation with encoded identifiers");
    assert_eq!(policy, IsolationPolicy::Kvm);
}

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
    client_with_config(server, dir, retries, "")
}

fn client_with_config(
    server: &MockServer,
    dir: &TempDir,
    retries: u32,
    extra: &str,
) -> (ApiClient, Url) {
    let uri = server.uri();
    let config_path = dir.path().join("oscrc");
    std::fs::write(
        &config_path,
        format!(
            "[general]\napiurl={uri}\n[{uri}]\nallow_http=1\noidc_token_store=file\nhttp_retries={retries}\n{extra}"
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
        .and(query_param("package", "pkg"))
        .and(query_param("multibuild", "1"))
        .and(query_param("locallink", "1"))
        .and(query_param("repository", "standard"))
        .and(query_param("arch", "x86_64"))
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
    filters.package = Some("pkg");
    filters.old_state = Some(old_state);
    filters.multibuild = true;
    filters.repositories = &["standard"];
    filters.arches = &["x86_64"];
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
