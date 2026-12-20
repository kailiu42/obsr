#[path = "support/build_reads.rs"]
pub mod build_reads;
#[path = "support/source.rs"]
pub mod support;

use std::{sync::Arc, time::Duration};

use axum::{
    body::{Body, BodyDataStream},
    http::{Method, Request, StatusCode, header},
};
use build_reads::FakeBuildReads;
use futures_util::{StreamExt, poll};
use obsr_api::Api;
use obsr_backend::LogSelect;
use obsr_model::xml::{self, ApiStatus, Directory, directory::DirectoryItem, status::StatusItem};
use support::{ADMIN, BOB, SourceApi, TestResponse};
use tokio::time::{pause, resume, timeout};
use tokio_util::sync::CancellationToken;

const LOG: &str = "/build/Core/standard/x86_64/app/_log";
const PROJECT: &str = "/source/Core/_meta";
const PACKAGE: &str = "/source/Core/app/_meta";
const META: &str =
    r#"<project><repository name="standard"><arch>x86_64</arch></repository></project>"#;

struct Fixture {
    source: SourceApi,
    reads: Arc<FakeBuildReads>,
    api: Api,
}

impl Fixture {
    async fn start() -> Self {
        let reads = Arc::new(FakeBuildReads::default());
        let mut api = None;
        let source = SourceApi::configured(None, |app, _| {
            let app = app.with_build_reads(reads.clone());
            api = Some(app.clone());
            app
        })
        .await;
        source
            .call(Method::PUT, PROJECT, Some(ADMIN), META)
            .await
            .assert_ok();
        source
            .call(Method::PUT, PACKAGE, Some(ADMIN), "<package/>")
            .await
            .assert_ok();
        Self {
            source,
            reads,
            api: api.expect("configured application"),
        }
    }

    async fn get(&self, query: &str) -> TestResponse {
        self.source
            .call(Method::GET, &format!("{LOG}{query}"), Some(BOB), "")
            .await
    }

    async fn stream(&self, query: &str) -> BodyDataStream {
        let request = Request::builder()
            .uri(format!("{LOG}{query}"))
            .header(header::AUTHORIZATION, format!("Bearer {BOB}"))
            .body(Body::empty())
            .expect("log request");
        let response = self.source.send_raw(request).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CONTENT_TYPE], "text/plain");
        response.into_body().into_data_stream()
    }

    async fn close(self) {
        drop(self.api);
        self.source.close().await;
    }
}

fn assert_summary(response: &TestResponse, expected: &str) {
    let status: ApiStatus = xml::from_str(response.text()).expect("OBS status");
    assert!(
        status.items.contains(&StatusItem::Summary(expected.into())),
        "expected summary {expected:?}: {:?}",
        status.items
    );
}

fn assert_source_diagnostic(response: &TestResponse, expected: &str) {
    response.assert_status(StatusCode::OK);
    assert_eq!(response.text(), expected);
    assert_eq!(response.headers[header::CONTENT_TYPE], "text/xml");
    assert_eq!(
        response.headers[header::CONTENT_LENGTH],
        expected.len().to_string().as_str()
    );
    assert_eq!(response.headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(response.headers[header::CONTENT_SECURITY_POLICY], "sandbox");
}

fn log_entry_mtime(response: &TestResponse, size: u64) -> Option<u64> {
    response.assert_backend_xml(StatusCode::OK, "directory.xsd");
    let directory: Directory = xml::from_str(response.text()).expect("log entry directory");
    let [DirectoryItem::Entry(entry)] = directory.items.as_slice() else {
        panic!("expected a single log entry: {:?}", directory.items);
    };
    assert_eq!(entry.name.as_deref(), Some("_log"));
    assert_eq!(entry.size, Some(size));
    entry.mtime
}

async fn next_bytes(body: &mut BodyDataStream) -> Vec<u8> {
    timeout(Duration::from_secs(5), body.next())
        .await
        .expect("timely log body")
        .expect("log data")
        .expect("valid log body")
        .to_vec()
}

#[tokio::test]
async fn log_access_checks_package_before_download_policy() {
    let fixture = Fixture::start().await;
    let source = &fixture.source;
    let anonymous = source.call(Method::GET, LOG, None, "").await;
    anonymous.assert_api_xml(StatusCode::UNAUTHORIZED, "status.rng");
    assert!(
        anonymous.headers[header::WWW_AUTHENTICATE]
            .to_str()
            .expect("challenge")
            .starts_with("Bearer ")
    );
    source
        .call(
            Method::PUT,
            "/source/Hidden/_meta",
            Some(ADMIN),
            "<project><access><disable/></access></project>",
        )
        .await
        .assert_ok();
    for project in ["Hidden", "Missing"] {
        source
            .call(
                Method::GET,
                &format!("/build/{project}/standard/x86_64/app/_log"),
                Some(BOB),
                "",
            )
            .await
            .assert_error(StatusCode::NOT_FOUND, "unknown_project");
    }
    source
        .call(
            Method::GET,
            "/build/Core/standard/x86_64/missing/_log",
            Some(BOB),
            "",
        )
        .await
        .assert_error(StatusCode::NOT_FOUND, "unknown_package");

    source
        .call(
            Method::PUT,
            PROJECT,
            Some(ADMIN),
            r#"<project><binarydownload><disable repository="standard" arch="x86_64"/></binarydownload><repository name="standard"><arch>x86_64</arch></repository></project>"#,
        )
        .await
        .assert_ok();
    source
        .call(
            Method::PUT,
            PACKAGE,
            Some(ADMIN),
            "<package><sourceaccess><disable/></sourceaccess></package>",
        )
        .await
        .assert_ok();
    let flavor = "/build/Core/standard/x86_64/app:debug/_log";
    source
        .call(Method::GET, flavor, Some(BOB), "")
        .await
        .assert_error(StatusCode::FORBIDDEN, "source_access_no_permission");
    source
        .call(Method::PUT, PACKAGE, Some(ADMIN), "<package/>")
        .await
        .assert_ok();
    let denied = source.call(Method::GET, flavor, Some(BOB), "").await;
    denied.assert_error(StatusCode::FORBIDDEN, "download_binary_no_permission");
    assert_summary(
        &denied,
        "No permission to download binaries from package app:debug, project Core",
    );
    fixture.close().await;
}

#[tokio::test]
async fn broken_source_link_takes_precedence_for_initial_log_requests() {
    const FLAVOR_LOG: &str = "/build/Core/standard/x86_64/app:debug/_log";
    const TARGET: &str = "/source/Core/target";
    const ERROR: &str = "Core/target: package 'target' does not exist\n";
    const DIAGNOSTIC: &str = "échec du lien\n";

    let fixture = Fixture::start().await;
    let source = &fixture.source;
    source
        .call(Method::GET, FLAVOR_LOG, Some(BOB), "")
        .await
        .assert_backend_error(
            StatusCode::NOT_FOUND,
            "remote error: package 'app:debug' has no logfile",
        );

    // A source write validates the link in the resulting tree.
    let target_meta = format!("{TARGET}/_meta");
    source
        .call(Method::PUT, &target_meta, Some(ADMIN), "<package/>")
        .await
        .assert_ok();
    for (path, body) in [
        ("/source/Core/target/file", "original source"),
        ("/source/Core/app/_link", r#"<link package="target"/>"#),
    ] {
        source
            .call(Method::PUT, path, Some(ADMIN), body)
            .await
            .assert_backend_wire_xml(StatusCode::OK);
    }
    source
        .call(Method::DELETE, TARGET, Some(ADMIN), "")
        .await
        .assert_ok();

    for query in ["?start=1", "?start=-1", "?start=00", "?start=-0"] {
        fixture.get(query).await.assert_backend_error(
            StatusCode::NOT_FOUND,
            "remote error: package 'app' has no logfile",
        );
    }
    fixture
        .get("?view=fileinfo")
        .await
        .assert_error(StatusCode::BAD_REQUEST, "unsupported");
    fixture
        .get("?start=0&end=nope")
        .await
        .assert_error(StatusCode::BAD_REQUEST, "invalid_parameter");

    fixture.reads.set_archive(LogSelect::Last, b"last build");
    fixture
        .reads
        .set_archive(LogSelect::LastSucceeded, b"last successful build");
    for (path, query) in [
        (LOG, ""),
        (LOG, "?start=0"),
        (LOG, "?last"),
        (LOG, "?lastsucceeded=1"),
        (FLAVOR_LOG, ""),
    ] {
        let response = source
            .call(Method::GET, &format!("{path}{query}"), Some(BOB), "")
            .await;
        assert_source_diagnostic(&response, ERROR);
    }

    // Author the diagnostic while the link can resolve, then break it again.
    source
        .call(Method::PUT, &target_meta, Some(ADMIN), "<package/>")
        .await
        .assert_ok();
    source
        .call(
            Method::PUT,
            "/source/Core/app/_linkerror",
            Some(ADMIN),
            DIAGNOSTIC,
        )
        .await
        .assert_backend_wire_xml(StatusCode::OK);
    source
        .call(Method::DELETE, TARGET, Some(ADMIN), "")
        .await
        .assert_ok();
    fixture.reads.set_live(1, 0, b"live log");
    assert_source_diagnostic(&fixture.get("?nostream").await, DIAGNOSTIC);
    assert_eq!(
        log_entry_mtime(&fixture.get("?view=entry").await, DIAGNOSTIC.len() as u64),
        None
    );

    source
        .call(
            Method::PUT,
            PROJECT,
            Some(ADMIN),
            r#"<project><access><disable/></access><repository name="standard"><arch>x86_64</arch></repository></project>"#,
        )
        .await
        .assert_ok();
    source
        .call(Method::GET, FLAVOR_LOG, Some(BOB), "")
        .await
        .assert_error(StatusCode::NOT_FOUND, "unknown_project");
    fixture.close().await;
}

#[tokio::test]
async fn archive_selection_entry_and_exclusive_offsets() {
    let fixture = Fixture::start().await;
    // crates/obsr-compat-qa/recordings/upstream/p1/errors-backend: build-log-unbuilt
    for query in ["", "?start=1"] {
        fixture.get(query).await.assert_backend_error(
            StatusCode::NOT_FOUND,
            "remote error: package 'app' has no logfile",
        );
    }
    fixture
        .get("?view=entry")
        .await
        .assert_backend_error(StatusCode::NOT_FOUND, "package 'app' has no logfile");
    for (query, summary) in [
        ("?unexpected=1", "unknown parameter 'unexpected'"),
        ("?start=nope", "Invalid parameter: start"),
    ] {
        let response = fixture.get(query).await;
        response.assert_api_xml(StatusCode::BAD_REQUEST, "status.rng");
        assert_summary(&response, summary);
    }
    for query in ["?start=0&start=1", "?nostream=true", "?last=0&last"] {
        fixture
            .get(query)
            .await
            .assert_api_xml(StatusCode::BAD_REQUEST, "status.rng");
    }
    fixture
        .get("?view=fileinfo")
        .await
        .assert_error(StatusCode::BAD_REQUEST, "unsupported");

    let raw: &[u8] = b"abc\xef\xe9xyz";
    fixture.reads.set_archive(LogSelect::Last, raw);
    fixture.reads.set_archive(LogSelect::LastSucceeded, b"ok");
    assert!(log_entry_mtime(&fixture.get("?view=entry").await, raw.len() as u64).is_some());
    for (query, expected) in [
        ("", raw),
        ("?start=-2", &raw[6..]),
        ("?start=-100&end=3", &raw[..3]),
        ("?start=1&end=999", &raw[1..]),
        ("?start=1&end=5", &raw[1..5]),
        ("?start=3&end=2", &raw[..0]),
        ("?start=8", &raw[..0]),
        ("?end=-1", &raw[..0]),
    ] {
        let response = fixture.get(query).await;
        response.assert_status(StatusCode::OK);
        assert_eq!(response.headers[header::CONTENT_TYPE], "text/plain");
        assert_eq!(
            response.headers[header::CONTENT_LENGTH],
            expected.len().to_string().as_str()
        );
        assert_eq!(response.body.as_ref(), expected, "{query}");
    }
    let out_of_range = fixture.get("?start=9").await;
    out_of_range.assert_api_xml(StatusCode::BAD_REQUEST, "status.rng");
    assert_summary(&out_of_range, "start out of range: 9");
    fixture.reads.set_live(1, 0, b"live");
    for (query, expected) in [
        ("?last", raw),
        ("?lastsucceeded=1", b"ok"),
        ("?last=1&lastsucceeded=1", b"ok"),
        ("?last=0&nostream", b"live"),
    ] {
        let response = fixture.get(query).await;
        response.assert_status(StatusCode::OK);
        assert_eq!(
            response.headers[header::CONTENT_TYPE],
            "text/plain",
            "{query}"
        );
        assert_eq!(response.body.as_ref(), expected, "{query}");
    }
    fixture.close().await;
}

#[tokio::test]
async fn live_entry_and_worker_offset_rules() {
    let fixture = Fixture::start().await;
    fixture.reads.set_live(1, 0, b"abcd\xe9xyz");
    assert!(log_entry_mtime(&fixture.get("?view=entry").await, 8).is_some());
    for (query, expected) in [
        ("?nostream=1&start=-3", &b"xyz"[..]),
        ("?nostream=0&start=2&end=5", &b"cd\xe9"[..]),
        ("?start=6&end=6", &b""[..]),
    ] {
        let response = fixture.get(query).await;
        response.assert_status(StatusCode::OK);
        assert_eq!(response.body.as_ref(), expected, "{query}");
    }
    for (query, summary) in [
        (
            "?start=-3&end=8",
            "start cannot be negative if an end position is specified",
        ),
        ("?start=4&end=3", "end is smaller than start"),
        ("?start=-9", "Logfile is not that big"),
        ("?start=9", "Logfile is not that big"),
    ] {
        let response = fixture.get(query).await;
        response.assert_api_xml(StatusCode::BAD_REQUEST, "status.rng");
        assert_summary(&response, summary);
    }
    fixture.reads.set_live_unknown_end(1, 0, b"");
    fixture
        .get("?view=entry")
        .await
        .assert_error(StatusCode::SERVICE_UNAVAILABLE, "build_service_unavailable");
    fixture.close().await;
}

#[tokio::test]
async fn nostream_pages_stop_at_the_first_observed_tail() {
    let fixture = Fixture::start().await;
    let mut initial = vec![b'a'; 64 * 1024];
    initial.extend_from_slice(b"first tail");
    fixture.reads.set_live(1, 0, &initial);
    let mut stream = fixture.stream("?nostream=1&start=7").await;
    let mut body = next_bytes(&mut stream).await;
    assert_eq!(body.len(), 64 * 1024);
    let mut grown = initial.clone();
    grown.extend_from_slice(b" later output");
    fixture.reads.set_live(1, 0, &grown);
    body.extend(next_bytes(&mut stream).await);
    assert!(stream.next().await.is_none());
    assert_eq!(body, initial[7..]);
    fixture.close().await;
}

#[tokio::test]
async fn nostream_at_the_tail_waits_for_bytes_finishes_or_times_out() {
    let fixture = Fixture::start().await;
    fixture.reads.set_live(1, 0, b"head");
    let mut stream = fixture.stream("?nostream=1&start=4").await;
    pause();
    assert!(poll!(stream.next()).is_pending());
    fixture.reads.set_live(1, 0, b"head\nnew data");
    assert_eq!(next_bytes(&mut stream).await, b"\nnew data");
    assert!(stream.next().await.is_none());
    resume();

    let mut stream = fixture.stream("?nostream=1&start=13").await;
    pause();
    assert!(poll!(stream.next()).is_pending());
    fixture
        .reads
        .set_archive(LogSelect::Last, b"head\nnew data\narchived");
    fixture.reads.end_live();
    assert_eq!(next_bytes(&mut stream).await, b"\narchived");
    assert!(stream.next().await.is_none());
    resume();

    fixture.reads.set_live(2, 0, b"head");
    let mut stream = fixture.stream("?nostream=1&start=4").await;
    pause();
    assert!(poll!(stream.next()).is_pending());
    fixture.reads.set_archive(LogSelect::Last, b"head");
    fixture.reads.end_live();
    assert!(
        timeout(Duration::from_secs(3), stream.next())
            .await
            .expect("nostream closes promptly at archive EOF")
            .is_none()
    );
    resume();

    fixture.reads.set_live(3, 0, b"head");
    let mut stream = fixture.stream("?nostream=1&start=4").await;
    pause();
    assert!(
        timeout(Duration::from_secs(54), stream.next())
            .await
            .is_err()
    );
    assert!(
        timeout(Duration::from_secs(2), stream.next())
            .await
            .expect("nostream wait expires at 55 seconds")
            .is_none()
    );
    resume();
    fixture.close().await;
}

#[tokio::test]
async fn follow_splices_archive_without_jumping_or_duplicating_bytes() {
    let fixture = Fixture::start().await;
    let archive = b"head\xffmissing\xef\xbb\xbfrest";
    fixture.reads.set_live(1, 0, &archive[..5]);
    let mut stream = fixture.stream("?start=2&end=16").await;
    let mut body = next_bytes(&mut stream).await;
    assert_eq!(body, &archive[2..5]);

    pause();
    fixture.reads.set_live(1, 12, &archive[12..]);
    assert!(
        timeout(Duration::from_secs(2), stream.next())
            .await
            .is_err(),
        "bytes after a trimmed gap must not be emitted"
    );
    fixture.reads.set_archive(LogSelect::Last, archive);
    fixture.reads.end_live();
    body.extend(next_bytes(&mut stream).await);
    assert!(stream.next().await.is_none());
    assert_eq!(body, &archive[2..16]);
    resume();
    fixture.close().await;
}

#[tokio::test]
async fn follow_stops_on_attempt_change_and_shutdown() {
    let fixture = Fixture::start().await;
    fixture.reads.set_live(1, 0, b"first");
    let mut stream = fixture.stream("").await;
    assert_eq!(next_bytes(&mut stream).await, b"first");
    fixture.reads.set_live(2, 0, b"second");
    pause();
    assert!(
        timeout(Duration::from_secs(3), stream.next())
            .await
            .expect("attempt change closes follower")
            .is_none()
    );
    resume();

    let mut stream = fixture.stream("").await;
    assert_eq!(next_bytes(&mut stream).await, b"second");
    pause();
    assert!(poll!(stream.next()).is_pending());
    let shutdown = CancellationToken::new();
    shutdown.cancel();
    fixture.api.ui_events(shutdown).await;
    assert!(
        timeout(Duration::from_millis(500), stream.next())
            .await
            .expect("shutdown wakes follower before the next poll")
            .is_none()
    );
    resume();
    fixture.close().await;
}
