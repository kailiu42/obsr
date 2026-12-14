#[path = "support/build_artifacts.rs"]
pub mod build_artifacts;
#[path = "support/buildinfo.rs"]
mod buildinfo;
#[path = "support/source.rs"]
pub mod support;

use std::{convert::Infallible, sync::Arc, time::Duration};

use axum::{
    body::{Body, Bytes},
    http::{Method, Request, StatusCode, header, request::Builder},
};
use buildinfo::{HangingBuildInfo, Scheduler};
use futures_util::stream;
use obsr_api::BuildInfoReads;
use obsr_backend::{BuildInfoSubject, MAX_BUILDINFO_UPLOAD_BYTES, testing::BuildInfoCall};
use obsr_model::xml::{self, BuildInfo};
use support::{ADMIN, BOB, SourceApi, TestResponse};
use tokio::{task::JoinSet, time::timeout};
use tonic::Status;

const TARGET: &str = "Core/standard/x86_64";
const PACKAGE: &str = "/build/Core/standard/x86_64/app:debug/_buildinfo";
const ENCODED_GET: &str = "/build/Core/standard/x86_64/app:debug/%5Fbuildinfo";
const REPOSITORY: &str = "/build/Core/standard/x86_64/_repository/_buildinfo";
const FLAVORED_REPOSITORY: &str = "/build/Core/standard/x86_64/_repository:local/_buildinfo";
const UPSTREAM: &str = include_str!("../../obsr-model/tests/data/upstream/samples/buildinfo.xml");

async fn fixture(reads: Option<Arc<dyn BuildInfoReads>>) -> SourceApi {
    let api = SourceApi::configured(None, |api, _| match reads {
        Some(reads) => api.with_buildinfo(reads),
        None => api,
    })
    .await;
    for (path, meta) in [
        (
            "/source/Core/_meta",
            r#"<project>
  <repository name="standard"><arch>x86_64</arch></repository>
  <repository name="ports"><arch>aarch64</arch></repository>
</project>"#,
        ),
        ("/source/Core/app/_meta", "<package/>"),
    ] {
        api.call(Method::PUT, path, Some(ADMIN), meta)
            .await
            .assert_ok();
    }
    api
}

async fn with_scheduler(
    respond: impl Fn(&BuildInfoCall) -> Result<BuildInfo, Status> + Send + Sync + 'static,
) -> (SourceApi, Scheduler) {
    let scheduler = Scheduler::start(respond).await;
    (fixture(Some(scheduler.reads())).await, scheduler)
}

fn package_subject() -> BuildInfoSubject {
    BuildInfoSubject::Package("app:debug".parse().expect("valid source package flavor"))
}

fn post(uri: &str) -> Builder {
    Request::post(uri).header(header::AUTHORIZATION, format!("Bearer {BOB}"))
}

fn buildinfo_xml(response: &TestResponse) -> BuildInfo {
    response.assert_backend_wire_xml(StatusCode::OK);
    xml::from_str(response.text()).expect("buildinfo XML")
}

#[tokio::test]
async fn get_forwards_ordered_query_and_preserves_public_and_internal_xml() {
    let expected: BuildInfo = xml::from_str(UPSTREAM).expect("upstream buildinfo sample");
    let mut internal = expected.clone();
    internal.job = Some("worker-job".into());
    internal.build_dependencies[0].package = Some("base-source".parse().expect("source package"));
    internal.build_dependencies[0].repoarch =
        Some("i586".parse().expect("repository architecture"));
    internal.build_dependencies[0].binary = Some("base.i586.rpm".parse().expect("binary filename"));
    internal.build_dependencies[0].annotation = Some("worker annotation".into());
    let (api, mut scheduler) = with_scheduler({
        let expected = expected.clone();
        let internal = internal.clone();
        move |call| Ok(if call.internal { &internal } else { &expected }.clone())
    })
    .await;

    for (path, switch, want_internal) in [
        (PACKAGE, "", false),
        (ENCODED_GET, "&internal=0", false),
        (PACKAGE, "&internal", true),
    ] {
        let uri = format!("{path}?add=zlib{switch}&add=gcc%2Bc%2B%2B&debug=1&add=zlib");
        let response = api.call(Method::GET, &uri, Some(BOB), "").await;
        let info = buildinfo_xml(&response);
        if want_internal {
            assert_eq!(info, internal, "{uri}");
        } else {
            assert_eq!(info, expected, "{uri}");
            assert_public_upstream_fields(&response, &info, &uri);
        }

        let call = scheduler.next_call();
        assert_eq!(call.prpa.to_string(), TARGET);
        assert_eq!(call.subject, package_subject());
        assert_eq!(call.add, ["zlib", "gcc+c++", "zlib"]);
        assert_eq!(call.internal, want_internal);
        assert!(call.debug);
        assert_eq!(call.upload, None);
    }

    scheduler.assert_no_call();
    api.close().await;
}

fn assert_public_upstream_fields(response: &TestResponse, info: &BuildInfo, uri: &str) {
    assert_eq!(info.file.as_deref(), Some("screen.spec"), "{uri}");
    assert_eq!(info.specfile.as_deref(), Some("screen.spec"), "{uri}");
    assert_eq!(
        info.subpackages,
        ["screen", "screen-debuginfo", "screen-debugsource"],
        "{uri}"
    );
    let [path] = info.paths.as_slice() else {
        panic!("{uri}: expected one repository path, got {:?}", info.paths);
    };
    assert_eq!(path.project.as_deref(), Some("openSUSE:13.2"), "{uri}");
    assert_eq!(path.repository.as_deref(), Some("standard"), "{uri}");

    let document = roxmltree::Document::parse(response.text()).expect("public buildinfo XML");
    let root = document.root_element();
    assert!(root.has_tag_name("buildinfo"), "{uri}");
    assert!(
        !root
            .children()
            .any(|node| node.has_tag_name("job") || node.has_tag_name("lease")),
        "{uri}: worker-only elements leaked"
    );
    let dependencies = root.children().filter(|node| node.has_tag_name("bdep"));
    assert!(
        dependencies
            .clone()
            .take(3)
            .map(|node| node.attribute("name"))
            .eq([Some("aaa_base"), Some("attr"), Some("bash")]),
        "{uri}: build dependency order changed"
    );
    for dep in dependencies {
        for attribute in ["package", "repoarch", "binary", "annotation"] {
            assert_eq!(dep.attribute(attribute), None, "{uri}: {attribute} leaked");
        }
    }
}

#[tokio::test]
async fn repository_uploads_exceed_the_xml_limit_and_return_calculation_errors_as_buildinfo() {
    let (api, mut scheduler) = with_scheduler(|_| {
        let mut info = BuildInfo::default();
        info.error = Some("unresolvable: missing dependency".into());
        Ok(info)
    })
    .await;
    let mut recipe = b"Name: local\nVersion: 1\nRelease: 1\n# ".to_vec();
    recipe.resize(8 * 1024 - 1, b'x');
    recipe.push(b'\n');
    let recipe = Bytes::from(recipe);

    for (path, flavor) in [(REPOSITORY, None), (FLAVORED_REPOSITORY, Some("local"))] {
        let response = api
            .send(
                post(&format!("{path}?add=make&add=gcc&debug"))
                    .header(header::CONTENT_TYPE, "application/xml")
                    .body(Body::from(recipe.clone()))
                    .expect("recipe upload request"),
            )
            .await;
        assert_eq!(
            buildinfo_xml(&response).error.as_deref(),
            Some("unresolvable: missing dependency"),
            "{path}"
        );

        let call = scheduler.next_call();
        assert_eq!(call.prpa.to_string(), TARGET);
        assert_eq!(
            call.subject,
            BuildInfoSubject::Repository {
                flavor: flavor.map(str::to_owned),
            }
        );
        assert_eq!(call.add, ["make", "gcc"]);
        assert!(!call.internal);
        assert!(call.debug);
        assert!(
            call.upload.as_deref() == Some(recipe.as_ref()),
            "{path}: the uploaded recipe must reach the scheduler unchanged"
        );
    }

    scheduler.assert_no_call();
    api.close().await;
}

#[tokio::test]
async fn post_forwards_package_and_repository_uploads_unchanged() {
    let (api, mut scheduler) = with_scheduler(|_| Ok(BuildInfo::default())).await;
    let cpio = build_artifacts::newc(&[("recipe.spec", b"Name: app\n# \xff\0\n")]);
    for (path, subject, content_type, upload) in [
        (
            PACKAGE,
            package_subject(),
            "application/x-cpio",
            cpio.clone(),
        ),
        (
            REPOSITORY,
            BuildInfoSubject::Repository { flavor: None },
            "application/x-cpio",
            cpio.clone(),
        ),
        (
            FLAVORED_REPOSITORY,
            BuildInfoSubject::Repository {
                flavor: Some("local".into()),
            },
            "application/x-cpio",
            cpio,
        ),
        (
            PACKAGE,
            package_subject(),
            "text/plain",
            Bytes::from_static(b"Name: app\r\nVersion: 1\r\n# trailing whitespace \t\r\n"),
        ),
        (
            PACKAGE,
            package_subject(),
            "application/x-www-form-urlencoded",
            Bytes::from_static(b"name=example+recipe&internal=1&escaped=%FF"),
        ),
        (
            PACKAGE,
            package_subject(),
            "application/octet-stream",
            Bytes::new(),
        ),
    ] {
        let response = api
            .send(
                post(&format!("{path}?add=make&add=gcc&add=make&debug=1"))
                    .header(header::CONTENT_TYPE, content_type)
                    .body(Body::from(upload.clone()))
                    .expect("buildinfo upload request"),
            )
            .await;
        response.assert_backend_wire_xml(StatusCode::OK);
        let call = scheduler.next_call();
        assert_eq!(call.prpa.to_string(), TARGET);
        assert_eq!(call.subject, subject);
        assert_eq!(call.add, ["make", "gcc", "make"]);
        assert!(call.debug);
        assert!(!call.internal);
        assert_eq!(
            call.upload.as_deref(),
            Some(upload.as_ref()),
            "{path} {content_type}"
        );
    }
    scheduler.assert_no_call();
    api.close().await;
}

#[tokio::test]
async fn strips_non_container_header_checksums_for_legacy_osc_or_explicit_switch() {
    let full: BuildInfo = xml::from_str(
        r#"<buildinfo>
  <bdep name="example" hdrmd5="0123456789abcdef0123456789abcdef"/>
  <bdep name="container:base" hdrmd5="fedcba9876543210fedcba9876543210"/>
</buildinfo>"#,
    )
    .expect("buildinfo with RPM and container checksums");
    let mut stripped = full.clone();
    stripped.build_dependencies[0].hdrmd5 = None;
    let (api, mut scheduler) = with_scheduler({
        let full = full.clone();
        move |_| Ok(full.clone())
    })
    .await;

    for (method, path, agent, query, expected) in [
        (Method::GET, PACKAGE, "osc/0.174.1", "", &stripped),
        (Method::GET, PACKAGE, "osc/0.", "", &stripped),
        (Method::GET, PACKAGE, "osc/0.175.0", "", &full),
        (Method::GET, PACKAGE, "osc/1.6.0", "", &full),
        (
            Method::GET,
            PACKAGE,
            "osc/1.6.0",
            "?striphdrmd5=1",
            &stripped,
        ),
        (
            Method::GET,
            PACKAGE,
            "osc/0.174.1",
            "?striphdrmd5=0",
            &stripped,
        ),
        (Method::POST, PACKAGE, "osc/0.174.1", "", &stripped),
        (
            Method::POST,
            REPOSITORY,
            "osc/1.6.0",
            "?striphdrmd5=1",
            &stripped,
        ),
    ] {
        let response = api
            .send(
                Request::builder()
                    .method(method.clone())
                    .uri(format!("{path}{query}"))
                    .header(header::AUTHORIZATION, format!("Bearer {BOB}"))
                    .header(header::USER_AGENT, agent)
                    .body(Body::empty())
                    .expect("buildinfo request with osc user agent"),
            )
            .await;
        assert_eq!(
            &buildinfo_xml(&response),
            expected,
            "{method} {path}{query}: {agent}"
        );
        scheduler.next_call();
    }
    scheduler.assert_no_call();
    api.close().await;
}

#[tokio::test]
async fn enforces_visibility_and_validates_subject_query_and_target_before_the_rpc() {
    let (api, mut scheduler) = with_scheduler(|_| Ok(BuildInfo::default())).await;
    for (path, meta) in [
        (
            "/source/Hidden/_meta",
            r#"<project><access><disable/></access><repository name="standard"><arch>x86_64</arch></repository></project>"#,
        ),
        ("/source/Hidden/app/_meta", "<package/>"),
        (
            "/source/Restricted/_meta",
            r#"<project><binarydownload><disable/></binarydownload><repository name="standard"><arch>x86_64</arch></repository></project>"#,
        ),
        (
            "/source/Restricted/app/_meta",
            "<package><sourceaccess><disable/></sourceaccess></package>",
        ),
    ] {
        api.call(Method::PUT, path, Some(ADMIN), meta)
            .await
            .assert_ok();
    }
    for (method, path) in [(Method::GET, PACKAGE), (Method::POST, REPOSITORY)] {
        let response = api.call(method, path, None, "").await;
        response.assert_error(StatusCode::UNAUTHORIZED, "authentication_required");
        assert!(
            response.headers[header::WWW_AUTHENTICATE]
                .to_str()
                .expect("bearer challenge")
                .starts_with("Bearer")
        );
    }
    for project in ["Hidden", "Missing"] {
        for (method, path) in [(Method::GET, PACKAGE), (Method::POST, FLAVORED_REPOSITORY)] {
            let uri = path.replace("Core", project);
            api.call(method, &uri, Some(BOB), "")
                .await
                .assert_error(StatusCode::NOT_FOUND, "unknown_project");
        }
    }
    for (method, path) in [
        (
            Method::GET,
            "/build/Core/standard/x86_64/missing:debug/_buildinfo",
        ),
        (
            Method::POST,
            "/build/Core/standard/x86_64/missing/_buildinfo",
        ),
        (Method::GET, REPOSITORY),
        (Method::GET, FLAVORED_REPOSITORY),
    ] {
        api.call(method, path, Some(BOB), "")
            .await
            .assert_error(StatusCode::NOT_FOUND, "unknown_package");
    }
    api.call(
        Method::POST,
        "/build/Core/standard/x86_64/_repository:bad:flavor/_buildinfo",
        Some(BOB),
        "",
    )
    .await
    .assert_backend_error(
        StatusCode::BAD_REQUEST,
        "packid '_repository:bad:flavor' is illegal",
    );
    for (method, path, param) in [
        (Method::GET, PACKAGE, "unexpected"),
        (Method::POST, REPOSITORY, "internal"),
        (Method::POST, PACKAGE, "unexpected"),
    ] {
        api.call(method, &format!("{path}?{param}=1"), Some(BOB), "")
            .await
            .assert_error_summary(
                StatusCode::BAD_REQUEST,
                "400",
                &format!("unknown parameter '{param}'"),
            );
    }
    for (path, summary) in [
        (
            "/build/Core/missing/x86_64/app/_buildinfo",
            "project 'Core' has no repository 'missing'",
        ),
        (
            "/build/Core/standard/aarch64/app/_buildinfo",
            "repository 'Core/standard' has no architecture 'aarch64'",
        ),
    ] {
        api.call(Method::GET, path, Some(BOB), "")
            .await
            .assert_backend_error(StatusCode::NOT_FOUND, summary);
    }
    scheduler.assert_no_call();

    for path in [PACKAGE, ENCODED_GET] {
        let uri = path.replace("Core", "Restricted");
        api.call(Method::GET, &uri, Some(BOB), "")
            .await
            .assert_backend_wire_xml(StatusCode::OK);
        let call = scheduler.next_call();
        assert_eq!(call.prpa.project().as_str(), "Restricted");
        assert_eq!(call.subject, package_subject());
    }
    scheduler.assert_no_call();
    api.close().await;
}

#[tokio::test]
async fn maps_scheduler_failures_and_a_missing_architecture_endpoint() {
    const PRIVATE_DETAIL: &str = "private scheduler diagnostic";
    let (api, mut scheduler) = with_scheduler(|call| {
        Err(match call.add[0].as_str() {
            "invalid" => Status::invalid_argument("no such package"),
            "missing" => Status::not_found(PRIVATE_DETAIL),
            "unavailable" => Status::unavailable(PRIVATE_DETAIL),
            "deadline" => Status::deadline_exceeded(PRIVATE_DETAIL),
            "internal" => Status::internal(PRIVATE_DETAIL),
            other => panic!("unknown error scenario {other}"),
        })
    })
    .await;

    for (scenario, status, detail) in [
        ("invalid", StatusCode::BAD_REQUEST, "no such package"),
        ("missing", StatusCode::NOT_FOUND, "Not found"),
        (
            "unavailable",
            StatusCode::SERVICE_UNAVAILABLE,
            "build_service_unavailable",
        ),
        (
            "deadline",
            StatusCode::SERVICE_UNAVAILABLE,
            "build_service_unavailable",
        ),
        (
            "internal",
            StatusCode::INTERNAL_SERVER_ERROR,
            "uncaught_exception",
        ),
    ] {
        let response = api
            .call(
                Method::GET,
                &format!("{PACKAGE}?add={scenario}"),
                Some(BOB),
                "",
            )
            .await;
        if matches!(status, StatusCode::BAD_REQUEST | StatusCode::NOT_FOUND) {
            response.assert_backend_error(status, detail);
        } else {
            response.assert_error(status, detail);
        }
        assert!(!response.text().contains(PRIVATE_DETAIL), "{scenario}");
        scheduler.next_call();
    }

    api.call(
        Method::GET,
        "/build/Core/ports/aarch64/app/_buildinfo",
        Some(BOB),
        "",
    )
    .await
    .assert_error(StatusCode::SERVICE_UNAVAILABLE, "build_service_unavailable");
    scheduler.assert_no_call();
    api.close().await;
}

#[tokio::test]
async fn unconfigured_buildinfo_returns_service_unavailable() {
    let api = fixture(None).await;
    api.call(Method::GET, PACKAGE, Some(BOB), "")
        .await
        .assert_error(StatusCode::SERVICE_UNAVAILABLE, "build_service_unavailable");
    api.close().await;
}

#[tokio::test]
async fn rejects_oversize_uploads_with_a_content_length_or_chunked_body_before_the_rpc() {
    const CHUNK_BYTES: usize = 1024 * 1024;
    const OVERSIZE: usize = MAX_BUILDINFO_UPLOAD_BYTES + 1;
    let (api, mut scheduler) = with_scheduler(|_| Ok(BuildInfo::default())).await;
    api.send(
        post(REPOSITORY)
            .header(header::CONTENT_LENGTH, OVERSIZE)
            .body(Body::from(vec![b'x'; OVERSIZE]))
            .expect("oversize upload with Content-Length"),
    )
    .await
    .assert_error(StatusCode::PAYLOAD_TOO_LARGE, "request_too_large");
    scheduler.assert_no_call();

    let chunk = Bytes::from(vec![b'x'; CHUNK_BYTES]);
    let chunks = std::iter::repeat_n(chunk, MAX_BUILDINFO_UPLOAD_BYTES / CHUNK_BYTES)
        .chain(std::iter::once(Bytes::from_static(b"x")))
        .map(Ok::<_, Infallible>);
    api.send(
        post(REPOSITORY)
            .header(header::TRANSFER_ENCODING, "chunked")
            .body(Body::from_stream(stream::iter(chunks)))
            .expect("oversize chunked upload"),
    )
    .await
    .assert_error(StatusCode::PAYLOAD_TOO_LARGE, "request_too_large");
    scheduler.assert_no_call();
    api.close().await;
}

#[tokio::test]
async fn saturated_buildinfo_rejects_before_reading_upload_and_recovers_after_release() {
    const SLOTS: u32 = 16;
    const WAIT: Duration = Duration::from_secs(5);
    let reads = Arc::new(HangingBuildInfo::new());
    let api = Arc::new(fixture(Some(reads.clone())).await);
    let mut active = JoinSet::new();
    for _ in 0..SLOTS {
        let api = api.clone();
        active.spawn(async move { api.call(Method::GET, PACKAGE, Some(BOB), "").await });
    }
    timeout(WAIT, reads.wait_for_calls(SLOTS))
        .await
        .expect("all 16 buildinfo requests reached the scheduler");
    let unread = stream::poll_fn(|_| -> std::task::Poll<Option<Result<Bytes, Infallible>>> {
        panic!("an overloaded buildinfo request must not read its upload")
    });
    let excess = post(REPOSITORY)
        .body(Body::from_stream(unread))
        .expect("upload beyond available slots");
    timeout(WAIT, api.send(excess))
        .await
        .expect("request beyond available slots responds without waiting")
        .assert_error(StatusCode::SERVICE_UNAVAILABLE, "buildinfo_busy");

    reads.release();
    timeout(WAIT, async {
        while let Some(request) = active.join_next().await {
            request
                .expect("admitted request task")
                .assert_backend_wire_xml(StatusCode::OK);
        }
        api.call(Method::POST, REPOSITORY, Some(BOB), "Name: local\n")
            .await
            .assert_backend_wire_xml(StatusCode::OK);
    })
    .await
    .expect("released requests finish and new uploads are admitted");
    Arc::into_inner(api)
        .expect("all requests were joined")
        .close()
        .await;
}
