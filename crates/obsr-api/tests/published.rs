#[path = "support/build_reads.rs"]
pub mod build_reads;
#[path = "support/published.rs"]
mod published;
#[path = "support/source.rs"]
pub mod support;

use std::sync::Arc;

use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use build_reads::TestFile;
use obsr_model::xml::{self, ApiStatus, Directory, directory::DirectoryItem, status::StatusItem};
use published::FakePublished;
use support::{ADMIN, BOB, SourceApi, TestResponse};

const REPO: &str = "/published/Core/standard";
const REPODATA: &str = "/published/Core/standard/repodata";
const XML: &str = "/published/Core/standard/repodata/repomd.xml";

async fn fixture() -> SourceApi {
    let mut fake = FakePublished::default();
    fake.add_file(
        "Core/standard".parse().expect("published repository"),
        &["repodata", "repomd.xml"],
        b"<repo/>",
    );
    fake.add_file(
        "Core/standard".parse().expect("published repository"),
        &["x86_64", "app.rpm"],
        b"package",
    );
    let api = SourceApi::configured(None, |api, _| api.with_published(Arc::new(fake))).await;
    for (path, meta) in [
        (
            "/source/Core/_meta",
            r#"<project><repository name="standard"><arch>x86_64</arch></repository></project>"#,
        ),
        (
            "/source/Hidden/_meta",
            "<project><access><disable/></access></project>",
        ),
        (
            "/source/Restricted/_meta",
            "<project><binarydownload><disable/></binarydownload></project>",
        ),
    ] {
        api.call(Method::PUT, path, Some(ADMIN), meta)
            .await
            .assert_ok();
    }
    api
}

fn names(response: &TestResponse) -> Vec<String> {
    response.assert_api_xml(StatusCode::OK, "directory.xsd");
    let directory: Directory = xml::from_str(response.text()).expect("directory XML");
    directory
        .items
        .into_iter()
        .map(|item| match item {
            DirectoryItem::Entry(entry) => entry.name.expect("entry name"),
            other => panic!("unexpected directory item: {other:?}"),
        })
        .collect()
}

fn assert_summary(response: &TestResponse, expected: &str) {
    let status: ApiStatus = xml::from_str(response.text()).expect("status XML");
    assert!(matches!(
        status.items.as_slice(),
        [StatusItem::Summary(summary)] if summary == expected
    ));
}

#[tokio::test]
async fn browses_publications_and_downloads_conditional_ranges() {
    let api = fixture().await;
    for (path, expected) in [
        ("/published", &["Core", "Restricted"][..]),
        ("/published/Core", &["standard"][..]),
        (REPO, &["repodata", "x86_64"][..]),
        (REPODATA, &["repomd.xml"][..]),
    ] {
        let response = api.call(Method::GET, path, Some(BOB), "").await;
        assert_eq!(names(&response), expected, "{path}");
    }

    let full = api.call(Method::GET, XML, Some(BOB), "").await;
    full.assert_status(StatusCode::OK);
    assert_eq!(full.body.as_ref(), b"<repo/>");
    assert_eq!(full.headers[header::CONTENT_TYPE], "text/xml");
    let etag = &full.headers[header::ETAG];
    assert_eq!(etag, TestFile::ETAG);

    let request = || {
        Request::get(XML)
            .header(header::AUTHORIZATION, format!("Bearer {BOB}"))
            .header(header::RANGE, "bytes=-2")
    };
    let partial = api
        .send(request().body(Body::empty()).expect("ranged request"))
        .await;
    partial.assert_status(StatusCode::PARTIAL_CONTENT);
    assert_eq!(partial.headers[header::CONTENT_RANGE], "bytes 5-6/7");
    assert_eq!(partial.headers[header::CONTENT_LENGTH], "2");
    assert_eq!(partial.body.as_ref(), b"/>");

    let conditional = request()
        .header(header::IF_NONE_MATCH, r#""different""#)
        .header(
            header::IF_NONE_MATCH,
            format!("W/{}", etag.to_str().expect("quoted ETag")),
        )
        .body(Body::empty())
        .expect("conditional request");
    let unchanged = api.send(conditional).await;
    unchanged.assert_status(StatusCode::NOT_MODIFIED);
    assert_eq!(&unchanged.headers[header::ETAG], etag);
    assert!(!unchanged.headers.contains_key(header::CONTENT_RANGE));
    assert!(unchanged.body.is_empty());

    let rpm = api
        .call(
            Method::GET,
            &format!("{REPO}/x86_64/app.rpm"),
            Some(BOB),
            "",
        )
        .await;
    rpm.assert_status(StatusCode::OK);
    assert_eq!(rpm.headers[header::CONTENT_TYPE], "application/x-rpm");
    api.close().await;
}

#[tokio::test]
async fn published_endpoints_require_bearer_and_hide_inaccessible_resources() {
    let api = fixture().await;
    for path in ["/published", "/published/Core", REPO, REPODATA, XML] {
        let response = api.call(Method::GET, path, None, "").await;
        response.assert_api_xml(StatusCode::UNAUTHORIZED, "status.rng");
        assert!(
            response.headers[header::WWW_AUTHENTICATE]
                .to_str()
                .expect("challenge")
                .starts_with("Bearer")
        );
    }
    for path in [
        "/published/Hidden",
        "/published/Missing",
        "/published/Hidden/standard/file.rpm",
    ] {
        api.call(Method::GET, path, Some(BOB), "")
            .await
            .assert_error(StatusCode::NOT_FOUND, "not_found");
    }
    for path in [
        "/published/Restricted",
        "/published/Restricted/standard",
        "/published/Restricted/standard/file",
    ] {
        let response = api.call(Method::GET, path, Some(BOB), "").await;
        response.assert_error(StatusCode::FORBIDDEN, "download_binary_no_permission");
        assert_summary(
            &response,
            "No permission for binaries from project Restricted",
        );
    }
    // crates/obsr-compat-qa/recordings/upstream/p1/errors-backend: published-missing-file
    for path in [
        "/published/Core/standard/x86_64/missing.rpm",
        "/published/Core/missing",
        "/published/Core/standard/repodata/missing",
    ] {
        let response = api.call(Method::GET, path, Some(BOB), "").await;
        response.assert_backend_error(StatusCode::NOT_FOUND, "no such file");
    }
    for (path, code) in [
        ("/published/Core?view=ymp", "unsupported"),
        ("/published/Core/standard?view=ymp&view=fileinfo", "400"),
        (
            "/published/Core/standard/repodata/repomd.xml?view=fileinfo",
            "unsupported",
        ),
    ] {
        api.call(Method::GET, path, Some(BOB), "")
            .await
            .assert_error(StatusCode::BAD_REQUEST, code);
    }
    let unknown = api
        .call(Method::GET, "/published?other=1", Some(BOB), "")
        .await;
    unknown.assert_error(StatusCode::BAD_REQUEST, "400");
    assert_summary(&unknown, "unknown parameter 'other'");
    api.close().await;
}
