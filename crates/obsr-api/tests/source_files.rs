#[path = "support/source.rs"]
pub mod support;

use std::fmt::Write;

use axum::{
    body::{Body, Bytes},
    http::{Method, Request, StatusCode, header},
};
use futures_util::stream;
use md5::Md5;
use obsr_model::xml::{
    self, Directory, RevisionList,
    directory::{DirectoryEntry, DirectoryItem, DirectorySource, LinkInfo},
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use support::{ADMIN, ALICE, BOB, SourceApi, TestResponse, XML_BODY_LIMIT};

const PACKAGE: &str = "/source/home:alice/simple";
const FILE: &str = "/source/home:alice/simple/foo";
const HISTORY: &str = "/source/home:alice/simple/_history";
const LINK_REPOSITORY: &str = "/source/home:alice/simple/_link?rev=repository";
const METADATA: &str = "/source/home:alice/simple/_meta";
const UPLOAD: &str = "/source/home:alice/simple?rev=upload";
const NEGOTIATE: &str =
    "/source/home:alice/simple?cmd=commitfilelist&withvalidate=1&user=bob&comment=osc%20ci";
const COMMIT_FILELIST: &str =
    "/source/home:alice/simple?cmd=commitfilelist&user=bob&comment=osc%20ci";
const EMPTY_TREE: &str = "d41d8cd98f00b204e9800998ecf8427e";
const HIDDEN_LINK: &str = r#"<link project="Hidden" package="target"/>"#;

const GOLDEN: &str =
    include_str!("../../obsr-osc-core/tests/data/store/upstream/deletefile/_files");
const FILES: [(&str, &[u8]); 3] = [
    (
        "foo",
        include_bytes!("../../obsr-osc-core/tests/data/store/upstream/deletefile/foo"),
    ),
    (
        "merge",
        include_bytes!("../../obsr-osc-core/tests/data/store/upstream/deletefile/merge"),
    ),
    (
        "nochange",
        include_bytes!("../../obsr-osc-core/tests/data/store/upstream/deletefile/nochange"),
    ),
];

async fn fixture() -> SourceApi {
    let api = SourceApi::start().await;
    for (path, body) in [
        (
            "/source/home:alice/_meta",
            "<project><title>Sources</title><description/></project>",
        ),
        (METADATA, "<package><title>Fixture</title></package>"),
    ] {
        api.call(Method::PUT, path, Some(ALICE), body)
            .await
            .assert_ok();
    }
    api
}

fn parse_directory(response: &TestResponse) -> Directory {
    xml::from_str(response.text()).expect("OBS source directory")
}

fn directory(response: &TestResponse) -> Directory {
    response.assert_backend_xml(StatusCode::OK, "directory.xsd");
    parse_directory(response)
}

fn entries(directory: &Directory) -> impl Iterator<Item = &DirectoryEntry> {
    directory.items.iter().filter_map(|item| match item {
        DirectoryItem::Entry(entry) => Some(entry),
        _ => None,
    })
}

fn entry_names(directory: &Directory) -> Vec<&str> {
    entries(directory)
        .map(|entry| entry.name.as_deref().expect("file name"))
        .collect()
}

fn assert_digest(directory: &Directory, digest: &str) {
    let Some(DirectorySource::Digest(actual)) = &directory.srcmd5 else {
        panic!("expected srcmd5 digest: {:?}", directory.srcmd5);
    };
    assert_eq!(actual.as_str(), digest);
}

fn history(response: &TestResponse) -> RevisionList {
    response.assert_backend_xml(StatusCode::OK, "revisionlist.rng");
    xml::from_str(response.text()).expect("OBS source history")
}

#[derive(Deserialize)]
#[serde(rename = "revision")]
struct WriteRevision {
    #[serde(rename = "@rev")]
    rev: String,
    srcmd5: String,
}

fn revision(response: &TestResponse, rev: &str) -> WriteRevision {
    // The history RNG does not accept a standalone revision document.
    response.assert_backend_wire_xml(StatusCode::OK);
    assert!(
        response.text().starts_with("<revision "),
        "{}",
        response.text()
    );
    let parsed: WriteRevision = xml::from_str(response.text()).expect("OBS write revision");
    assert_eq!(parsed.rev, rev);
    parsed
}

fn missing(response: &TestResponse) -> Directory {
    // directory@error is emitted by OBS but absent from directory.xsd.
    response.assert_backend_wire_xml(StatusCode::OK);
    assert!(
        response.text().starts_with("<directory "),
        "{}",
        response.text()
    );
    let directory = parse_directory(response);
    assert_eq!(directory.error.as_deref(), Some("missing"));
    assert_eq!(entries(&directory).count(), directory.items.len());
    directory
}

fn sha256(contents: &[u8]) -> String {
    let mut hash = String::with_capacity(71);
    hash.push_str("sha256:");
    for byte in Sha256::digest(contents) {
        write!(hash, "{byte:02x}").expect("write digest");
    }
    hash
}

fn md5(contents: &[u8]) -> String {
    format!("{:032x}", u128::from_be_bytes(Md5::digest(contents).into()))
}

#[tokio::test]
async fn osc_checkout_add_commit_negotiates_missing_and_matches_upstream_srcmd5() {
    let api = fixture().await;
    let golden: Directory = xml::from_str(GOLDEN).expect("upstream osc _files");
    let Some(DirectorySource::Digest(expected)) = golden.srcmd5.as_ref() else {
        panic!("osc fixture has no srcmd5");
    };
    let projects = api
        .call(Method::GET, "/source/home:alice?deleted=0", Some(ALICE), "")
        .await;
    projects.assert_api_xml(StatusCode::OK, "directory.xsd");
    assert_eq!(entry_names(&parse_directory(&projects)), ["simple"]);
    api.call(Method::GET, METADATA, Some(ALICE), "")
        .await
        .assert_api_xml(StatusCode::OK, "package.rng");
    let checkout = api
        .call(
            Method::GET,
            "/source/home:alice/simple?rev=latest",
            Some(ALICE),
            "",
        )
        .await;
    let empty = directory(&checkout);
    assert_digest(&empty, EMPTY_TREE);
    assert!(empty.items.is_empty());
    assert!(
        checkout.text().trim_end().ends_with(">\n</directory>"),
        "{}",
        checkout.text()
    );
    let services = api
        .call(
            Method::POST,
            "/source/home:alice/simple?cmd=getprojectservices",
            Some(ALICE),
            "",
        )
        .await;
    services.assert_backend_wire_xml(StatusCode::OK);
    assert_eq!(services.text().trim_end(), "<services/>");

    // osc sends the complete desired tree, initially without the SHA256 hashes.
    // Derive it from the unmodified upstream fixture, not the service's output.
    let mut filelist = Directory {
        items: entries(&golden)
            .map(|entry| {
                DirectoryItem::Entry(DirectoryEntry {
                    name: entry.name.clone(),
                    md5: entry.md5.clone(),
                    ..DirectoryEntry::default()
                })
            })
            .collect(),
        ..Directory::default()
    };
    let unvalidated = Bytes::from(xml::to_string(&filelist).expect("osc filelist request"));
    let first = api
        .call(Method::POST, NEGOTIATE, Some(ALICE), unvalidated.clone())
        .await;
    let needed = missing(&first);
    assert_eq!(entry_names(&needed), ["foo", "merge", "nochange"]);
    for (asked, wanted) in entries(&needed).zip(entries(&filelist)) {
        assert_eq!(asked.md5, wanted.md5, "server requested a different blob");
        assert_eq!(asked.hash.as_deref(), Some("new"));
    }
    let before = api.call(Method::GET, HISTORY, Some(ALICE), "").await;
    assert!(
        history(&before).revisions.is_empty(),
        "negotiation must not commit an incomplete tree"
    );
    assert_eq!(before.text().trim_end(), "<revisionlist>\n</revisionlist>");

    for (item, (name, contents)) in filelist.items.iter_mut().zip(FILES) {
        let DirectoryItem::Entry(entry) = item else {
            panic!("filelist contains a non-entry")
        };
        assert_eq!(entry.name.as_deref(), Some(name));
        entry.hash = Some(sha256(contents));
    }
    let validated = Bytes::from(xml::to_string(&filelist).expect("osc filelist with hashes"));
    let mut response = api
        .call(
            Method::POST,
            COMMIT_FILELIST,
            Some(ALICE),
            validated.clone(),
        )
        .await;
    // Keep some blobs outstanding on the first two retries to exercise all
    // three rounds supported by osc and ensure each reply names only missing files.
    for (index, (name, contents)) in FILES.into_iter().enumerate() {
        let needed = missing(&response);
        assert_eq!(
            entry_names(&needed),
            FILES[index..]
                .iter()
                .map(|(name, _)| *name)
                .collect::<Vec<_>>()
        );
        let upload = api
            .call(
                Method::PUT,
                &format!("{PACKAGE}/{name}?rev=repository"),
                Some(ALICE),
                contents,
            )
            .await;
        assert_eq!(revision(&upload, "repository").srcmd5, EMPTY_TREE);
        if index == 0 {
            let request = api
                .call(Method::POST, NEGOTIATE, Some(ALICE), unvalidated.clone())
                .await;
            let needed = missing(&request);
            assert_eq!(
                entries(&needed)
                    .map(|entry| entry.hash.as_deref())
                    .collect::<Vec<_>>(),
                [Some("missing"), Some("new"), Some("new")]
            );
        }
        let still_empty = api
            .call(
                Method::GET,
                "/source/home:alice/simple?rev=latest",
                Some(ALICE),
                "",
            )
            .await;
        assert_digest(&directory(&still_empty), EMPTY_TREE);
        response = api
            .call(
                Method::POST,
                COMMIT_FILELIST,
                Some(ALICE),
                validated.clone(),
            )
            .await;
    }
    let committed = directory(&response);
    assert_digest(&committed, expected.as_str());
    let listed = api
        .call(
            Method::GET,
            "/source/home:alice/simple?rev=latest",
            Some(BOB),
            "",
        )
        .await;
    let listed = directory(&listed);
    assert_digest(&listed, expected.as_str());
    assert_eq!(entry_names(&listed), ["foo", "merge", "nochange"]);
    for (entry, (name, contents)) in entries(&listed).zip(FILES) {
        let expected_md5 = entry.md5.as_ref().expect("file checksum");
        let url = format!("{PACKAGE}/{name}?rev={expected}");
        let download = api.call(Method::GET, &url, Some(BOB), "").await;
        download.assert_status(StatusCode::OK);
        assert_eq!(download.body.as_ref(), contents, "{name}");
        assert_eq!(
            download.headers[header::CONTENT_LENGTH]
                .to_str()
                .expect("size"),
            contents.len().to_string()
        );
        assert_eq!(
            download.headers[header::ETAG].to_str().expect("ETag"),
            format!("\"{expected_md5}\"")
        );
    }
    let log = api.call(Method::GET, HISTORY, Some(ALICE), "").await;
    let history = history(&log).revisions;
    let [commit] = history.as_slice() else {
        panic!("unexpected source history: {history:?}")
    };
    assert_eq!(commit.srcmd5.as_str(), expected.as_str());
    assert_eq!(commit.user.as_str(), "alice");
    assert_eq!(commit.comment.as_deref(), Some("osc ci"));
    api.close().await;
}

#[tokio::test]
async fn streamed_upload_staging_and_ranges_preserve_files_and_revisions() {
    let api = fixture().await;
    // The payload exceeds the instance's XML limit and is sent as multiple frames.
    let chunk_len = XML_BODY_LIMIT / 2 + 1;
    let chunks = [
        Ok::<_, std::io::Error>(Bytes::from(vec![b'a'; chunk_len])),
        Ok(Bytes::from(vec![b'z'; chunk_len])),
    ];
    let put = api
        .call(
            Method::PUT,
            FILE,
            Some(ALICE),
            Body::from_stream(stream::iter(chunks)),
        )
        .await;
    let head = revision(&put, "1");
    assert!(put.text().contains("<comment></comment>"), "{}", put.text());
    assert!(put.text().contains("<requestid/>"), "{}", put.text());
    let initial = api.call(Method::GET, FILE, Some(ALICE), "").await;
    initial.assert_status(StatusCode::OK);
    let content_len = chunk_len * 2;
    assert_eq!(initial.body.len(), content_len);
    assert!(initial.body[..chunk_len].iter().all(|byte| *byte == b'a'));
    assert!(initial.body[chunk_len..].iter().all(|byte| *byte == b'z'));

    let overlap = format!("bytes={}-{}", chunk_len - 2, chunk_len + 1);
    let partial = ranged(&api, &overlap).await;
    partial.assert_status(StatusCode::PARTIAL_CONTENT);
    assert_eq!(partial.body.as_ref(), b"aazz");
    assert_eq!(partial.headers[header::CONTENT_LENGTH], "4");
    assert_eq!(partial.headers[header::ETAG], initial.headers[header::ETAG]);
    assert_eq!(
        partial.headers[header::CONTENT_RANGE]
            .to_str()
            .expect("content range"),
        format!("bytes {}-{}/{content_len}", chunk_len - 2, chunk_len + 1)
    );
    assert_eq!(partial.headers[header::ACCEPT_RANGES], "bytes");

    let suffix = ranged(&api, "bytes=-3").await;
    suffix.assert_status(StatusCode::PARTIAL_CONTENT);
    assert_eq!(suffix.body.as_ref(), b"zzz");
    let past_end = ranged(&api, &format!("bytes={content_len}-")).await;
    past_end.assert_error(StatusCode::RANGE_NOT_SATISFIABLE, "range_not_satisfiable");
    assert_eq!(
        past_end.headers[header::CONTENT_RANGE]
            .to_str()
            .expect("unsatisfied size"),
        format!("bytes */{content_len}")
    );
    let unknown_range = ranged(&api, "bytes=none").await;
    unknown_range.assert_status(StatusCode::OK);
    assert_eq!(unknown_range.body, initial.body);

    let staged = api
        .call(
            Method::PUT,
            "/source/home:alice/simple/foo?rev=upload",
            Some(ALICE),
            "discard me",
        )
        .await;
    let staged = revision(&staged, "upload");
    assert_ne!(staged.srcmd5, head.srcmd5);
    let latest = api
        .call(
            Method::GET,
            "/source/home:alice/simple/foo?rev=latest",
            Some(ALICE),
            "",
        )
        .await;
    latest.assert_status(StatusCode::OK);
    assert_eq!(latest.body, initial.body);
    let upload = api
        .call(
            Method::GET,
            "/source/home:alice/simple/foo?rev=upload",
            Some(ALICE),
            "",
        )
        .await;
    upload.assert_status(StatusCode::OK);
    assert_eq!(upload.text(), "discard me");
    api.call(
        Method::POST,
        "/source/home:alice/simple?cmd=deleteuploadrev",
        Some(ALICE),
        "",
    )
    .await
    .assert_backend_ok();
    let after_discard = api.call(Method::GET, FILE, Some(ALICE), "").await;
    after_discard.assert_status(StatusCode::OK);
    assert_eq!(after_discard.body, initial.body);

    let staged = api
        .call(
            Method::PUT,
            "/source/home:alice/simple/foo?rev=upload",
            Some(ALICE),
            "publish me",
        )
        .await;
    let staged = revision(&staged, "upload");
    let published = api
        .call(
            Method::POST,
            "/source/home:alice/simple?cmd=commit&comment=staged&user=bob",
            Some(ALICE),
            "",
        )
        .await;
    assert_eq!(revision(&published, "2").srcmd5, staged.srcmd5);
    assert!(
        published.text().contains("<comment>staged</comment>"),
        "{}",
        published.text()
    );
    assert!(
        published.text().contains("<requestid/>"),
        "{}",
        published.text()
    );
    let latest = api
        .call(
            Method::GET,
            "/source/home:alice/simple/foo?rev=latest",
            Some(ALICE),
            "",
        )
        .await;
    latest.assert_status(StatusCode::OK);
    assert_eq!(latest.text(), "publish me");
    let tail = api
        .call(
            Method::GET,
            "/source/home:alice/simple/_history?limit=1",
            Some(BOB),
            "",
        )
        .await;
    let revisions = history(&tail).revisions;
    let [last] = revisions.as_slice() else {
        panic!("unexpected source history: {revisions:?}")
    };
    assert_eq!(last.rev.get(), 2);
    assert_eq!(last.user.as_str(), "alice");
    assert_eq!(last.comment.as_deref(), Some("staged"));

    api.call(Method::DELETE, FILE, Some(ALICE), "")
        .await
        .assert_ok();
    api.call(Method::GET, FILE, Some(BOB), "")
        .await
        .assert_backend_error(StatusCode::NOT_FOUND, "foo: no such file");
    let empty = api
        .call(
            Method::GET,
            "/source/home:alice/simple?rev=latest",
            Some(ALICE),
            "",
        )
        .await;
    assert_digest(&directory(&empty), EMPTY_TREE);
    let original = api
        .call(
            Method::GET,
            "/source/home:alice/simple/foo?rev=1",
            Some(BOB),
            "",
        )
        .await;
    original.assert_status(StatusCode::OK);
    assert_eq!(original.body, initial.body);
    api.close().await;
}

async fn ranged(api: &SourceApi, range: &str) -> TestResponse {
    api.send(
        Request::get(FILE)
            .header(header::AUTHORIZATION, format!("Bearer {ALICE}"))
            .header(header::RANGE, range)
            .body(Body::empty())
            .expect("authenticated range request"),
    )
    .await
}

#[tokio::test]
async fn file_writes_validate_permissions_options_and_xml_without_creating_revisions() {
    let api = fixture().await;
    api.call(Method::DELETE, FILE, Some(BOB), "")
        .await
        .assert_error_summary(
            StatusCode::FORBIDDEN,
            "delete_file_no_permission",
            "Insufficient permissions to delete file",
        );
    for (method, uri, body, code) in [
        (Method::PUT, FILE, "hello", "put_file_no_permission"),
        (
            Method::POST,
            COMMIT_FILELIST,
            "<directory/>",
            "update_package_not_authorized",
        ),
        (
            Method::POST,
            "/source/home:alice/simple?cmd=commit",
            "",
            "update_package_not_authorized",
        ),
        (
            Method::POST,
            "/source/home:alice/simple?cmd=deleteuploadrev",
            "",
            "update_package_not_authorized",
        ),
    ] {
        api.call(method, uri, Some(BOB), body)
            .await
            .assert_error(StatusCode::FORBIDDEN, code);
    }
    api.call(Method::GET, FILE, Some(ALICE), "")
        .await
        .assert_backend_error(StatusCode::NOT_FOUND, "foo: no such file");
    // recordings/upstream/p1/errors-backend/001-delete-missing-file.body.xml
    api.call(Method::DELETE, FILE, Some(ALICE), "")
        .await
        .assert_error_summary(
            StatusCode::NOT_FOUND,
            "not_found",
            "file 'foo' does not exist",
        );
    for (method, uri, code) in [
        (
            Method::PUT,
            "/source/home:alice/missing/foo",
            "unknown_package",
        ),
        (
            Method::GET,
            "/source/home:alice/missing/_history",
            "unknown_package",
        ),
        (
            Method::POST,
            "/source/home:alice/missing?cmd=commit",
            "unknown_package",
        ),
    ] {
        api.call(method, uri, Some(ALICE), "")
            .await
            .assert_error(StatusCode::NOT_FOUND, code);
    }
    for (method, uri, body, code) in [
        (
            Method::PUT,
            "/source/home:alice/simple/.hidden",
            "",
            "invalid_file_name_error",
        ),
        (
            Method::PUT,
            "/source/home:alice/simple/_attribute",
            "",
            "unsupported",
        ),
        (
            Method::PUT,
            "/source/home:alice/simple/foo?rev=1",
            "old revision",
            "invalid_parameter",
        ),
        (
            Method::PUT,
            "/source/home:alice/simple/_link",
            "<link>",
            "validation_failed",
        ),
        (
            Method::PUT,
            "/source/home:alice/simple/_aggregate",
            "<aggregatelist>",
            "validation_failed",
        ),
        (
            Method::POST,
            COMMIT_FILELIST,
            "<directory><entry name=\"foo\"/></directory>",
            "validation_failed",
        ),
        (
            Method::GET,
            "/source/home:alice/simple?expand=yes",
            "",
            "invalid_parameter",
        ),
        (
            Method::POST,
            "/source/home:alice/simple?cmd=commitfilelist&withvalidate=2",
            "<directory/>",
            "invalid_parameter",
        ),
        (
            Method::GET,
            "/source/home:alice/simple/foo?time=2",
            "",
            "unsupported",
        ),
        (
            Method::GET,
            "/source/home:alice/simple/foo?lastworking=1",
            "",
            "unsupported",
        ),
        (
            Method::GET,
            "/source/home:alice/simple/foo?emptylink=1",
            "",
            "unsupported",
        ),
        (
            Method::PUT,
            "/source/home:alice/simple/foo?repairlink=1",
            "content",
            "unsupported",
        ),
        (
            Method::POST,
            "/source/home:alice/simple?cmd=commitfilelist&keeplink=1",
            "<directory/>",
            "unsupported",
        ),
    ] {
        api.call(method, uri, Some(ALICE), body)
            .await
            .assert_error(StatusCode::BAD_REQUEST, code);
    }
    let untouched = api.call(Method::GET, HISTORY, Some(ALICE), "").await;
    assert!(history(&untouched).revisions.is_empty());
    api.close().await;
}

async fn assert_source_bytes(api: &SourceApi, path: &str, contents: &[u8]) {
    let stored = api.call(Method::GET, path, Some(BOB), "").await;
    stored.assert_status(StatusCode::OK);
    assert_eq!(stored.body.as_ref(), contents, "{path}");
}

#[tokio::test]
async fn constraints_are_committed_and_read_as_ordinary_source_bytes() {
    const CONSTRAINTS: &str = "/source/home:alice/simple/_constraints";
    const VALID: &[u8] = b"<constraints><hostlabel exclude=\"false\">fast</hostlabel>\
        <hardware><jobs>4</jobs></hardware></constraints>";
    const INVALID: &[u8] = b"<constraints></broken>";

    let api = fixture().await;
    let file_md5 = md5(INVALID);
    let ordinary = api.call(Method::PUT, FILE, Some(ALICE), INVALID).await;
    assert_eq!(
        revision(&ordinary, "1").srcmd5,
        md5(format!("{file_md5}  foo\n").as_bytes())
    );
    assert_source_bytes(&api, FILE, INVALID).await;

    let upload = api
        .call(
            Method::PUT,
            &format!("{CONSTRAINTS}?rev=repository"),
            Some(ALICE),
            INVALID,
        )
        .await;
    assert_eq!(revision(&upload, "repository").srcmd5, EMPTY_TREE);
    let committed = api
        .call(
            Method::POST,
            COMMIT_FILELIST,
            Some(ALICE),
            format!(r#"<directory><entry name="_constraints" md5="{file_md5}"/></directory>"#),
        )
        .await;
    let committed = directory(&committed);
    assert_eq!(entry_names(&committed), ["_constraints"]);
    assert_digest(
        &committed,
        &md5(format!("{file_md5}  _constraints\n").as_bytes()),
    );
    assert_source_bytes(&api, CONSTRAINTS, INVALID).await;

    // Trailing XML whitespace crosses the XML cap without making the XML invalid.
    let mut oversized = vec![b' '; XML_BODY_LIMIT + 1];
    oversized[..VALID.len()].copy_from_slice(VALID);
    for (rev, contents) in [
        ("3", Bytes::from_static(VALID)),
        ("4", Bytes::new()),
        ("5", Bytes::from_static(b"\xff\xfe\0")),
        ("6", Bytes::from(oversized)),
    ] {
        let file_md5 = md5(&contents);
        let put = api
            .call(Method::PUT, CONSTRAINTS, Some(ALICE), contents.clone())
            .await;
        assert_eq!(
            revision(&put, rev).srcmd5,
            md5(format!("{file_md5}  _constraints\n").as_bytes()),
            "revision {rev}"
        );
        assert_source_bytes(&api, CONSTRAINTS, &contents).await;
    }
    api.close().await;
}

#[tokio::test]
async fn missing_source_and_metadata_revisions_use_backend_errors() {
    let api = fixture().await;
    // recordings/upstream/p1/errors-backend/002-filelist-unknown-revision.body.xml
    api.call(Method::GET, &format!("{PACKAGE}?rev=999"), Some(ALICE), "")
        .await
        .assert_backend_error(StatusCode::NOT_FOUND, "no such revision");
    // recordings/upstream/p1/errors-backend/003-meta-unknown-revision.body.xml
    api.call(Method::GET, &format!("{METADATA}?rev=999"), Some(ALICE), "")
        .await
        .assert_backend_error(StatusCode::NOT_FOUND, "revision '999' does not exist");
    api.close().await;
}

fn link_info(directory: &Directory) -> &LinkInfo {
    let Some(DirectoryItem::LinkInfo(info)) = directory.items.last() else {
        panic!("expected linkinfo after entries: {directory:?}");
    };
    info
}

#[tokio::test]
async fn expanded_link_can_be_downloaded_by_digest_but_not_through_source_protection() {
    let api = fixture().await;
    let link_meta = "/source/home:alice/linked/_meta";
    let link_file = "/source/home:alice/linked/_link";
    let link_package = "/source/home:alice/linked";
    let linked_source = "/source/home:alice/linked/foo?expand=1&rev=latest";
    api.call(Method::PUT, link_meta, Some(ALICE), "<package/>")
        .await
        .assert_ok();
    let put = api
        .call(Method::PUT, FILE, Some(ALICE), "base content")
        .await;
    let base = revision(&put, "1");
    let input = r#"<link package="simple"/>"#;
    let put = api.call(Method::PUT, link_file, Some(ALICE), input).await;
    let local = revision(&put, "1");
    let get = api.call(Method::GET, link_file, Some(BOB), "").await;
    get.assert_status(StatusCode::OK);
    support::xml::validate(&get.body, "link.rng");
    assert_eq!(get.text(), input);

    let unexpanded = api.call(Method::GET, link_package, Some(BOB), "").await;
    let unexpanded = directory(&unexpanded);
    assert_digest(&unexpanded, &local.srcmd5);
    assert_eq!(entry_names(&unexpanded), ["_link"]);
    let info = link_info(&unexpanded);
    assert_eq!(
        info.package.as_ref().map(|name| name.as_str()),
        Some("simple")
    );
    let xsrcmd5 = info.xsrcmd5.as_ref().expect("computed expansion");

    let expanded = api
        .call(
            Method::GET,
            "/source/home:alice/linked?expand=1&rev=latest",
            Some(BOB),
            "",
        )
        .await;
    let expanded = directory(&expanded);
    assert_digest(&expanded, xsrcmd5.as_str());
    assert_eq!(entry_names(&expanded), ["foo"]);
    assert_eq!(
        link_info(&expanded)
            .lsrcmd5
            .as_ref()
            .map(|digest| digest.as_str()),
        Some(local.srcmd5.as_str())
    );
    assert_eq!(
        link_info(&expanded).srcmd5,
        Some(DirectorySource::Digest(
            base.srcmd5.parse().expect("base digest")
        ))
    );

    let pinned = format!("/source/home:alice/linked/foo?rev={xsrcmd5}");
    let initial = api.call(Method::GET, &pinned, Some(BOB), "").await;
    initial.assert_status(StatusCode::OK);
    assert_eq!(initial.text(), "base content");
    let update = api
        .call(Method::PUT, FILE, Some(ALICE), "new target content")
        .await;
    revision(&update, "2");
    let latest = api.call(Method::GET, linked_source, Some(BOB), "").await;
    latest.assert_status(StatusCode::OK);
    assert_eq!(latest.text(), "new target content");
    let old = api.call(Method::GET, &pinned, Some(BOB), "").await;
    old.assert_status(StatusCode::OK);
    assert_eq!(old.body, initial.body);

    let before = api.call(Method::GET, METADATA, Some(ALICE), "").await;
    before.assert_api_xml(StatusCode::OK, "package.rng");
    let protect = "<package><sourceaccess><disable/></sourceaccess></package>";
    // recordings/upstream/p1/errors-protection/001-raise-source-protection.body.xml
    api.call(Method::PUT, METADATA, Some(ALICE), protect)
        .await
        .assert_error_summary(
            StatusCode::FORBIDDEN,
            "change_package_protection_level",
            "admin rights are required to raise the protection level of a package",
        );
    // recordings/upstream/p1/errors-protection/002-meta-unchanged.body.xml
    let after = api.call(Method::GET, METADATA, Some(ALICE), "").await;
    after.assert_status(StatusCode::OK);
    assert_eq!(
        after.body, before.body,
        "denied PUT changed package metadata"
    );
    api.call(Method::PUT, METADATA, Some(ADMIN), protect)
        .await
        .assert_ok();
    for path in [PACKAGE, HISTORY, FILE, linked_source, &pinned] {
        api.call(Method::GET, path, Some(BOB), "")
            .await
            .assert_error(StatusCode::FORBIDDEN, "source_access_no_permission");
    }
    api.call(Method::GET, METADATA, Some(BOB), "")
        .await
        .assert_api_xml(StatusCode::OK, "package.rng");
    api.call(
        Method::POST,
        "/source/home:alice/simple?cmd=getprojectservices",
        Some(BOB),
        "",
    )
    .await
    .assert_error(StatusCode::FORBIDDEN, "source_access_no_permission");
    let allowed = api.call(Method::GET, linked_source, Some(ALICE), "").await;
    allowed.assert_status(StatusCode::OK);
    assert_eq!(allowed.text(), "new target content");
    api.close().await;
}

#[tokio::test]
async fn deleted_link_target_keeps_the_local_directory() {
    let api = fixture().await;
    let target = "/source/home:alice/target";
    api.call(
        Method::PUT,
        "/source/home:alice/target/_meta",
        Some(ALICE),
        "<package/>",
    )
    .await
    .assert_ok();
    let put = api
        .call(
            Method::PUT,
            "/source/home:alice/target/upstream",
            Some(ALICE),
            "upstream content",
        )
        .await;
    revision(&put, "1");
    let put = api
        .call(
            Method::PUT,
            "/source/home:alice/simple/_link",
            Some(ALICE),
            r#"<link package="target"/>"#,
        )
        .await;
    revision(&put, "1");
    let put = api
        .call(Method::PUT, FILE, Some(ALICE), "local content")
        .await;
    let local = revision(&put, "2");

    api.call(Method::DELETE, target, Some(ALICE), "")
        .await
        .assert_ok();

    let listed = api.call(Method::GET, PACKAGE, Some(BOB), "").await;
    let listed = directory(&listed);
    assert_digest(&listed, &local.srcmd5);
    assert_eq!(entry_names(&listed), ["_link", "foo"]);
    let info = link_info(&listed);
    assert_eq!(
        info.project.as_ref().map(|name| name.as_str()),
        Some("home:alice")
    );
    assert_eq!(
        info.package.as_ref().map(|name| name.as_str()),
        Some("target")
    );
    assert_eq!(
        info.error.as_deref(),
        Some("home:alice/target: package 'target' does not exist")
    );
    assert!(info.srcmd5.is_none(), "{info:?}");
    assert!(info.xsrcmd5.is_none(), "{info:?}");
    assert!(info.lsrcmd5.is_none(), "{info:?}");

    api.call(
        Method::GET,
        "/source/home:alice/simple?expand=1",
        Some(BOB),
        "",
    )
    .await
    .assert_error(StatusCode::BAD_REQUEST, "broken_link");

    let pinned = format!("{FILE}?rev={}", local.srcmd5);
    let downloaded = api.call(Method::GET, &pinned, Some(BOB), "").await;
    downloaded.assert_status(StatusCode::OK);
    assert_eq!(downloaded.text(), "local content");
    api.close().await;
}

async fn create_hidden_target(api: &SourceApi) {
    for (path, body) in [
        (
            "/source/Hidden/_meta",
            "<project><access><disable/></access></project>",
        ),
        ("/source/Hidden/target/_meta", "<package/>"),
    ] {
        api.call(Method::PUT, path, Some(ADMIN), body)
            .await
            .assert_ok();
    }
}

#[tokio::test]
async fn hidden_link_targets_are_indistinguishable_from_missing_projects() {
    let api = fixture().await;
    create_hidden_target(&api).await;
    let project = "/source/Hidden";
    let target = "/source/Hidden/target";
    let put = api
        .call(
            Method::PUT,
            "/source/Hidden/target/private",
            Some(ADMIN),
            "private content",
        )
        .await;
    revision(&put, "1");

    let tolerant = "/source/home:alice/tolerant";
    api.call(
        Method::PUT,
        "/source/home:alice/tolerant/_meta",
        Some(ADMIN),
        "<package/>",
    )
    .await
    .assert_ok();
    for (path, body) in [
        ("/source/home:alice/simple/_link", HIDDEN_LINK),
        (
            "/source/home:alice/tolerant/_link",
            r#"<link project="Hidden" package="target" missingok="true"/>"#,
        ),
    ] {
        let put = api.call(Method::PUT, path, Some(ADMIN), body).await;
        revision(&put, "1");
    }

    let expected = api.call(Method::GET, project, Some(BOB), "").await;
    expected.assert_error(StatusCode::NOT_FOUND, "unknown_project");
    for deleted in [None, Some(target), Some(project)] {
        if let Some(path) = deleted {
            api.call(Method::DELETE, path, Some(ADMIN), "")
                .await
                .assert_ok();
        }
        for path in [PACKAGE, tolerant] {
            let listed = api.call(Method::GET, path, Some(BOB), "").await;
            listed.assert_error(StatusCode::NOT_FOUND, "unknown_project");
            assert_eq!(listed.body, expected.body, "{path} after {deleted:?}");
            assert!(!listed.text().contains("srcmd5"), "{}", listed.text());
        }
        if deleted == Some(target) {
            let listed = api.call(Method::GET, PACKAGE, Some(ADMIN), "").await;
            let listed = directory(&listed);
            assert_eq!(
                link_info(&listed).error.as_deref(),
                Some("Hidden/target: package 'target' does not exist")
            );
        }
    }
    let missing = api.call(Method::GET, project, Some(BOB), "").await;
    missing.assert_error(StatusCode::NOT_FOUND, "unknown_project");
    assert_eq!(missing.body, expected.body);
    api.close().await;
}

#[tokio::test]
async fn missingok_link_to_absent_package_expands_empty() {
    let api = fixture().await;
    let put = api
        .call(
            Method::PUT,
            "/source/home:alice/simple/_link",
            Some(ALICE),
            r#"<link package="absent" missingok="true"/>"#,
        )
        .await;
    let local = revision(&put, "1");

    let expanded = api
        .call(
            Method::GET,
            "/source/home:alice/simple?expand=1",
            Some(BOB),
            "",
        )
        .await;
    // OBS emits linkinfo@missingok even though directory.xsd omits it.
    expanded.assert_backend_wire_xml(StatusCode::OK);
    let expanded = parse_directory(&expanded);
    assert!(entry_names(&expanded).is_empty());
    let info = link_info(&expanded);
    assert_eq!(info.missingok, Some(true));
    assert_eq!(info.error, None);
    assert_eq!(
        info.srcmd5,
        Some(DirectorySource::Digest(
            EMPTY_TREE.parse().expect("empty target digest")
        ))
    );
    assert_eq!(
        info.lsrcmd5.as_ref().map(|digest| digest.as_str()),
        Some(local.srcmd5.as_str())
    );
    api.close().await;
}

async fn assert_no_source_revisions(api: &SourceApi) {
    let log = api.call(Method::GET, HISTORY, Some(ALICE), "").await;
    assert!(
        history(&log).revisions.is_empty(),
        "request must not create a source revision"
    );
    let upload = api.call(Method::GET, UPLOAD, Some(ALICE), "").await;
    // Reading rev=upload falls back to the empty head when there is no stage.
    let upload = directory(&upload);
    assert_digest(&upload, EMPTY_TREE);
    assert!(upload.items.is_empty(), "request must not stage files");
}

async fn seed_hidden_link(api: &SourceApi) -> String {
    create_hidden_target(api).await;
    api.call(
        Method::PUT,
        "/source/Hidden/simple/_meta",
        Some(ADMIN),
        "<package/>",
    )
    .await
    .assert_ok();
    let seeded = api
        .call(
            Method::PUT,
            "/source/Hidden/simple/_link",
            Some(ADMIN),
            HIDDEN_LINK,
        )
        .await;
    revision(&seeded, "1");
    let listed = api
        .call(Method::GET, "/source/Hidden/simple", Some(ADMIN), "")
        .await;
    let listed = directory(&listed);
    assert_eq!(entry_names(&listed), ["_link"]);
    entries(&listed)
        .next()
        .and_then(|entry| entry.md5.as_ref())
        .expect("hidden package link checksum")
        .to_string()
}

#[tokio::test]
async fn commitfilelist_rejects_duplicate_entries_before_reading_links() {
    let api = fixture().await;
    let md5 = seed_hidden_link(&api).await;
    // Authorizing this blob first would return unknown_project instead.
    let entry = format!(r#"<entry name="_link" md5="{md5}"/>"#);
    let filelist = Bytes::from(format!("<directory>{entry}{entry}</directory>"));
    for options in ["", "&withvalidate=1", "&rev=upload"] {
        let response = api
            .call(
                Method::POST,
                &format!("{PACKAGE}?cmd=commitfilelist{options}"),
                Some(ALICE),
                filelist.clone(),
            )
            .await;
        response.assert_error(StatusCode::BAD_REQUEST, "duplicate_file");
        assert!(
            response
                .text()
                .contains("<summary>duplicate file: _link</summary>")
        );
        assert_no_source_revisions(&api).await;
    }

    let response = api
        .call(
            Method::POST,
            &format!("{PACKAGE}?cmd=commitfilelist"),
            Some(ALICE),
            r#"<directory>
                <entry name="foo" md5="00000000000000000000000000000000"/>
                <entry name="foo" md5="11111111111111111111111111111111"/>
            </directory>"#,
        )
        .await;
    response.assert_error(StatusCode::BAD_REQUEST, "duplicate_file");
    assert!(
        response
            .text()
            .contains("<summary>duplicate file: foo</summary>")
    );
    assert_no_source_revisions(&api).await;
    api.close().await;
}

#[tokio::test]
async fn commitfilelist_cannot_reuse_a_link_blob_whose_target_is_hidden() {
    let api = fixture().await;
    let md5 = seed_hidden_link(&api).await;
    let hash = sha256(HIDDEN_LINK.as_bytes());
    let filelist = Bytes::from(format!(
        r#"<directory><entry name="_link" md5="{md5}" hash="{hash}"/></directory>"#
    ));

    let direct = api
        .call(Method::PUT, LINK_REPOSITORY, Some(ALICE), HIDDEN_LINK)
        .await;
    direct.assert_error(StatusCode::NOT_FOUND, "unknown_project");
    // Both packages are called simple and use the fixture's single source shard.
    for options in ["", "&withvalidate=1", "&rev=upload"] {
        let response = api
            .call(
                Method::POST,
                &format!("{PACKAGE}?cmd=commitfilelist{options}"),
                Some(ALICE),
                filelist.clone(),
            )
            .await;
        response.assert_error(StatusCode::FORBIDDEN, "source_access_no_permission");
        assert!(
            !response.text().contains("Hidden"),
            "commitfilelist{options}"
        );
        assert_no_source_revisions(&api).await;
    }
    api.close().await;
}

#[tokio::test]
async fn renamed_link_upload_is_negotiated_as_missing_then_rejected() {
    let api = fixture().await;
    create_hidden_target(&api).await;
    let put = api
        .call(
            Method::PUT,
            "/source/home:alice/simple/foo?rev=repository",
            Some(ALICE),
            HIDDEN_LINK,
        )
        .await;
    assert_eq!(revision(&put, "repository").srcmd5, EMPTY_TREE);

    // MD5 of HIDDEN_LINK; its bytes are stored as foo, not _link.
    let md5 = "461ca9e396267c9dbed1d4ff8686650b";
    let response = api
        .call(
            Method::POST,
            COMMIT_FILELIST,
            Some(ALICE),
            format!(r#"<directory><entry name="_link" md5="{md5}"/></directory>"#),
        )
        .await;
    let needed = missing(&response);
    assert_eq!(entry_names(&needed), ["_link"]);
    assert_eq!(
        entries(&needed)
            .next()
            .and_then(|entry| entry.md5.as_ref())
            .map(|digest| digest.as_str()),
        Some(md5)
    );
    assert_no_source_revisions(&api).await;

    api.call(Method::PUT, LINK_REPOSITORY, Some(ALICE), HIDDEN_LINK)
        .await
        .assert_error(StatusCode::NOT_FOUND, "unknown_project");
    assert_no_source_revisions(&api).await;
    api.close().await;
}

#[tokio::test]
async fn link_commits_revalidate_target_access() {
    let api = fixture().await;
    let base_meta = "/source/Core/base/_meta";
    for (path, body) in [
        ("/source/Core/_meta", "<project/>"),
        (base_meta, "<package/>"),
    ] {
        api.call(Method::PUT, path, Some(ADMIN), body)
            .await
            .assert_ok();
    }
    let base = api
        .call(
            Method::PUT,
            "/source/Core/base/base.txt",
            Some(ADMIN),
            "base content",
        )
        .await;
    revision(&base, "1");

    let checkout = api
        .call(
            Method::GET,
            "/source/home:alice/simple?rev=latest",
            Some(ALICE),
            "",
        )
        .await;
    let checkout = directory(&checkout);
    assert_digest(&checkout, EMPTY_TREE);
    assert!(checkout.items.is_empty());

    let link = r#"<link project="Core" package="base"/>"#;
    let md5 = "95998f952289a08c46537f505ad04a18"; // MD5 of link.
    let first = api
        .call(
            Method::POST,
            NEGOTIATE,
            Some(ALICE),
            format!(r#"<directory><entry name="_link" md5="{md5}"/></directory>"#),
        )
        .await;
    let needed = missing(&first);
    assert_eq!(entry_names(&needed), ["_link"]);
    assert_no_source_revisions(&api).await;

    let put = api
        .call(Method::PUT, LINK_REPOSITORY, Some(ALICE), link)
        .await;
    assert_eq!(revision(&put, "repository").srcmd5, EMPTY_TREE);
    let hash = sha256(link.as_bytes());
    let committed = api
        .call(
            Method::POST,
            COMMIT_FILELIST,
            Some(ALICE),
            format!(r#"<directory><entry name="_link" md5="{md5}" hash="{hash}"/></directory>"#),
        )
        .await;
    let committed = directory(&committed);
    assert_eq!(entry_names(&committed), ["_link"]);
    let info = link_info(&committed);
    assert_eq!(
        info.project.as_ref().map(|name| name.as_str()),
        Some("Core")
    );
    assert_eq!(
        info.package.as_ref().map(|name| name.as_str()),
        Some("base")
    );
    assert!(
        info.xsrcmd5.is_some(),
        "expected the committed link to expand"
    );
    let log = api.call(Method::GET, HISTORY, Some(ALICE), "").await;
    let original_history = history(&log);
    let [commit] = original_history.revisions.as_slice() else {
        panic!("expected a single revision: {original_history:?}");
    };
    assert_eq!(commit.rev.get(), 1);

    for (path, body) in [
        ("/source/home:alice/simple/_link?rev=upload", link),
        ("/source/home:alice/simple/foo?rev=upload", "new local file"),
    ] {
        let put = api.call(Method::PUT, path, Some(ALICE), body).await;
        revision(&put, "upload");
    }
    api.call(
        Method::PUT,
        base_meta,
        Some(ADMIN),
        "<package><sourceaccess><disable/></sourceaccess></package>",
    )
    .await
    .assert_ok();

    let staged = api.call(Method::GET, UPLOAD, Some(ADMIN), "").await;
    let staged = directory(&staged);
    assert_eq!(staged.srcmd5, Some(DirectorySource::Upload));
    assert_eq!(entry_names(&staged), ["_link", "foo"]);
    let new_md5 = entries(&staged)
        .find(|entry| entry.name.as_deref() == Some("foo"))
        .and_then(|entry| entry.md5.as_ref())
        .expect("staged file checksum");
    let filelist = format!(
        r#"<directory><entry name="_link" md5="{md5}"/><entry name="foo" md5="{new_md5}"/></directory>"#
    );
    for (path, body) in [
        ("/source/home:alice/simple?cmd=commit", String::new()),
        (COMMIT_FILELIST, filelist),
    ] {
        api.call(Method::POST, path, Some(ALICE), body)
            .await
            .assert_error(StatusCode::FORBIDDEN, "source_access_no_permission");
        let log = api.call(Method::GET, HISTORY, Some(ALICE), "").await;
        assert_eq!(history(&log), original_history, "{path} changed history");
        let upload = api.call(Method::GET, UPLOAD, Some(ADMIN), "").await;
        assert_eq!(directory(&upload), staged, "{path} changed the staged tree");
    }
    api.close().await;
}
