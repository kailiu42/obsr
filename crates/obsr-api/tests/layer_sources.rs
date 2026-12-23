#![allow(dead_code)]

#[path = "support/source.rs"]
mod support;

use std::collections::BTreeMap;

use axum::http::{Method, StatusCode, header};
use md5::{Digest as _, Md5};
use obsr_backend::testing::{TestLayerCommit, TestLayerFile};
use obsr_model::{
    types::ProjectName,
    xml::{self, Directory, RevisionList, directory::DirectoryItem},
};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use time::OffsetDateTime;

use support::{ADMIN, ALICE, BOB, SourceApi};

const PROJECT: &str = "/source/Layer";
const META: &str = "/source/Layer/_meta";
const PACKAGE: &str = "/source/Layer/busybox";
const PERSON: &str = r#"<person userid="alice" role="maintainer"/>"#;
const SCM: &str = "<scmsync>https://git.example.invalid/recipes.git?subdir=meta#main</scmsync>";
const REPOSITORY: &str = r#"<repository name="layer"/>"#;
const LAYOUT: TestLayerFile<'static> = file("meta/conf/layer.conf", b"# fixture layout\n");

const fn file<'a>(path: &'a str, content: &'a [u8]) -> TestLayerFile<'a> {
    TestLayerFile {
        path,
        content,
        executable: false,
    }
}

fn commit(message: &str) -> TestLayerCommit<'_> {
    TestLayerCommit {
        author: "Integration Fixture <fixture@example.invalid>",
        authored_at: OffsetDateTime::from_unix_timestamp(1_700_000_000).expect("commit time"),
        message,
    }
}

async fn setup(api: &SourceApi) -> ProjectName {
    api.call(Method::GET, "/source", Some(ALICE), "")
        .await
        .assert_status(StatusCode::OK);
    api.call(
        Method::PUT,
        META,
        Some(ADMIN),
        format!("<project>{PERSON}</project>"),
    )
    .await
    .assert_ok();
    api.call(
        Method::POST,
        &format!("{PROJECT}/_yocto?cmd=setrole&role=layer"),
        Some(ALICE),
        "",
    )
    .await
    .assert_status(StatusCode::OK);
    api.call(
        Method::PUT,
        META,
        Some(ALICE),
        format!("<project>{PERSON}{REPOSITORY}{SCM}</project>"),
    )
    .await
    .assert_ok();
    "Layer".parse().expect("project name")
}

async fn directory(api: &SourceApi, path: &str) -> Directory {
    let response = api.call(Method::GET, path, Some(ALICE), "").await;
    response.assert_status(StatusCode::OK);
    xml::from_str_strict(response.text()).expect("flat source directory")
}

async fn source_counts(api: &SourceApi) -> (i64, i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM packages WHERE deleted_at IS NULL),
                (SELECT count(*) FROM source_revisions),
                (SELECT count(*) FROM events)",
    )
    .fetch_one(api.db().pool())
    .await
    .expect("read live package, revision, and outbox counts")
}

fn checksum(bytes: &[u8]) -> String {
    format!("{:032x}", u128::from_be_bytes(Md5::digest(bytes).into()))
}

#[tokio::test]
async fn flat_directory_names_round_trip_without_colliding_and_select_immutable_revisions() {
    let api = SourceApi::start().await;
    let project = setup(&api).await;
    let files = [
        LAYOUT,
        file("meta/recipes-a/busybox_1.bb", b"first\n"),
        file("meta/recipes-b/busybox_1.bb", b"second\n"),
        file("meta/recipes-a/busybox_%.bbappend", b"pattern\n"),
        file("meta/recipes-a/busybox_%2F.bbappend", b"literal escape\n"),
        file(
            "meta/recipes-%/busybox_%25.bbappend",
            b"literal percent escape\n",
        ),
        file(
            "meta/recipes-a/busybox_2 with space.bbappend",
            b"Git name\n",
        ),
        file(
            "meta/recipes-a/appendonly_%.bbappend",
            b"append without recipe\n",
        ),
        file("meta/recipes-a/busybox.txt", b"not projected\n"),
        file("outside/busybox_1.bb", b"outside configured subdirectory\n"),
    ];
    let old = api
        .store()
        .publish_layer(&project, &files, commit("first"))
        .await;
    let mut updated = files;
    updated[1].content = b"updated\n";
    let current = api
        .store()
        .publish_layer(&project, &updated, commit("second"))
        .await;

    let expected = BTreeMap::from([
        ("busybox_%.bbappend", b"pattern\n".as_slice()),
        ("busybox_2 with space.bbappend", b"Git name\n".as_slice()),
        (
            "recipes-%25%2Fbusybox_%2525.bbappend",
            b"literal percent escape\n".as_slice(),
        ),
        (
            "recipes-a%2Fbusybox_%252F.bbappend",
            b"literal escape\n".as_slice(),
        ),
        ("recipes-a%2Fbusybox_1.bb", b"updated\n".as_slice()),
        ("recipes-b%2Fbusybox_1.bb", b"second\n".as_slice()),
    ]);
    let latest = directory(&api, PACKAGE).await;
    assert_eq!(latest, directory(&api, &format!("{PACKAGE}?rev=")).await);
    assert_eq!(
        latest,
        directory(&api, &format!("{PACKAGE}?rev=latest")).await
    );
    assert_eq!(
        latest,
        directory(&api, &format!("{PACKAGE}?rev={}", current.commit)).await
    );
    let mut manifest = String::new();
    let entries = latest.items.iter().map(|item| {
        let DirectoryItem::Entry(entry) = item else {
            panic!("expected file entry")
        };
        let name = entry.name.as_deref().expect("file name");
        (name, entry)
    });
    assert!(
        entries
            .clone()
            .map(|(name, _)| name)
            .eq(expected.keys().copied())
    );
    for (name, entry) in entries {
        use std::fmt::Write as _;

        let content = expected[name];
        let md5 = checksum(content);
        assert_eq!(
            entry.md5.as_ref().expect("OBS checksum").as_str(),
            md5,
            "{name}"
        );
        assert_eq!(entry.mtime, Some(1_700_000_000), "{name}");
        assert_eq!(entry.size, Some(content.len() as u64), "{name}");
        writeln!(&mut manifest, "{md5}  {name}").expect("write manifest");

        let encoded = utf8_percent_encode(name, NON_ALPHANUMERIC);
        let response = api
            .call(
                Method::GET,
                &format!("{PACKAGE}/{encoded}"),
                Some(ALICE),
                "",
            )
            .await;
        response.assert_status(StatusCode::OK);
        assert_eq!(
            response.headers[header::ETAG].to_str().expect("ETag"),
            format!("\"{md5}\"")
        );
        assert_eq!(response.body.as_ref(), content, "{name}");
    }
    let digest = checksum(manifest.as_bytes());
    let old_directory = directory(&api, &format!("{PACKAGE}?rev={}", old.commit)).await;
    assert_ne!(old_directory.srcmd5, latest.srcmd5);
    assert_eq!(
        latest,
        directory(&api, &format!("{PACKAGE}?rev={digest}")).await
    );
    let old_file = api
        .call(
            Method::GET,
            &format!("{PACKAGE}/recipes-a%252Fbusybox_1.bb?rev={}", old.commit),
            Some(ALICE),
            "",
        )
        .await;
    old_file.assert_status(StatusCode::OK);
    assert_eq!(old_file.body.as_ref(), b"first\n");
    for invalid in [
        "repository",
        "too-short",
        "00000000000000000000000000000000",
        "0000000000000000000000000000000000000000",
    ] {
        api.call(
            Method::GET,
            &format!("{PACKAGE}?rev={invalid}"),
            Some(ALICE),
            "",
        )
        .await
        .assert_status(StatusCode::NOT_FOUND);
    }
    let append = directory(&api, &format!("{PROJECT}/appendonly")).await;
    assert!(matches!(&append.items[..], [DirectoryItem::Entry(entry)]
        if entry.name.as_deref() == Some("appendonly_%.bbappend")));
    let history = api
        .call(Method::GET, &format!("{PACKAGE}/_history"), Some(ALICE), "")
        .await;
    history.assert_status(StatusCode::OK);
    let history: RevisionList = xml::from_str_strict(history.text()).expect("revision history");
    assert!(history.revisions.is_empty());
    api.close().await;
}

#[tokio::test]
async fn flat_package_count_and_byte_caps_apply_to_listing_and_download() {
    let api = SourceApi::start().await;
    let project = setup(&api).await;
    let paths: Vec<_> = (0..257)
        .map(|n| format!("meta/recipes/many_{n:03}.bb"))
        .collect();
    let content = vec![b'x'; (8 << 20) + 1];
    let mut files = vec![
        LAYOUT,
        file("meta/recipes/large_1.bb", &content),
        file("meta/recipes/large_2.bb", &content),
        file("meta/recipes/small_1.bb", b"small\n"),
    ];
    files.extend(paths.iter().map(|path| file(path, b"duplicate blob\n")));
    api.store()
        .publish_layer(&project, &files, commit("caps"))
        .await;
    for path in ["many", "many/many_000.bb", "large", "large/large_1.bb"] {
        api.call(Method::GET, &format!("{PROJECT}/{path}"), Some(ALICE), "")
            .await
            .assert_error(StatusCode::BAD_REQUEST, "layer_package_too_large");
    }
    let small = api
        .call(
            Method::GET,
            &format!("{PROJECT}/small/small_1.bb"),
            Some(ALICE),
            "",
        )
        .await;
    small.assert_status(StatusCode::OK);
    assert_eq!(small.body.as_ref(), b"small\n");
    api.close().await;
}

#[tokio::test]
async fn file_writes_remain_read_only_after_unregistering_scm() {
    let api = SourceApi::start().await;
    let project = setup(&api).await;
    api.store()
        .publish_layer(
            &project,
            &[LAYOUT, file("meta/recipes/busybox_%.bbappend", b"append\n")],
            commit("read-only"),
        )
        .await;
    let before = directory(&api, PACKAGE).await;
    api.call(Method::GET, PACKAGE, Some(BOB), "")
        .await
        .assert_status(StatusCode::OK);
    let file_path = format!("{PACKAGE}/busybox_%25.bbappend");
    let service_path = format!("{PROJECT}/_project/_service");
    let check_writes = async |token, code| {
        for (uri, body) in [
            (file_path.as_str(), "replacement"),
            (service_path.as_str(), "<services/>"),
        ] {
            api.call(Method::PUT, uri, Some(token), body)
                .await
                .assert_error(StatusCode::FORBIDDEN, code);
            api.call(Method::DELETE, uri, Some(token), "")
                .await
                .assert_error(
                    StatusCode::FORBIDDEN,
                    if token == BOB {
                        "delete_file_no_permission"
                    } else {
                        code
                    },
                );
        }
    };
    let registered_counts = source_counts(&api).await;
    check_writes(BOB, "put_file_no_permission").await;
    check_writes(ALICE, "scmsync_read_only").await;
    assert_eq!(source_counts(&api).await, registered_counts);
    api.call(
        Method::PUT,
        META,
        Some(ALICE),
        format!("<project>{PERSON}{REPOSITORY}</project>"),
    )
    .await
    .assert_ok();
    let unregistered_counts = source_counts(&api).await;
    check_writes(ALICE, "scmsync_read_only").await;
    assert_eq!(source_counts(&api).await, unregistered_counts);
    assert_eq!(directory(&api, PACKAGE).await, before);
    let download = api.call(Method::GET, &file_path, Some(ALICE), "").await;
    download.assert_status(StatusCode::OK);
    assert_eq!(download.body.as_ref(), b"append\n");
    api.close().await;
}
