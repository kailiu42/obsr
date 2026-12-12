#[path = "support/build_reads.rs"]
pub mod build_reads;
#[path = "support/source.rs"]
pub mod support;

use std::sync::Arc;

use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use build_reads::{FakeBuildReads, TestFile};
use obsr_db::build::{
    binaries::{BinaryFile, BinaryKind, BinaryOrigin, BinaryRepository, FullEntry, PgBinaries},
    resolve_target,
};
use obsr_model::{
    types::{Attempt, FileName, JobId, MultibuildName, Producer, Prpa},
    xml::{self, BinaryList, WireValue},
};
use support::{ADMIN, BOB, SourceApi, TestResponse};
use time::OffsetDateTime;

const TARGET: &str = "Core/standard/x86_64";
const PACKAGE: &str = "/build/Core/standard/x86_64/app:debug";
const REPOSITORY: &str = "/build/Core/standard/x86_64/_repository";
const RPM: &str = "/build/Core/standard/x86_64/app:debug/app-1-1.x86_64.rpm";
const FULL: &str = "/build/Core/standard/x86_64/_repository/app.deb";
const BUILDINFO: &str = "/build/Core/standard/x86_64/app:debug/_buildinfo";

async fn fixture() -> (SourceApi, Arc<FakeBuildReads>) {
    let fake = Arc::new(FakeBuildReads::default());
    let api = SourceApi::configured(None, |api, _| api.with_build_reads(fake.clone())).await;
    for (path, meta) in [
        (
            "/source/Core/_meta",
            r#"<project><repository name="standard"><arch>x86_64</arch></repository></project>"#,
        ),
        ("/source/Core/app/_meta", "<package/>"),
        (
            "/source/Hidden/_meta",
            "<project><access><disable/></access></project>",
        ),
        (
            "/source/Restricted/_meta",
            r#"<project><binarydownload><disable/></binarydownload><repository name="standard"><arch>x86_64</arch></repository></project>"#,
        ),
        ("/source/Restricted/app/_meta", "<package/>"),
    ] {
        api.call(Method::PUT, path, Some(ADMIN), meta)
            .await
            .assert_ok();
    }
    (api, fake)
}

async fn seed(api: &SourceApi, fake: &FakeBuildReads) {
    let target: Prpa = TARGET.parse().expect("build target");
    let package: MultibuildName = "app:debug".parse().expect("flavor");
    let file = BinaryFile {
        filename: "app-1-1.x86_64.rpm".parse().expect("binary filename"),
        kind: BinaryKind::Other,
        sha256: "d5bb4f50cf9e3d667fd4aa6a48545d51426e292f9bb06b906ebbd7a942ad5179"
            .parse()
            .expect("valid checksum"),
        size: 6,
        mtime: OffsetDateTime::from_unix_timestamp(123).expect("file mtime"),
        origin: BinaryOrigin::Job {
            id: JobId::new(3),
            attempt: Attempt::new(1),
        },
    };
    let alias: FileName = "app.deb".parse().expect("repository alias");
    // Obtain the non-exhaustive index DTOs through their public repository.
    let mut tx = api.db().pool().begin().await.expect("start binary seed");
    let resolved = resolve_target(&mut tx, &target)
        .await
        .expect("resolve target")
        .expect("metadata registered the target");
    let producer = Producer::Package(package.clone());
    let generation = PgBinaries
        .replace_package_results(
            &mut tx,
            &resolved,
            &producer,
            std::slice::from_ref(&file),
            None,
        )
        .await
        .expect("seed package binary");
    let binaries = PgBinaries
        .list_package(&mut tx, &resolved, &producer)
        .await
        .expect("read indexed package binaries");
    PgBinaries
        .set_full_entries(
            &mut tx,
            &resolved,
            &[FullEntry {
                name: alias.clone(),
                binary_id: binaries[0].id,
            }],
            generation,
        )
        .await
        .expect("seed repository alias");
    let selected = PgBinaries
        .list_full(&mut tx, &resolved)
        .await
        .expect("read selected aliases");
    tx.rollback().await.expect("discard index data");

    fake.set_binaries(target.clone(), package.clone(), binaries);
    fake.set_repository(target.clone(), selected);
    fake.set_file(
        target.clone(),
        Some(package.clone()),
        file.filename,
        b"abcdef",
    );
    fake.set_file(target.clone(), None, alias, b"repo");
    for name in ["_buildenv", "_statistics", "artifact.xml"] {
        fake.set_file(
            target.clone(),
            Some(package.clone()),
            name.parse().expect("extra filename"),
            b"<entry/>",
        );
    }
}

async fn get_range(api: &SourceApi, uri: &str, range: &str) -> TestResponse {
    let request = Request::get(uri)
        .header(header::AUTHORIZATION, format!("Bearer {BOB}"))
        .header(header::RANGE, range)
        .body(Body::empty())
        .expect("download request");
    api.send(request).await
}

#[tokio::test]
async fn lists_flavor_artifacts_and_repository_aliases_and_downloads_ranges() {
    let (api, fake) = fixture().await;
    seed(&api, &fake).await;

    for (path, expected_name) in [(PACKAGE, "app-1-1.x86_64.rpm"), (REPOSITORY, "app.deb")] {
        let response = api.call(Method::GET, path, Some(BOB), "").await;
        response.assert_api_wire_xml(StatusCode::OK);
        let binarylist: BinaryList = xml::from_str(response.text()).expect("binarylist XML");
        assert_eq!(binarylist.package, None);
        let [entry] = binarylist.binaries.as_slice() else {
            panic!("expected one binary at {path}");
        };
        assert_eq!(entry.filename.as_str(), expected_name);
        assert_eq!(entry.size, Some(WireValue::Value(6)));
        assert_eq!(entry.mtime, Some(WireValue::Value(123)));
        assert_eq!(entry.md5, None);
    }

    let partial = get_range(&api, RPM, "bytes=1-3").await;
    partial.assert_status(StatusCode::PARTIAL_CONTENT);
    assert_eq!(partial.headers[header::CONTENT_TYPE], "application/x-rpm");
    assert_eq!(partial.headers[header::CONTENT_RANGE], "bytes 1-3/6");
    assert_eq!(partial.headers[header::CONTENT_LENGTH], "3");
    assert_eq!(partial.headers[header::ACCEPT_RANGES], "bytes");
    assert_eq!(partial.headers[header::ETAG], TestFile::ETAG);
    assert_eq!(
        partial.headers[header::LAST_MODIFIED],
        "Thu, 01 Jan 1970 00:00:00 GMT"
    );
    assert_eq!(partial.body.as_ref(), b"bcd");

    let beyond_end = get_range(&api, RPM, "bytes=6-").await;
    beyond_end.assert_error(StatusCode::RANGE_NOT_SATISFIABLE, "range_not_satisfiable");
    assert_eq!(beyond_end.headers[header::CONTENT_RANGE], "bytes */6");

    let full = api.call(Method::GET, FULL, Some(BOB), "").await;
    full.assert_status(StatusCode::OK);
    assert_eq!(
        full.headers[header::CONTENT_TYPE],
        "application/x-debian-package"
    );
    assert!(!full.headers.contains_key(header::CONTENT_RANGE));
    assert_eq!(full.body.as_ref(), b"repo");

    for (file, content_type) in [
        ("_buildenv", "application/xml"),
        ("_statistics", "application/xml"),
        ("artifact.xml", "application/octet-stream"),
    ] {
        let reply = api
            .call(Method::GET, &format!("{PACKAGE}/{file}"), Some(BOB), "")
            .await;
        reply.assert_status(StatusCode::OK);
        assert_eq!(reply.headers[header::CONTENT_TYPE], content_type);
    }
    api.close().await;
}

#[tokio::test]
async fn binary_lists_do_not_require_download_permission_and_reject_unsupported_requests() {
    let (api, _) = fixture().await;
    const RESTRICTED: &str = "/build/Restricted/standard/x86_64";
    for path in [PACKAGE, REPOSITORY, RPM, FULL, BUILDINFO] {
        let reply = api.call(Method::GET, path, None, "").await;
        reply.assert_api_xml(StatusCode::UNAUTHORIZED, "status.rng");
        assert!(
            reply.headers[header::WWW_AUTHENTICATE]
                .to_str()
                .expect("challenge")
                .starts_with("Bearer")
        );
    }
    for package in ["app", "_repository"] {
        api.call(
            Method::GET,
            &format!("{RESTRICTED}/{package}"),
            Some(BOB),
            "",
        )
        .await
        .assert_api_wire_xml(StatusCode::OK);
        api.call(
            Method::GET,
            &format!("{RESTRICTED}/{package}/x.rpm"),
            Some(BOB),
            "",
        )
        .await
        .assert_error(StatusCode::FORBIDDEN, "download_binary_no_permission");
    }
    for (path, code) in [
        (
            "/build/Hidden/standard/x86_64/_repository",
            "unknown_project",
        ),
        (
            "/build/Missing/standard/x86_64/_repository/x.rpm",
            "unknown_project",
        ),
        (
            "/build/Core/standard/x86_64/missing:debug",
            "unknown_package",
        ),
        (
            "/build/Core/standard/x86_64/missing:debug/x.rpm",
            "unknown_package",
        ),
        (RPM, "not_found"),
        (FULL, "not_found"),
    ] {
        api.call(Method::GET, path, Some(BOB), "")
            .await
            .assert_error(StatusCode::NOT_FOUND, code);
    }
    for (path, query, code) in [
        (PACKAGE, "view=cpio", "unsupported"),
        (REPOSITORY, "withmd5=0", "unsupported"),
        (PACKAGE, "nosource", "unsupported"),
        (RPM, "view=fileinfo", "unsupported"),
        (FULL, "view=fileinfo", "unsupported"),
        (PACKAGE, "typo=1", "400"),
        (REPOSITORY, "withmd5=false", "400"),
        (RPM, "view=fileinfo&view=other", "400"),
    ] {
        api.call(Method::GET, &format!("{path}?{query}"), Some(BOB), "")
            .await
            .assert_error(StatusCode::BAD_REQUEST, code);
    }
    for method in [Method::GET, Method::POST] {
        api.call(method.clone(), BUILDINFO, Some(BOB), "")
            .await
            .assert_error(StatusCode::BAD_REQUEST, "unsupported");
        api.call(
            method,
            &format!("{RESTRICTED}/app/_buildinfo"),
            Some(BOB),
            "",
        )
        .await
        .assert_error(StatusCode::FORBIDDEN, "download_binary_no_permission");
    }
    api.close().await;
}
