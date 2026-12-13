#[path = "support/build_reads.rs"]
pub mod build_reads;
#[path = "support/source.rs"]
pub mod support;

use std::sync::Arc;

use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use build_reads::{BuildConfigCall, FakeBuildReads, PackageCpioCall, RepositoryCpioCall, TestFile};
use obsr_db::build::{
    binaries::{
        BinaryDeps, BinaryFile, BinaryKind, BinaryOrigin, BinaryPackage, BinaryRepository,
        FullEntry, PgBinaries,
    },
    resolve_target,
};
use obsr_model::{
    types::{Attempt, FileName, JobId, MultibuildName, Producer, Prp, Prpa},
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
const BUILDCONFIG: &str = "/build/Core/standard/_buildconfig";
const RESTRICTED: &str = "/build/Restricted/standard/x86_64";
const FLAVOR: &str = "app:debug";
const SHA256: &str = "d5bb4f50cf9e3d667fd4aa6a48545d51426e292f9bb06b906ebbd7a942ad5179";
const JOB: BinaryOrigin = BinaryOrigin::Job {
    id: JobId::new(3),
    attempt: Attempt::new(1),
};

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
    let package: MultibuildName = FLAVOR.parse().expect("flavor");
    let file = BinaryFile {
        filename: "app-1-1.x86_64.rpm".parse().expect("binary filename"),
        kind: BinaryKind::Other,
        sha256: SHA256.parse().expect("valid checksum"),
        size: 6,
        mtime: OffsetDateTime::from_unix_timestamp(123).expect("file mtime"),
        origin: JOB,
    };
    let alias: FileName = "app.deb".parse().expect("repository alias");
    seed_repository(api, fake, &target, &package, (&file, &alias), &[]).await;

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

async fn seed_repository(
    api: &SourceApi,
    fake: &FakeBuildReads,
    target: &Prpa,
    package: &MultibuildName,
    (built, alias): (&BinaryFile, &FileName),
    uploads: &[BinaryFile],
) {
    // Obtain the non-exhaustive index DTOs through their public repository.
    let mut tx = api.db().pool().begin().await.expect("start binary seed");
    let resolved = resolve_target(&mut tx, target)
        .await
        .expect("resolve target")
        .expect("metadata registered the target");
    let producer = Producer::Package(package.clone());
    let mut generation = PgBinaries
        .replace_package_results(
            &mut tx,
            &resolved,
            &producer,
            std::slice::from_ref(built),
            None,
        )
        .await
        .expect("seed package binary");
    let binaries = PgBinaries
        .list_package(&mut tx, &resolved, &producer)
        .await
        .expect("read indexed package binaries");
    let mut entries = vec![FullEntry {
        name: alias.clone(),
        binary_id: binaries[0].id,
    }];
    if !uploads.is_empty() {
        generation = PgBinaries
            .replace_package_results(
                &mut tx,
                &resolved,
                &Producer::Volatile,
                uploads,
                Some(generation),
            )
            .await
            .expect("seed uploaded binaries");
        let indexed = PgBinaries
            .list_package(&mut tx, &resolved, &Producer::Volatile)
            .await
            .expect("read indexed upload binaries");
        for binary in indexed {
            let BinaryKind::Package(header) = binary.file.kind else {
                panic!("expected package header for {}", binary.file.filename);
            };
            entries.push(FullEntry {
                name: format!("{}.rpm", header.name)
                    .parse()
                    .expect("canonical RPM alias"),
                binary_id: binary.id,
            });
        }
    }
    PgBinaries
        .set_full_entries(&mut tx, &resolved, &entries, generation)
        .await
        .expect("seed repository aliases");
    let selected = PgBinaries
        .list_full(&mut tx, &resolved)
        .await
        .expect("read selected aliases");
    tx.rollback().await.expect("discard index data");

    fake.set_binaries(target.clone(), package.clone(), binaries);
    fake.set_repository(target.clone(), selected);
}

fn package_file(
    filename: &str,
    name: &str,
    size: u64,
    mtime: i64,
    origin: BinaryOrigin,
) -> BinaryFile {
    BinaryFile {
        filename: filename.parse().expect("binary filename"),
        kind: BinaryKind::Package(Box::new(BinaryPackage {
            name: name.to_owned(),
            epoch: 0,
            version: "1".to_owned(),
            release: "1".to_owned(),
            arch: "noarch".parse().expect("binary arch"),
            hdrmd5: "ab00ab00ab00ab00ab00ab00ab00ab00"
                .parse()
                .expect("header checksum"),
            deps: BinaryDeps::default(),
        })),
        sha256: SHA256.parse().expect("valid checksum"),
        size,
        mtime: OffsetDateTime::from_unix_timestamp(mtime).expect("file mtime"),
        origin,
    }
}

async fn assert_repository(api: &SourceApi, expected: &[(&str, u64, u64)]) {
    let response = api.call(Method::GET, REPOSITORY, Some(BOB), "").await;
    response.assert_backend_wire_xml(StatusCode::OK);
    let binarylist: BinaryList = xml::from_str(response.text()).expect("binarylist XML");
    assert_eq!(
        binarylist.binaries.len(),
        expected.len(),
        "{}",
        response.text()
    );
    for (entry, &(name, size, mtime)) in binarylist.binaries.iter().zip(expected) {
        assert_eq!(entry.filename.as_str(), name);
        assert_eq!(entry.size, Some(WireValue::Value(size)), "{name}");
        assert_eq!(entry.mtime, Some(WireValue::Value(mtime)), "{name}");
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

fn assert_cpio(response: &TestResponse, bytes: &[u8]) {
    response.assert_status(StatusCode::OK);
    assert_eq!(response.headers[header::CONTENT_TYPE], "application/x-cpio");
    for header in [
        header::CONTENT_LENGTH,
        header::ACCEPT_RANGES,
        header::CONTENT_RANGE,
    ] {
        assert!(
            !response.headers.contains_key(&header),
            "archive unexpectedly sent {header}"
        );
    }
    assert_eq!(response.body.as_ref(), bytes);
}

fn assert_build_config(response: &TestResponse, config: &str) {
    response.assert_status(StatusCode::OK);
    assert_eq!(response.headers[header::CONTENT_TYPE], "text/plain");
    assert_eq!(response.text(), config);
}

#[tokio::test]
async fn lists_flavor_artifacts_and_repository_aliases_and_downloads_ranges() {
    let (api, fake) = fixture().await;
    seed(&api, &fake).await;

    for (path, expected_name) in [(PACKAGE, "app-1-1.x86_64.rpm"), (REPOSITORY, "app.deb")] {
        let response = api.call(Method::GET, path, Some(BOB), "").await;
        response.assert_backend_wire_xml(StatusCode::OK);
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
async fn repository_lists_upload_names_in_package_order() {
    let (api, fake) = fixture().await;
    let target: Prpa = TARGET.parse().expect("build target");
    let package = FLAVOR.parse().expect("flavor");
    let app = package_file("app_1-1_all.deb", "app", 6, 123, JOB);
    let alias = "app.deb".parse().expect("repository alias");
    let uploads = [
        package_file(
            "foo-devel-1-1.noarch.rpm",
            "foo-devel",
            9,
            345,
            BinaryOrigin::Upload,
        ),
        package_file("foo-1-1.noarch.rpm", "foo", 3, 234, BinaryOrigin::Upload),
    ];
    seed_repository(&api, &fake, &target, &package, (&app, &alias), &uploads).await;

    assert_repository(
        &api,
        &[
            ("app.deb", 6, 123),
            ("foo-1-1.noarch.rpm", 3, 234),
            ("foo-devel-1-1.noarch.rpm", 9, 345),
        ],
    )
    .await;

    for (original, short, bytes) in [
        ("foo-1-1.noarch.rpm", "foo.rpm", b"foo".as_slice()),
        ("foo-devel-1-1.noarch.rpm", "foo-devel.rpm", b"foo-devel"),
    ] {
        fake.set_file(
            target.clone(),
            None,
            original.parse().expect("original upload filename"),
            bytes,
        );
        let response = api
            .call(
                Method::GET,
                &format!("{REPOSITORY}/{original}"),
                Some(BOB),
                "",
            )
            .await;
        response.assert_status(StatusCode::OK);
        assert_eq!(response.headers[header::CONTENT_TYPE], "application/x-rpm");
        assert_eq!(response.body.as_ref(), bytes);

        api.call(Method::GET, &format!("{REPOSITORY}/{short}"), Some(BOB), "")
            .await
            .assert_backend_error(StatusCode::NOT_FOUND, &format!("no such binary '{short}'"));
    }
    api.close().await;
}

#[tokio::test]
async fn repository_prefers_build_when_upload_has_same_listed_name() {
    let (api, fake) = fixture().await;
    let target = TARGET.parse().expect("build target");
    let package = FLAVOR.parse().expect("flavor");
    let built = package_file("bar-1-1.noarch.rpm", "bar", 6, 123, JOB);
    let alias = "bar.rpm".parse().expect("repository alias");
    let upload = package_file("bar.rpm", "zsh", 9, 234, BinaryOrigin::Upload);
    seed_repository(&api, &fake, &target, &package, (&built, &alias), &[upload]).await;

    assert_repository(&api, &[("bar.rpm", 6, 123)]).await;
    api.close().await;
}

#[tokio::test]
async fn repository_download_uses_the_resolved_filename_for_content_type() {
    let (api, fake) = fixture().await;
    let target: Prpa = TARGET.parse().expect("build target");
    for (requested, resolved, content_type, bytes) in [
        (
            "compat-alt-b",
            "compat-alt-b.rpm",
            "application/x-rpm",
            b"rpm".as_slice(),
        ),
        (
            "compat-alt-d",
            "compat-alt-d.deb",
            "application/x-debian-package",
            b"deb",
        ),
    ] {
        fake.put_repository_alias(
            target.clone(),
            requested.parse().expect("requested alias"),
            resolved.parse().expect("resolved filename"),
            bytes,
        );
        let response = api
            .call(
                Method::GET,
                &format!("{REPOSITORY}/{requested}"),
                Some(BOB),
                "",
            )
            .await;
        response.assert_status(StatusCode::OK);
        assert_eq!(
            response.headers[header::CONTENT_TYPE],
            content_type,
            "{requested}"
        );
        assert_eq!(response.body.as_ref(), bytes, "{requested}");
    }

    api.call(
        Method::GET,
        &format!("{REPOSITORY}/compat-missing"),
        Some(BOB),
        "",
    )
    .await
    .assert_backend_error(StatusCode::NOT_FOUND, "no such binary 'compat-missing'");
    api.close().await;
}

#[tokio::test]
async fn streams_repository_and_package_cpio_with_requested_filters() {
    let (api, fake) = fixture().await;
    let target: Prpa = TARGET.parse().expect("build target");
    let package: MultibuildName = FLAVOR.parse().expect("flavor");
    const REPO_ARCHIVE: &[u8] = b"070701\0repository\xff";
    const PACKAGE_ARCHIVE: &[u8] = b"070701\0package\x80";
    fake.set_repository_cpio(target.clone(), REPO_ARCHIVE);
    fake.set_package_cpio(target.clone(), package.clone(), PACKAGE_ARCHIVE);

    let repository = get_range(
        &api,
        &format!("{REPOSITORY}?view=cpio&binary=a&binary=b&binary=a&module=m"),
        "bytes=1-3",
    )
    .await;
    assert_cpio(&repository, REPO_ARCHIVE);

    let selected_package = api
        .call(
            Method::GET,
            &format!("{PACKAGE}?view=cpio&binary=x.rpm&module=m"),
            Some(BOB),
            "",
        )
        .await;
    assert_cpio(&selected_package, PACKAGE_ARCHIVE);

    for (path, bytes) in [(REPOSITORY, REPO_ARCHIVE), (PACKAGE, PACKAGE_ARCHIVE)] {
        let response = api
            .call(Method::GET, &format!("{path}?view=cpio"), Some(BOB), "")
            .await;
        assert_cpio(&response, bytes);
    }

    assert_eq!(
        fake.repository_cpio_calls(),
        [
            RepositoryCpioCall {
                target: target.clone(),
                binaries: ["a", "b", "a"].map(str::to_owned).into(),
                modules: vec!["m".to_owned()],
            },
            RepositoryCpioCall {
                target: target.clone(),
                binaries: Vec::new(),
                modules: Vec::new(),
            },
        ]
    );
    assert_eq!(
        fake.package_cpio_calls(),
        [
            PackageCpioCall {
                target: target.clone(),
                package: package.clone(),
                binaries: vec!["x.rpm".parse().expect("binary name")],
            },
            PackageCpioCall {
                target,
                package,
                binaries: Vec::new(),
            },
        ]
    );
    api.close().await;
}

#[tokio::test]
async fn cpio_requires_download_permission_and_a_visible_known_target() {
    let (api, fake) = fixture().await;
    let target: Prpa = "Restricted/standard/x86_64"
        .parse()
        .expect("restricted target");
    const ARCHIVE: &[u8] = b"070701\0restricted";
    fake.set_repository_cpio(target.clone(), ARCHIVE);
    fake.set_package_cpio(target, "app".parse().expect("package"), ARCHIVE);

    for (path, code) in [
        (
            "/build/Hidden/standard/x86_64/_repository",
            "unknown_project",
        ),
        (
            "/build/Core/standard/x86_64/missing:debug",
            "unknown_package",
        ),
    ] {
        api.call(Method::GET, &format!("{path}?view=cpio"), Some(BOB), "")
            .await
            .assert_error(StatusCode::NOT_FOUND, code);
    }
    for (path, summary) in [
        (
            "/build/Core/missing/x86_64/app:debug",
            "project 'Core' has no repository 'missing'",
        ),
        (
            "/build/Core/standard/aarch64/_repository",
            "repository 'Core/standard' has no architecture 'aarch64'",
        ),
    ] {
        api.call(Method::GET, &format!("{path}?view=cpio"), Some(BOB), "")
            .await
            .assert_backend_error(StatusCode::NOT_FOUND, summary);
    }
    for package in ["app", "_repository"] {
        api.call(
            Method::GET,
            &format!("{RESTRICTED}/{package}?view=cpio"),
            Some(BOB),
            "",
        )
        .await
        .assert_error(StatusCode::FORBIDDEN, "download_binary_no_permission");
    }
    assert!(
        fake.package_cpio_calls().is_empty(),
        "a denied package reached the backend"
    );
    assert!(
        fake.repository_cpio_calls().is_empty(),
        "a denied repository reached the backend"
    );

    for package in ["app", "_repository"] {
        let response = api
            .call(
                Method::GET,
                &format!("{RESTRICTED}/{package}?view=cpio"),
                Some(ADMIN),
                "",
            )
            .await;
        assert_cpio(&response, ARCHIVE);
    }
    api.call(
        Method::GET,
        &format!("{REPOSITORY}?view=cpio"),
        Some(BOB),
        "",
    )
    .await
    .assert_error(StatusCode::NOT_FOUND, "not_found");
    api.close().await;
}

#[tokio::test]
async fn cpio_rejects_invalid_binary_and_module_names() {
    let (api, fake) = fixture().await;
    for path in [REPOSITORY, PACKAGE] {
        for parameter in ["binary", "module"] {
            api.call(
                Method::GET,
                &format!("{path}?view=cpio&{parameter}=not%2Fa%2Ffilename"),
                Some(BOB),
                "",
            )
            .await
            .assert_error_summary(
                StatusCode::BAD_REQUEST,
                "invalid_parameter",
                &format!("Invalid parameter: {parameter}"),
            );
        }
    }
    assert!(
        fake.repository_cpio_calls().is_empty(),
        "invalid repository filters reached the backend"
    );
    assert!(
        fake.package_cpio_calls().is_empty(),
        "invalid package filters reached the backend"
    );
    api.close().await;
}

#[tokio::test]
async fn build_config_routes_return_plain_text_and_forward_the_path_in_order() {
    let (api, fake) = fixture().await;
    let target: Prp = "Core/standard".parse().expect("configuration target");
    let missing_repository: Prp = "Core/missing".parse().expect("unknown repository target");
    const CONFIG: &str = "Prefer: core-package\nMacros:\n%core 1\n:Macros\n";
    const PROJECT_CONFIG: &str = "Prefer: core-package\n";
    fake.set_build_config(target.clone(), CONFIG);
    fake.set_build_config(missing_repository.clone(), PROJECT_CONFIG);
    api.call(
        Method::PUT,
        "/source/Other/_meta",
        Some(ADMIN),
        "<project/>",
    )
    .await
    .assert_ok();

    for path in [
        BUILDCONFIG,
        "/build/Core/standard/%5Fbuildconfig",
        &format!("{REPOSITORY}/_buildconfig"),
        &format!("{BUILDCONFIG}?path=Other/standard&path=Core/x"),
    ] {
        let response = api.call(Method::GET, path, Some(BOB), "").await;
        assert_build_config(&response, CONFIG);
    }
    let response = api
        .call(
            Method::GET,
            "/build/Core/missing/_buildconfig",
            Some(BOB),
            "",
        )
        .await;
    assert_build_config(&response, PROJECT_CONFIG);

    assert_eq!(
        fake.build_config_calls(),
        [
            BuildConfigCall {
                target: target.clone(),
                path: None
            },
            BuildConfigCall {
                target: target.clone(),
                path: None
            },
            BuildConfigCall {
                target: target.clone(),
                path: None
            },
            BuildConfigCall {
                target,
                path: Some(vec![
                    "Other/standard".parse().expect("first path entry"),
                    "Core/x".parse().expect("second path entry"),
                ]),
            },
            BuildConfigCall {
                target: missing_repository,
                path: None
            },
        ]
    );
    api.close().await;
}

#[tokio::test]
async fn build_config_checks_visibility_and_legacy_download_permission() {
    let (api, fake) = fixture().await;
    const CONFIG: &str = "Prefer: restricted-package\n";
    const LEGACY: &str = "/build/Restricted/standard/x86_64/_repository/_buildconfig";
    let target: Prp = "Restricted/standard"
        .parse()
        .expect("restricted repository");
    fake.set_build_config(target.clone(), CONFIG);

    for path in [
        "/build/Hidden/standard/_buildconfig",
        "/build/Missing/standard/_buildconfig",
        "/build/Core/standard/_buildconfig?path=Core/standard&path=Hidden/standard",
    ] {
        api.call(Method::GET, path, Some(BOB), "")
            .await
            .assert_error(StatusCode::NOT_FOUND, "unknown_project");
    }
    for (path, code) in [
        (
            "/build/Core/standard/_buildconfig?path=invalid",
            "invalid_parameter",
        ),
        ("/build/Core/standard/_buildconfig?typo=1", "400"),
    ] {
        api.call(Method::GET, path, Some(BOB), "")
            .await
            .assert_error(StatusCode::BAD_REQUEST, code);
    }
    api.call(Method::GET, LEGACY, Some(BOB), "")
        .await
        .assert_error(StatusCode::FORBIDDEN, "download_binary_no_permission");
    assert!(
        fake.build_config_calls().is_empty(),
        "rejected requests reached the backend"
    );

    for (path, token) in [
        ("/build/Restricted/standard/_buildconfig", BOB),
        (LEGACY, ADMIN),
    ] {
        let response = api.call(Method::GET, path, Some(token), "").await;
        assert_build_config(&response, CONFIG);
    }
    assert_eq!(
        fake.build_config_calls(),
        [
            BuildConfigCall {
                target: target.clone(),
                path: None
            },
            BuildConfigCall { target, path: None },
        ]
    );
    api.close().await;
}

#[tokio::test]
async fn binary_lists_do_not_require_download_permission_and_reject_unsupported_requests() {
    let (api, _) = fixture().await;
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
        let path = format!("{RESTRICTED}/{package}");
        let response = api.call(Method::GET, &path, Some(BOB), "").await;
        response.assert_backend_wire_xml(StatusCode::OK);
        assert_eq!(response.text(), "<binarylist/>\n", "{path}");
        api.call(Method::GET, &format!("{path}/x.rpm"), Some(BOB), "")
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
    ] {
        api.call(Method::GET, path, Some(BOB), "")
            .await
            .assert_error(StatusCode::NOT_FOUND, code);
    }
    for (path, summary) in [
        // recordings/upstream/p1/errors-backend/007-build-binary-missing.body.xml
        (RPM, "app-1-1.x86_64.rpm: No such file or directory"),
        (FULL, "no such binary 'app.deb'"),
        (
            "/build/Core/missing/x86_64/app:debug/app-1-1.x86_64.rpm",
            "project 'Core' has no repository 'missing'",
        ),
        (
            "/build/Core/standard/aarch64/_repository/app.deb",
            "repository 'Core/standard' has no architecture 'aarch64'",
        ),
    ] {
        api.call(Method::GET, path, Some(BOB), "")
            .await
            .assert_backend_error(StatusCode::NOT_FOUND, summary);
    }
    for (path, query, code) in [
        (REPOSITORY, "view=names", "unsupported"),
        (REPOSITORY, "view=binaryversions", "unsupported"),
        (REPOSITORY, "view=cpioheaders", "unsupported"),
        (REPOSITORY, "view=solv", "unsupported"),
        (REPOSITORY, "view=cpio&nosource", "unsupported"),
        (PACKAGE, "view=cpio&withmd5", "unsupported"),
        (PACKAGE, "binary=", "unsupported"),
        (REPOSITORY, "module=m", "unsupported"),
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
    api.call(
        Method::GET,
        &RPM.replace("standard", "missing"),
        Some(BOB),
        "",
    )
    .await
    .assert_backend_error(
        StatusCode::NOT_FOUND,
        "project 'Core' has no repository 'missing'",
    );
    api.close().await;
}
