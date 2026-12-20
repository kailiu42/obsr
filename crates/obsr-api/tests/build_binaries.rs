#[path = "support/build_reads.rs"]
pub mod build_reads;
#[path = "support/source.rs"]
pub mod support;

use std::{collections::HashMap, sync::Arc};

use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use build_reads::{
    BuildConfigCall, FakeBuildReads, PackageCpioCall, RepositoryCpioCall, TestFile,
    build_artifacts::{DEBIAN_SOURCE, PUBLIC_FILES, SOURCE_FILES, newc_members},
    sha256,
};
use obsr_db::build::{
    binaries::{
        BinaryDeps, BinaryFile, BinaryKind, BinaryOrigin, BinaryPackage, BinaryRepository,
        FullEntry, PgBinaries,
    },
    resolve_target,
};
use obsr_model::{
    types::{Attempt, FileName, JobId, LocalRole, MultibuildName, Producer, Prp, Prpa},
    xml::{
        self, BinaryList, ProjectMeta, WireValue,
        project::{FlagRule, FlagSet, ProjectChild},
    },
};
use support::{ADMIN, ALICE, BOB, SourceApi, TestResponse};
use time::OffsetDateTime;
use url::form_urlencoded;

const TARGET: &str = "Core/standard/x86_64";
const PACKAGE: &str = "/build/Core/standard/x86_64/app:debug";
const REPOSITORY: &str = "/build/Core/standard/x86_64/_repository";
const RPM: &str = "/build/Core/standard/x86_64/app:debug/app-1-1.x86_64.rpm";
const FULL: &str = "/build/Core/standard/x86_64/_repository/app.deb";
const BUILDINFO: &str = "/build/Core/standard/x86_64/app:debug/_buildinfo";
const BUILDCONFIG: &str = "/build/Core/standard/_buildconfig";
const RESTRICTED: &str = "/build/Restricted/standard/x86_64";
const FLAVOR: &str = "app:debug";
const DDEB: &str = "app-dbgsym_1-1_amd64.ddeb";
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
            r#"<project><repository name="standard"><arch>x86_64</arch></repository><repository name="other"><arch>x86_64</arch></repository></project>"#,
        ),
        ("/source/Core/app/_meta", "<package/>"),
        ("/source/Core/other/_meta", "<package/>"),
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
    seed_catalog(
        api,
        fake,
        TARGET,
        &[(
            FLAVOR,
            &[
                Artifact::new("app-1-1.x86_64.rpm", b"abcdef").selected_as("app", "app.deb"),
                Artifact::new("_buildenv", b"<entry/>"),
                Artifact::new("_statistics", b"<entry/>"),
                Artifact::new("artifact.xml", b"<entry/>"),
            ],
        )],
    )
    .await;
}

#[derive(Clone, Copy)]
struct Artifact<'a> {
    filename: &'a str,
    bytes: &'static [u8],
    mtime: i64,
    selection: Option<(&'a str, &'a str)>,
}

impl<'a> Artifact<'a> {
    const fn new(filename: &'a str, bytes: &'static [u8]) -> Self {
        Self {
            filename,
            bytes,
            mtime: 123,
            selection: None,
        }
    }

    const fn selected_as(mut self, header: &'a str, alias: &'a str) -> Self {
        self.selection = Some((header, alias));
        self
    }

    const fn modified_at(mut self, mtime: i64) -> Self {
        self.mtime = mtime;
        self
    }

    fn binary(self, origin: BinaryOrigin) -> BinaryFile {
        let kind = self.selection.map_or(BinaryKind::Other, |(name, _)| {
            BinaryKind::Package(Box::new(BinaryPackage {
                name: name.to_owned(),
                epoch: 0,
                version: "1".to_owned(),
                release: "1".to_owned(),
                arch: "noarch".parse().expect("binary arch"),
                hdrmd5: "ab00ab00ab00ab00ab00ab00ab00ab00"
                    .parse()
                    .expect("header checksum"),
                deps: BinaryDeps::default(),
            }))
        });
        BinaryFile {
            filename: self.filename.parse().expect("binary filename"),
            kind,
            sha256: sha256(self.bytes).parse().expect("valid checksum"),
            size: self.bytes.len() as u64,
            mtime: OffsetDateTime::from_unix_timestamp(self.mtime).expect("file mtime"),
            origin,
        }
    }
}

async fn seed_catalog(
    api: &SourceApi,
    fake: &FakeBuildReads,
    target: &str,
    folders: &[(&str, &[Artifact<'_>])],
) {
    // Obtain the non-exhaustive index DTOs through their public repository.
    let target: Prpa = target.parse().expect("build target");
    let mut tx = api.db().pool().begin().await.expect("start binary seed");
    let resolved = resolve_target(&mut tx, &target)
        .await
        .expect("resolve target")
        .expect("metadata registered the target");
    let mut generation = None;
    let mut entries = Vec::new();
    let mut build_aliases = Vec::new();
    for &(source, files) in folders {
        let producer: Producer = source.parse().expect("producer");
        let origin = match producer {
            Producer::Package(_) => JOB,
            Producer::Volatile => BinaryOrigin::Upload,
        };
        let binaries: Vec<_> = files.iter().map(|file| file.binary(origin)).collect();
        generation = Some(
            PgBinaries
                .replace_package_results(&mut tx, &resolved, &producer, &binaries, generation)
                .await
                .expect("seed package binaries"),
        );
        let indexed = PgBinaries
            .list_package(&mut tx, &resolved, &producer)
            .await
            .expect("read indexed package binaries");
        let by_filename: HashMap<_, _> = indexed
            .iter()
            .map(|binary| (binary.file.filename.as_str(), binary))
            .collect();
        for file in files {
            let binary = by_filename
                .get(file.filename)
                .expect("indexed fixture file");
            fake.set_file(
                target.clone(),
                producer.as_package().cloned(),
                binary.file.filename.clone(),
                file.bytes,
            );
            if let Some((_, alias)) = file.selection {
                let alias: FileName = alias.parse().expect("repository alias");
                if producer.as_package().is_some() {
                    build_aliases.push((alias.clone(), file.bytes));
                }
                entries.push(FullEntry {
                    name: alias,
                    binary_id: binary.id,
                });
            }
        }
        if let Producer::Package(package) = producer {
            fake.set_binaries(target.clone(), package, indexed);
        }
    }
    if !entries.is_empty() {
        PgBinaries
            .set_full_entries(
                &mut tx,
                &resolved,
                &entries,
                generation.expect("indexed at least one producer"),
            )
            .await
            .expect("seed repository aliases");
    }
    let selected = PgBinaries
        .list_full(&mut tx, &resolved)
        .await
        .expect("read selected aliases");
    tx.rollback().await.expect("discard index data");

    for (alias, bytes) in build_aliases {
        fake.set_file(target.clone(), None, alias, bytes);
    }
    fake.set_repository(target, selected);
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

async fn assert_inventory(api: &SourceApi, path: &str, token: &str, expected: &[(&str, &[u8])]) {
    let response = api.call(Method::GET, path, Some(token), "").await;
    response.assert_backend_wire_xml(StatusCode::OK);
    let binarylist: BinaryList = xml::from_str(response.text()).expect("binarylist XML");
    assert_eq!(binarylist.package, None);
    let mut files: Vec<_> = binarylist.binaries.iter().collect();
    files.sort_unstable_by_key(|file| file.filename.as_str());
    let mut expected = expected.to_vec();
    expected.sort_unstable_by_key(|&(name, _)| name);
    assert_eq!(files.len(), expected.len(), "{path}: {}", response.text());
    for (file, (name, data)) in files.into_iter().zip(expected) {
        assert_eq!(file.filename.as_str(), name, "{path}");
        assert_eq!(
            file.size,
            Some(WireValue::Value(data.len() as u64)),
            "{name}"
        );
        assert_eq!(file.mtime, Some(WireValue::Value(123)), "{name}");
        assert_eq!(file.md5, None, "{name}");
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

async fn assert_downloads(api: &SourceApi, path: &str, token: &str, files: &[(&str, &[u8])]) {
    for &(name, contents) in files {
        let response = api
            .call(Method::GET, &format!("{path}/{name}"), Some(token), "")
            .await;
        response.assert_status(StatusCode::OK);
        assert_eq!(response.body.as_ref(), contents, "{path}/{name}");
        assert_eq!(
            response.headers[header::CONTENT_LENGTH],
            contents.len().to_string()
        );
    }
}

async fn assert_archive(
    api: &SourceApi,
    path: &str,
    token: &str,
    filters: &str,
    files: &[(&str, &[u8])],
) {
    let response = api
        .call(
            Method::GET,
            &format!("{path}?view=cpio{filters}"),
            Some(token),
            "",
        )
        .await;
    assert_cpio(&response, files);
}

fn assert_cpio(response: &TestResponse, expected: &[(&str, &[u8])]) {
    response.assert_status(StatusCode::OK);
    assert_eq!(response.headers[header::CONTENT_TYPE], "application/x-cpio");
    if !expected.is_empty() {
        assert!(!response.headers.contains_key(header::CONTENT_LENGTH));
    }
    for header in [header::ACCEPT_RANGES, header::CONTENT_RANGE] {
        assert!(
            !response.headers.contains_key(&header),
            "archive unexpectedly sent {header}"
        );
    }
    assert_eq!(newc_members(&response.body), expected);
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

    assert_inventory(
        &api,
        PACKAGE,
        BOB,
        &[
            ("app-1-1.x86_64.rpm", b"abcdef"),
            ("_buildenv", b"<entry/>"),
            ("_statistics", b"<entry/>"),
            ("artifact.xml", b"<entry/>"),
        ],
    )
    .await;
    assert_inventory(&api, REPOSITORY, BOB, &[("app.deb", b"abcdef")]).await;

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

    for (range, content_range, expected) in [
        ("bytes=0-0", "bytes 0-0/6", b"a"),
        ("bytes=-1", "bytes 5-5/6", b"f"),
    ] {
        let response = get_range(&api, FULL, range).await;
        response.assert_status(StatusCode::PARTIAL_CONTENT);
        assert_eq!(response.headers[header::CONTENT_RANGE], content_range);
        assert_eq!(response.headers[header::CONTENT_LENGTH], "1");
        assert_eq!(response.body.as_ref(), expected);
    }

    let beyond_end = get_range(&api, RPM, "bytes=6-").await;
    beyond_end.assert_error(StatusCode::RANGE_NOT_SATISFIABLE, "range_not_satisfiable");
    assert_eq!(beyond_end.headers[header::CONTENT_RANGE], "bytes */6");

    for path in [FULL, &format!("{REPOSITORY}/app")] {
        let full = api.call(Method::GET, path, Some(BOB), "").await;
        full.assert_status(StatusCode::OK);
        assert_eq!(
            full.headers[header::CONTENT_TYPE],
            "application/x-debian-package"
        );
        assert_eq!(full.headers[header::CONTENT_LENGTH], "6");
        assert_eq!(
            full.headers[header::ETAG],
            format!("\"{}\"", sha256(b"abcdef"))
        );
        assert!(!full.headers.contains_key(header::CONTENT_RANGE));
        assert_eq!(full.body.as_ref(), b"abcdef");
    }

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
    seed_catalog(
        &api,
        &fake,
        TARGET,
        &[
            (
                FLAVOR,
                &[Artifact::new("app_1-1_all.deb", b"abcdef").selected_as("app", "app.deb")],
            ),
            (
                Producer::VOLATILE,
                &[
                    Artifact::new("foo-devel-1-1.noarch.rpm", b"foo-devel")
                        .selected_as("foo-devel", "foo-devel.rpm")
                        .modified_at(345),
                    Artifact::new("foo-1-1.noarch.rpm", b"foo")
                        .selected_as("foo", "foo.rpm")
                        .modified_at(234),
                    Artifact::new("unselected.rpm", b"upload that is not in :full"),
                ],
            ),
        ],
    )
    .await;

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
    assert_eq!(
        fake.repository_file_calls(),
        [
            (
                TARGET.parse().expect("target"),
                "foo-1-1.noarch.rpm".parse().expect("filename")
            ),
            (
                TARGET.parse().expect("target"),
                "foo-devel-1-1.noarch.rpm".parse().expect("filename")
            ),
        ]
    );
    api.call(
        Method::GET,
        &format!("{REPOSITORY}/unselected.rpm"),
        Some(BOB),
        "",
    )
    .await
    .assert_backend_error(StatusCode::NOT_FOUND, "no such binary 'unselected.rpm'");
    assert_eq!(
        fake.repository_file_calls().len(),
        2,
        "unselected upload reached the shard"
    );
    api.close().await;
}

#[tokio::test]
async fn repository_prefers_build_when_upload_has_same_listed_name() {
    let (api, fake) = fixture().await;
    seed_catalog(
        &api,
        &fake,
        TARGET,
        &[
            (
                FLAVOR,
                &[Artifact::new("bar-1-1.src.rpm", b"built!").selected_as("bar", "bar.rpm")],
            ),
            (
                Producer::VOLATILE,
                &[Artifact::new("bar.rpm", b"uploaded!")
                    .selected_as("zsh", "zsh.rpm")
                    .modified_at(234)],
            ),
        ],
    )
    .await;

    assert_repository(&api, &[("bar.rpm", 6, 123)]).await;
    let response = api
        .call(Method::GET, &format!("{REPOSITORY}/bar.rpm"), Some(BOB), "")
        .await;
    response.assert_status(StatusCode::OK);
    assert_eq!(response.body.as_ref(), b"built!");

    protect_app(&api).await;
    assert_inventory(&api, REPOSITORY, BOB, &[]).await;
    for name in ["bar.rpm", "bar", "zsh"] {
        api.call(Method::GET, &format!("{REPOSITORY}/{name}"), Some(BOB), "")
            .await
            .assert_backend_error(StatusCode::NOT_FOUND, &format!("no such binary '{name}'"));
    }
    assert_archive(&api, REPOSITORY, BOB, "", &[]).await;
    assert_archive(&api, REPOSITORY, BOB, "&binary=bar&binary=zsh", &[]).await;
    assert_eq!(
        fake.repository_file_calls().len(),
        1,
        "a substitute reached the shard"
    );
    assert!(
        fake.repository_cpio_calls().is_empty(),
        "denied selections reached the shard"
    );
    api.close().await;
}

#[tokio::test]
async fn repository_rejects_a_stale_shard_resolution_and_uses_the_exact_target() {
    const APK: &str = "app-1-r0.apk";
    const OTHER: &str = "Core/other/x86_64";
    const ORIGINAL: &[u8] = b"first apk";
    const RESIGNED: &[u8] = b"other apk";
    let (api, fake) = fixture().await;
    let target: Prpa = TARGET.parse().expect("build target");
    for (target, bytes) in [(TARGET, ORIGINAL), (OTHER, RESIGNED)] {
        seed_catalog(
            &api,
            &fake,
            target,
            &[(FLAVOR, &[Artifact::new(APK, bytes).selected_as("app", APK)])],
        )
        .await;
        assert_downloads(
            &api,
            &format!("/build/{target}/_repository"),
            BOB,
            &[(APK, bytes)],
        )
        .await;
    }
    let path = format!("{REPOSITORY}/{APK}");
    fake.set_file(target, None, APK.parse().expect("filename"), RESIGNED);
    api.call(Method::GET, &path, Some(BOB), "")
        .await
        .assert_backend_error(StatusCode::NOT_FOUND, &format!("no such binary '{APK}'"));

    seed_catalog(
        &api,
        &fake,
        TARGET,
        &[(
            FLAVOR,
            &[Artifact::new(APK, RESIGNED).selected_as("app", APK)],
        )],
    )
    .await;
    assert_downloads(&api, REPOSITORY, BOB, &[(APK, RESIGNED)]).await;
    api.close().await;
}

#[tokio::test]
async fn streams_repository_and_package_cpio_with_requested_filters() {
    let (api, fake) = fixture().await;
    let target: Prpa = TARGET.parse().expect("build target");
    let package: MultibuildName = FLAVOR.parse().expect("flavor");
    const A: &[u8] = b"package\x80";
    const B: &[u8] = b"repository\xff";
    seed_catalog(
        &api,
        &fake,
        TARGET,
        &[(
            FLAVOR,
            &[
                Artifact::new("x.rpm", A).selected_as("a", "a.rpm"),
                Artifact::new("y.pkg.tar.zst", B).selected_as("b", "b.pkg.tar.zst"),
            ],
        )],
    )
    .await;

    let repository = get_range(
        &api,
        &format!("{REPOSITORY}?view=cpio&binary=b&binary=a&binary=b&binary=missing&module=m"),
        "bytes=1-3",
    )
    .await;
    assert_cpio(
        &repository,
        &[
            ("b.pkg.tar.zst", B),
            ("a.rpm", A),
            ("b.pkg.tar.zst", B),
            (".errors", b"missing: not available\n"),
        ],
    );

    let selected_package = api
        .call(
            Method::GET,
            &format!("{PACKAGE}?view=cpio&binary=x.rpm&binary=unknown.rpm&module=m"),
            Some(BOB),
            "",
        )
        .await;
    assert_cpio(&selected_package, &[("x.rpm", A)]);

    for (path, members) in [
        (REPOSITORY, [("a.rpm", A), ("b.pkg.tar.zst", B)]),
        (PACKAGE, [("x.rpm", A), ("y.pkg.tar.zst", B)]),
    ] {
        let response = api
            .call(Method::GET, &format!("{path}?view=cpio"), Some(BOB), "")
            .await;
        assert_cpio(&response, &members);
    }

    assert_eq!(
        fake.repository_cpio_calls(),
        [
            RepositoryCpioCall {
                target: target.clone(),
                binaries: ["b", "a", "b", "missing"].map(str::to_owned).into(),
                modules: vec!["m".to_owned()],
            },
            RepositoryCpioCall {
                target: target.clone(),
                binaries: ["a", "b"].map(str::to_owned).into(),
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

async fn protect_app(api: &SourceApi) {
    api.call(Method::GET, "/source", Some(ALICE), "")
        .await
        .assert_api_xml(StatusCode::OK, "directory.xsd");
    api.call(
        Method::PUT,
        "/source/Core/app/_meta",
        Some(ADMIN),
        r#"<package><sourceaccess><disable/></sourceaccess><person userid="alice" role="reader"/></package>"#,
    )
    .await
    .assert_ok();
}

fn repository_cpio_query_len<'a>(
    binaries: impl IntoIterator<Item = &'a str>,
    modules: &[&str],
) -> usize {
    form_urlencoded::Serializer::new(String::new())
        .append_pair("view", "cpio")
        .extend_pairs(binaries.into_iter().map(|name| ("binary", name)))
        .extend_pairs(modules.iter().map(|&name| ("module", name)))
        .finish()
        .len()
}

#[tokio::test]
async fn package_batches_sort_and_deduplicate_across_shard_requests() {
    let (api, fake) = fixture().await;
    protect_app(&api).await;
    let names: Vec<_> = (0..70).map(|i| format!("part-{i:02}.deb")).collect();
    let mut files: Vec<_> = names
        .iter()
        .map(|name| Artifact::new(name, b"part"))
        .collect();
    files.push(Artifact::new(DDEB, b"private"));
    seed_catalog(&api, &fake, TARGET, &[(FLAVOR, &files)]).await;
    let expected: Vec<_> = names
        .iter()
        .map(|name| (name.as_str(), b"part".as_slice()))
        .collect();
    let mut filters = format!("&binary={DDEB}&binary={}", names[0]);
    for name in names.iter().rev() {
        filters.push_str("&binary=");
        filters.push_str(name);
    }
    for query in ["", filters.as_str()] {
        assert_archive(&api, PACKAGE, BOB, query, &expected).await;
    }
    api.close().await;
}

#[tokio::test]
async fn large_repository_cpio_batches_all_and_source_filtered_selections() {
    const COUNT: usize = 4102;
    const SOURCE: [usize; 3] = [63, 2048, 4096];
    const MISSING: [usize; 3] = [0, 2049, 4098];
    const PAYLOADS: [&[u8]; 3] = [b"rpm\xed", b"rpm\x00data", b"rpm\xffpayload"];
    const MODULES: &[&str] = &["m+n", "plain"];
    const MAX_BATCH_NAMES: usize = 64;
    const MAX_BATCH_QUERY: usize = 32 * 1024;

    let (api, fake) = fixture().await;
    protect_app(&api).await;
    let target: Prpa = TARGET.parse().expect("target");
    // Long selectors stress encoding independently of the name count. Short
    // selectors later in the archive still need batching by count.
    let long_suffix = "+".repeat(180);
    let package_names: Vec<_> = (0..COUNT)
        .map(|index| {
            let suffix = if index < COUNT / 2 {
                long_suffix.as_str()
            } else {
                ""
            };
            format!("archive-package-{index:04}{suffix}")
        })
        .collect();
    let filenames: Vec<_> = (0..COUNT)
        .map(|index| {
            // Reverse filename order so ordering by alias rather than package
            // name cannot accidentally produce the expected archive.
            let ordinal = COUNT - index - 1;
            let suffix = if SOURCE.contains(&index) {
                ".ddeb"
            } else {
                ".rpm"
            };
            format!("artifact-{ordinal:04}{suffix}")
        })
        .collect();
    let payload = |index| {
        if SOURCE.contains(&index) {
            b"restricted-source\xff"
        } else {
            PAYLOADS[index % PAYLOADS.len()]
        }
    };
    let artifacts: Vec<_> = (0..COUNT)
        .rev()
        .map(|index| {
            let name = filenames[index].as_str();
            Artifact::new(name, payload(index)).selected_as(&package_names[index], name)
        })
        .collect();
    seed_catalog(&api, &fake, TARGET, &[(FLAVOR, &artifacts)]).await;

    let errors: String = MISSING
        .into_iter()
        .map(|index| {
            fake.remove_repository_file(
                target.clone(),
                filenames[index].parse().expect("missing alias"),
            );
            format!("{}: not available\n", package_names[index])
        })
        .collect();

    for (token, source_access) in [(ALICE, true), (BOB, false)] {
        let selected: Vec<_> = (0..COUNT)
            .filter(|index| source_access || !SOURCE.contains(index))
            .collect();
        let names = || selected.iter().map(|&index| package_names[index].as_str());
        assert!(selected.len() >= 4096);
        assert!(repository_cpio_query_len(names(), MODULES) > 64 * 1024);

        let mut expected: Vec<_> = selected
            .iter()
            .filter(|index| !MISSING.contains(index))
            .map(|&index| (filenames[index].as_str(), payload(index)))
            .collect();
        expected.push((".errors", errors.as_bytes()));
        assert_archive(
            &api,
            REPOSITORY,
            token,
            "&module=m%2Bn&module=plain",
            &expected,
        )
        .await;

        let calls = fake.take_repository_cpio_calls();
        for call in &calls {
            assert_eq!(call.target, target);
            assert_eq!(call.modules, MODULES);
            assert!(
                (1..=MAX_BATCH_NAMES).contains(&call.binaries.len()),
                "repository shard calls must use bounded explicit selections"
            );
            assert!(
                repository_cpio_query_len(call.binaries.iter().map(String::as_str), MODULES)
                    <= MAX_BATCH_QUERY,
                "repository shard query exceeds the encoded byte budget"
            );
        }
        assert!(
            calls
                .iter()
                .flat_map(|call| call.binaries.iter().map(String::as_str))
                .eq(names()),
            "repository shard calls changed the authorized selection (source access: {source_access})"
        );
    }
    api.close().await;
}

#[tokio::test]
async fn package_lists_downloads_and_archives_share_source_access_filtering() {
    const DEBIAN: &str = "/build/Core/standard/x86_64/app:debian";
    const PARTIAL_DEBIAN: &str = "/build/Core/standard/x86_64/app:debian-partial";
    const ORPHAN: &str = "/build/Core/standard/x86_64/app:orphan";
    const DEB: (&str, &[u8]) = ("app_1-1_amd64.deb", b"Debian package");
    const BUILDENV: (&str, &[u8]) = ("_buildenv", b"<buildenv><arch>x86_64</arch></buildenv>");
    const STATISTICS: (&str, &[u8]) = ("_statistics", b"<statistics><time>12</time></statistics>");
    const DDEB_BYTES: &[u8] = b"debug file without an accompanying dsc";
    const SIGNATURE: &str = "app-1-1-x86_64.pkg.tar.zst.sig";
    let (api, fake) = fixture().await;
    protect_app(&api).await;

    let mut all: Vec<_> = PUBLIC_FILES.iter().chain(SOURCE_FILES).copied().collect();
    all.sort_unstable_by_key(|&(name, _)| name);
    let mut public = PUBLIC_FILES.to_vec();
    public.sort_unstable_by_key(|&(name, _)| name);
    let public_debian: &[(&str, &[u8])] = &[
        ("_modulemd.yaml", b"module metadata"),
        ("app.appdata.xml", b"<component/>"),
        DEB,
    ];
    let hidden_debian: &[(&str, &[u8])] = &[
        BUILDENV,
        STATISTICS,
        DEBIAN_SOURCE,
        ("manifest.txt", b"not in the Debian allowlist"),
    ];
    let mut debian: Vec<_> = public_debian.iter().chain(hidden_debian).copied().collect();
    debian.sort_unstable_by_key(|&(name, _)| name);
    let partial_debian = [BUILDENV, DEBIAN_SOURCE, DEB];
    let artifacts = |files: &[(&'static str, &'static [u8])]| -> Vec<_> {
        files
            .iter()
            .map(|&(name, data)| Artifact::new(name, data))
            .collect()
    };
    seed_catalog(
        &api,
        &fake,
        TARGET,
        &[
            (FLAVOR, &artifacts(&all)),
            ("app:debian", &artifacts(&debian)),
            ("app:debian-partial", &artifacts(&partial_debian)),
            ("app:orphan", &[Artifact::new(DDEB, DDEB_BYTES)]),
        ],
    )
    .await;

    for (token, files) in [(BOB, public.as_slice()), (ALICE, all.as_slice())] {
        assert_inventory(&api, PACKAGE, token, files).await;
        assert_downloads(&api, PACKAGE, token, files).await;
        assert_archive(&api, PACKAGE, token, "", files).await;
    }

    let (signature, signature_bytes) = PUBLIC_FILES
        .iter()
        .copied()
        .find(|&(name, _)| name == SIGNATURE)
        .expect("final signature artifact");
    assert_archive(
        &api,
        PACKAGE,
        BOB,
        &format!("&binary=app-debuginfo-1-1.x86_64.rpm&binary={signature}&binary=app-1-1-x86_64.pkg.tar.gz.sig"),
        &[(signature, signature_bytes)],
    )
    .await;
    let calls = fake.package_cpio_calls();
    let mut default_filters: Vec<_> = calls[0].binaries.iter().map(|name| name.as_str()).collect();
    default_filters.sort_unstable();
    assert_eq!(
        default_filters,
        public.iter().map(|&(name, _)| name).collect::<Vec<_>>()
    );
    assert_eq!(
        calls[2].binaries,
        [signature.parse::<FileName>().expect("signature filename")]
    );
    assert!(
        calls.iter().all(|call| call.package.as_str() == FLAVOR),
        "package reads must fetch the complete flavor"
    );

    for &(name, _) in SOURCE_FILES {
        api.call(Method::GET, &format!("{PACKAGE}/{name}"), Some(BOB), "")
            .await
            .assert_backend_error(
                StatusCode::NOT_FOUND,
                &format!("{name}: No such file or directory"),
            );
    }
    assert_inventory(&api, ORPHAN, BOB, &[]).await;
    assert_archive(&api, ORPHAN, BOB, "", &[]).await;
    assert_archive(&api, ORPHAN, BOB, &format!("&binary={DDEB}"), &[]).await;
    assert_archive(&api, PACKAGE, BOB, "&binary=app-1-1.src.rpm", &[]).await;
    assert_eq!(
        fake.package_cpio_calls().len(),
        calls.len(),
        "empty allowed selections reached the shard"
    );
    api.call(Method::GET, &format!("{ORPHAN}/{DDEB}"), Some(BOB), "")
        .await
        .assert_backend_error(
            StatusCode::NOT_FOUND,
            &format!("{DDEB}: No such file or directory"),
        );
    assert_downloads(&api, ORPHAN, ALICE, &[(DDEB, DDEB_BYTES)]).await;

    assert_inventory(&api, DEBIAN, BOB, public_debian).await;
    assert_archive(&api, DEBIAN, BOB, "", public_debian).await;
    let metadata_selectors = format!("&binary={}&binary={}", BUILDENV.0, STATISTICS.0);
    assert_archive(&api, DEBIAN, BOB, &metadata_selectors, &[]).await;
    assert_archive(
        &api,
        DEBIAN,
        BOB,
        &format!("&binary={}{metadata_selectors}", DEB.0),
        &[DEB],
    )
    .await;
    for &(name, _) in hidden_debian {
        api.call(Method::GET, &format!("{DEBIAN}/{name}"), Some(BOB), "")
            .await
            .assert_backend_error(
                StatusCode::NOT_FOUND,
                &format!("{name}: No such file or directory"),
            );
    }

    assert_inventory(&api, DEBIAN, ALICE, &debian).await;
    assert_downloads(&api, DEBIAN, ALICE, &[DEBIAN_SOURCE, BUILDENV, STATISTICS]).await;
    assert_archive(&api, DEBIAN, ALICE, "", &debian).await;

    assert_inventory(&api, PARTIAL_DEBIAN, ALICE, &partial_debian).await;
    assert_archive(&api, PARTIAL_DEBIAN, ALICE, "", &partial_debian).await;
    let (missing, _) = STATISTICS;
    api.call(
        Method::GET,
        &format!("{PARTIAL_DEBIAN}/{missing}"),
        Some(ALICE),
        "",
    )
    .await
    .assert_backend_error(
        StatusCode::NOT_FOUND,
        &format!("{missing}: No such file or directory"),
    );
    assert_archive(
        &api,
        PARTIAL_DEBIAN,
        ALICE,
        &format!("&binary={missing}"),
        &[],
    )
    .await;
    api.close().await;
}

#[tokio::test]
async fn project_reader_can_download_restricted_debian_source_as_maintainer() {
    const META: &str = "/source/Debian/_meta";
    const PACKAGE: &str = "/build/Debian/standard/x86_64/app";
    const DEB: (&str, &[u8]) = ("app_1-1_amd64.deb", b"Debian package");
    let (api, fake) = fixture().await;
    api.call(Method::GET, "/source", Some(ALICE), "")
        .await
        .assert_api_xml(StatusCode::OK, "directory.xsd");
    api.call(
        Method::PUT,
        META,
        Some(ADMIN),
        r#"<project>
            <title>Debian builds</title>
            <description>Project-level source access</description>
            <person userid="alice" role="maintainer"/>
            <person userid="alice" role="reader"/>
            <repository name="standard"><arch>x86_64</arch></repository>
        </project>"#,
    )
    .await
    .assert_ok();
    api.call(
        Method::PUT,
        "/source/Debian/app/_meta",
        Some(ADMIN),
        "<package/>",
    )
    .await
    .assert_ok();

    let (source, _) = DEBIAN_SOURCE;
    let artifacts = [DEBIAN_SOURCE, (DDEB, b"Debian debug package"), DEB]
        .map(|(name, bytes)| Artifact::new(name, bytes));
    seed_catalog(
        &api,
        &fake,
        "Debian/standard/x86_64",
        &[("app", &artifacts)],
    )
    .await;
    assert_downloads(&api, PACKAGE, BOB, &[DEBIAN_SOURCE, DEB]).await;

    let response = api.call(Method::GET, META, Some(ADMIN), "").await;
    response.assert_api_xml(StatusCode::OK, "project.rng");
    let mut meta: ProjectMeta = xml::from_str(response.text()).expect("project metadata");
    meta.children.insert(
        0,
        ProjectChild::SourceAccess(FlagSet {
            rules: vec![FlagRule::Disable(Default::default())],
        }),
    );
    let restricted = xml::to_string(&meta).expect("disable project source access");
    api.call(Method::PUT, META, Some(ADMIN), restricted)
        .await
        .assert_ok();

    let source_path = format!("{PACKAGE}/{source}");
    api.call(Method::GET, &source_path, Some(BOB), "")
        .await
        .assert_backend_error(
            StatusCode::NOT_FOUND,
            &format!("{source}: No such file or directory"),
        );
    assert_downloads(&api, PACKAGE, ALICE, &[DEBIAN_SOURCE]).await;
    api.call(
        Method::GET,
        &format!("{PACKAGE}/missing.dsc"),
        Some(ALICE),
        "",
    )
    .await
    .assert_status(StatusCode::NOT_FOUND);

    assert_inventory(&api, PACKAGE, BOB, &[DEB]).await;
    assert_archive(&api, PACKAGE, BOB, "", &[DEB]).await;
    assert_archive(
        &api,
        PACKAGE,
        BOB,
        &format!("&binary={source}&binary={DDEB}&binary={}", DEB.0),
        &[DEB],
    )
    .await;
    assert_downloads(&api, PACKAGE, BOB, &[DEB]).await;

    meta.children.retain(
        |child| !matches!(child, ProjectChild::Person(person) if person.role == LocalRole::Reader),
    );
    let maintainer_only = xml::to_string(&meta).expect("revoke project reader role");
    api.call(Method::PUT, META, Some(ADMIN), maintainer_only)
        .await
        .assert_ok();
    api.call(Method::GET, &source_path, Some(ALICE), "")
        .await
        .assert_backend_error(
            StatusCode::NOT_FOUND,
            &format!("{source}: No such file or directory"),
        );
    api.close().await;
}

#[tokio::test]
async fn repository_filters_the_actual_producer_before_selecting_archive_members() {
    const DEB: &[u8] = b"allowed deb";
    const DEBUG: &[u8] = b"protected debug deb";
    const ZST: &[u8] = b"other producer";
    let (api, fake) = fixture().await;
    protect_app(&api).await;
    seed_catalog(
        &api,
        &fake,
        TARGET,
        &[
            (
                FLAVOR,
                &[Artifact::new("app_1-1_amd64.deb", DEB).selected_as("app-bin", "app-bin.deb")],
            ),
            (
                "app:orphan",
                &[Artifact::new(DDEB, DEBUG).selected_as("app-dbgsym", "app-dbgsym.ddeb")],
            ),
            (
                "other",
                &[Artifact::new("other-1-x86_64.pkg.tar.zst", ZST)
                    .selected_as("other", "other.pkg.tar.zst")],
            ),
        ],
    )
    .await;
    let public = [("app-bin.deb", DEB), ("other.pkg.tar.zst", ZST)];
    let full = [public[0], ("app-dbgsym.ddeb", DEBUG), public[1]];
    for (token, files) in [(BOB, public.as_slice()), (ALICE, full.as_slice())] {
        assert_inventory(&api, REPOSITORY, token, files).await;
        assert_downloads(&api, REPOSITORY, token, files).await;
        assert_archive(&api, REPOSITORY, token, "", files).await;
    }
    let file_calls = fake.repository_file_calls().len();
    for requested in ["app-dbgsym", "app-dbgsym.ddeb"] {
        api.call(
            Method::GET,
            &format!("{REPOSITORY}/{requested}"),
            Some(BOB),
            "",
        )
        .await
        .assert_backend_error(
            StatusCode::NOT_FOUND,
            &format!("no such binary '{requested}'"),
        );
    }
    assert_eq!(
        fake.repository_file_calls().len(),
        file_calls,
        "hidden members reached the shard"
    );

    assert_archive(
        &api,
        REPOSITORY,
        BOB,
        "&binary=other&binary=app-dbgsym&binary=app-bin&binary=other&binary=missing&module=m&module=n",
        &[
            public[1],
            public[0],
            public[1],
            (".errors", b"missing: not available\n"),
        ],
    )
    .await;
    assert_archive(&api, REPOSITORY, BOB, "&binary=app-dbgsym", &[]).await;
    let target: Prpa = TARGET.parse().expect("target");
    assert_eq!(
        fake.repository_cpio_calls(),
        [
            RepositoryCpioCall {
                target: target.clone(),
                binaries: ["app-bin", "other"].map(str::to_owned).into(),
                modules: Vec::new(),
            },
            RepositoryCpioCall {
                target: target.clone(),
                binaries: ["app-bin", "app-dbgsym", "other"].map(str::to_owned).into(),
                modules: Vec::new(),
            },
            RepositoryCpioCall {
                target,
                binaries: ["other", "app-bin", "other", "missing"]
                    .map(str::to_owned)
                    .into(),
                modules: ["m", "n"].map(str::to_owned).into(),
            },
        ]
    );
    api.close().await;
}

#[tokio::test]
async fn cpio_requires_download_permission_and_a_visible_known_target() {
    let (api, fake) = fixture().await;
    const BYTES: &[u8] = b"restricted binary";
    seed_catalog(
        &api,
        &fake,
        "Restricted/standard/x86_64",
        &[(
            "app",
            &[Artifact::new("x.rpm", BYTES).selected_as("x", "x.rpm")],
        )],
    )
    .await;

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
        assert_inventory(
            &api,
            &format!("{RESTRICTED}/{package}"),
            BOB,
            &[("x.rpm", BYTES)],
        )
        .await;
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
        assert_cpio(&response, &[("x.rpm", BYTES)]);
    }
    let empty = api
        .call(
            Method::GET,
            &format!("{REPOSITORY}?view=cpio"),
            Some(BOB),
            "",
        )
        .await;
    assert_cpio(&empty, &[]);
    api.close().await;
}

#[tokio::test]
async fn cpio_rejects_invalid_binary_and_module_names() {
    let (api, fake) = fixture().await;
    for path in [REPOSITORY, PACKAGE] {
        api.call(Method::GET, &format!("{path}/..%2Fx.rpm"), Some(BOB), "")
            .await
            .assert_error(StatusCode::BAD_REQUEST, "invalid_file_name_error");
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
        &format!("{BUILDCONFIG}?path=Other/standard&path=Core/x&path=Other/standard"),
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
                    "Other/standard".parse().expect("repeated path entry"),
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
