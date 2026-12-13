#![cfg(feature = "testing")]

use std::time::Duration;

use obsr_db::build::binaries::{
    Binary, BinaryDeps, BinaryFile, BinaryKind, BinaryOrigin, BinaryPackage, BinaryRepository,
    FullChange, FullEntry, PgBinaries,
};
use obsr_db::build::{BuildError, Target};
use obsr_db::testing::TestDb;
use obsr_model::types::{Attempt, FileName, JobId, Producer};
use sqlx::PgConnection;
use time::OffsetDateTime;

async fn fixture() -> (TestDb, Target, i64) {
    let db = TestDb::start().await;
    let repos: Vec<i64> = sqlx::query_scalar(
        "WITH shards AS (
             INSERT INTO storage_shards (kind, name, internal_url, external_url)
             VALUES ('src', 'source', 'http://src.test', 'https://src.test'),
                    ('repo', 'results', 'http://repo.test', 'https://repo.test')
             RETURNING id, kind
         ), project AS (
             INSERT INTO projects (name, src_shard_id, repo_shard_id)
             SELECT 'Test', s.id, r.id FROM shards s, shards r WHERE s.kind = 'src' AND r.kind = 'repo'
             RETURNING id
         )
         INSERT INTO repositories (project_id, name)
         SELECT id, name FROM project CROSS JOIN (VALUES ('standard'), ('updates')) AS t(name)
         RETURNING id",
    )
    .fetch_all(db.db().pool())
    .await
    .expect("create repositories");
    let target = Target {
        repository_id: repos[0],
        arch: "x86_64".parse().expect("valid arch"),
    };
    (db, target, repos[1])
}

fn file(name: &str, kind: BinaryKind) -> BinaryFile {
    BinaryFile {
        filename: name.parse().expect("valid filename"),
        kind,
        sha256: "4321432143214321432143214321432143214321432143214321432143214321"
            .parse()
            .expect("valid sha256"),
        size: 3241,
        mtime: OffsetDateTime::from_unix_timestamp(1_701_234_567).expect("valid mtime"),
        origin: BinaryOrigin::Job {
            id: JobId::new(11),
            attempt: Attempt::new(2),
        },
    }
}

fn package_file() -> BinaryFile {
    named_package_file("example-1.0-2.noarch.rpm", "example")
}

fn named_package_file(filename: &str, name: &str) -> BinaryFile {
    package_file_with_header(filename, name, "1.0", "noarch")
}

fn package_file_with_header(filename: &str, name: &str, version: &str, arch: &str) -> BinaryFile {
    file(
        filename,
        BinaryKind::Package(Box::new(BinaryPackage {
            name: name.to_owned(),
            epoch: 4,
            version: version.to_owned(),
            release: "2".to_owned(),
            arch: arch.parse().expect("valid binary arch"),
            hdrmd5: "ab00ab00ab00ab00ab00ab00ab00ab00"
                .parse()
                .expect("valid hdrmd5"),
            deps: BinaryDeps {
                provides: vec![format!("{name} = 4:{version}-2")],
                requires: vec!["/bin/sh".to_owned()],
                source: Some(format!("{name}-{version}-2.src.rpm")),
                ..BinaryDeps::default()
            },
        })),
    )
}

fn full_entry(name: &str, binary_id: i64) -> FullEntry {
    FullEntry {
        name: name.parse().expect("valid full name"),
        binary_id,
    }
}

async fn index_files(
    tx: &mut sqlx::PgTransaction<'_>,
    target: &Target,
    producer: &Producer,
    files: &[BinaryFile],
) -> Vec<Binary> {
    PgBinaries
        .replace_package_results(tx, target, producer, files, None)
        .await
        .expect("index files");
    PgBinaries
        .list_package(tx, target, producer)
        .await
        .expect("list indexed files")
}

#[tokio::test]
async fn find_file_matches_only_the_exact_target_producer_and_filename() {
    let (db, target, other_repo) = fixture().await;
    let mut tx = db.db().pool().begin().await.expect("begin import");
    let package = "example".parse().expect("valid producer");
    let mut app = named_package_file("app-1-1.x86_64.rpm", "app");
    let builds = index_files(&mut tx, &target, &package, std::slice::from_ref(&app)).await;
    app.origin = BinaryOrigin::Upload;
    let mut other = named_package_file("other-1-1.noarch.rpm", "other");
    other.origin = BinaryOrigin::Upload;
    let uploads = index_files(&mut tx, &target, &Producer::Volatile, &[app, other]).await;

    // None of these files has been selected for `:full`.
    for expected in [&builds[0], &uploads[0], &uploads[1]] {
        let found = PgBinaries
            .find_file(&mut tx, &target, &expected.package, &expected.file.filename)
            .await
            .expect("look up indexed file");
        assert_eq!(found.as_ref(), Some(expected));
    }

    let other_target = Target {
        repository_id: other_repo,
        ..target.clone()
    };
    let other_arch = Target {
        arch: "aarch64".parse().expect("valid arch"),
        ..target.clone()
    };
    let missing = "missing.rpm".parse().expect("valid filename");
    let filename = &builds[0].file.filename;
    for (scope, name) in [
        (&target, &uploads[1].file.filename),
        (&other_target, filename),
        (&other_arch, filename),
        (&target, &missing),
    ] {
        assert_eq!(
            PgBinaries
                .find_file(&mut tx, scope, &package, name)
                .await
                .expect("look up absent file"),
            None
        );
    }
}

#[tokio::test]
async fn listed_name_shows_upload_filenames_and_full_names_for_builds() {
    let (db, target, _) = fixture().await;
    let mut tx = db.db().pool().begin().await.expect("begin import");
    let mut rpm = named_package_file("compat-alt-b-1-1.noarch.rpm", "compat-alt-b");
    rpm.origin = BinaryOrigin::Upload;
    let uploads = index_files(&mut tx, &target, &Producer::Volatile, &[rpm]).await;
    let package = "example".parse().expect("valid producer");
    let deb = named_package_file("app_1.0-1_amd64.deb", "app");
    let builds = index_files(&mut tx, &target, &package, &[deb]).await;
    PgBinaries
        .set_full_entries(
            &mut tx,
            &target,
            &[
                full_entry("compat-alt-b.rpm", uploads[0].id),
                full_entry("app.deb", builds[0].id),
            ],
            2,
        )
        .await
        .expect("select both files");
    let entries = PgBinaries
        .list_full(&mut tx, &target)
        .await
        .expect("list selected files");
    assert_eq!(entries[0].listed_name().as_str(), "app.deb");
    assert_eq!(entries[1].name.as_str(), "compat-alt-b.rpm");
    assert_eq!(
        entries[1].listed_name().as_str(),
        "compat-alt-b-1-1.noarch.rpm"
    );
}

async fn full_rows(conn: &mut PgConnection, target: &Target) -> Vec<(String, i64, String)> {
    sqlx::query_as(
        "SELECT name, binary_id, xmin::text FROM binary_full_entries
         WHERE repository_id = $1 AND arch = $2 ORDER BY name",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .fetch_all(conn)
    .await
    .expect("read selected names, IDs and tuple versions")
}

async fn wait_until_blocked(observer: &mut PgConnection, pid: i32) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let blocked: bool = sqlx::query_scalar("SELECT cardinality(pg_blocking_pids($1)) > 0")
                .bind(pid)
                .fetch_one(&mut *observer)
                .await
                .expect("observe competing writer");
            if blocked {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("second writer must wait for the first");
}

#[tokio::test]
async fn replacement_invalidates_full_entries_and_advances_generation_atomically() {
    let (db, target, _) = fixture().await;
    let pool = db.db().pool();
    let package = "example:flavor".parse().expect("valid multibuild name");
    let chosen: FileName = "selected.rpm".parse().expect("valid full name");
    let names = [
        chosen.clone(),
        "missing.rpm".parse().expect("valid full name"),
    ];
    let files = [file("_statistics", BinaryKind::Other), package_file()];
    let mut writer = pool.begin().await.expect("begin import");
    let mut reader = pool.acquire().await.expect("open independent reader");

    assert_eq!(
        PgBinaries
            .replace_package_results(&mut writer, &target, &package, &files, Some(0))
            .await
            .expect("index initial package"),
        1
    );
    let indexed = PgBinaries
        .list_package(&mut writer, &target, &package)
        .await
        .expect("list package artifacts");
    assert!(indexed.iter().map(|row| &row.file).eq(files.iter()));
    assert_eq!(
        PgBinaries
            .set_full_entries(
                &mut writer,
                &target,
                &[FullEntry {
                    name: chosen.clone(),
                    binary_id: indexed[1].id,
                }],
                1,
            )
            .await
            .expect("select package entry"),
        2
    );
    assert_eq!(
        PgBinaries
            .full_generation(&mut reader, &target)
            .await
            .expect("read before commit"),
        0
    );
    writer.commit().await.expect("commit import");

    let resolved = PgBinaries
        .resolve_full(&mut reader, &target, &names)
        .await
        .expect("resolve chosen file and miss absent name");
    assert_eq!(resolved.len(), 1);
    assert_eq!(resolved[0].name, chosen);
    assert_eq!(resolved[0].binary, indexed[1]);

    let mut writer = pool.begin().await.expect("begin replacement");
    assert_eq!(
        PgBinaries
            .replace_package_results(&mut writer, &target, &package, &[], Some(2))
            .await
            .expect("remove old results"),
        3
    );
    assert_eq!(
        PgBinaries
            .resolve_full(&mut reader, &target, &names)
            .await
            .expect("read existing entry during replacement"),
        resolved
    );
    writer.commit().await.expect("commit removal");
    assert!(
        PgBinaries
            .resolve_full(&mut reader, &target, &names)
            .await
            .expect("read after cascade")
            .is_empty()
    );
    assert!(
        PgBinaries
            .list_package(&mut reader, &target, &package)
            .await
            .expect("list replaced files")
            .is_empty()
    );

    let stale_entry = FullEntry {
        name: chosen,
        binary_id: indexed[1].id,
    };
    let mut writer = pool.begin().await.expect("begin stale full replacement");
    let result = PgBinaries
        .set_full_entries(&mut writer, &target, std::slice::from_ref(&stale_entry), 3)
        .await;
    assert!(
        matches!(result, Err(BuildError::Conflict)),
        "selecting a replaced binary ID must conflict: {result:?}"
    );
    writer.rollback().await.expect("undo rejected replacement");

    let mut writer = pool.begin().await.expect("begin stale full update");
    let result = PgBinaries
        .update_full_entries(&mut writer, &target, &[FullChange::Select(stale_entry)], 3)
        .await;
    assert!(
        matches!(result, Err(BuildError::Conflict)),
        "updating a selection to a replaced binary ID must conflict: {result:?}"
    );
    writer.rollback().await.expect("undo rejected update");
    assert_eq!(
        PgBinaries
            .full_generation(&mut reader, &target)
            .await
            .expect("read committed removal generation"),
        3
    );
}

#[tokio::test]
async fn list_full_returns_only_target_selections_in_bytewise_name_order() {
    let (db, target, other_repo) = fixture().await;
    let pool = db.db().pool();
    let mut reader = pool.acquire().await.expect("open reader");
    assert!(
        PgBinaries
            .list_full(&mut reader, &target)
            .await
            .expect("list an empty target")
            .is_empty()
    );

    let other_target = Target {
        repository_id: other_repo,
        arch: target.arch.clone(),
    };
    let package = "source".parse().expect("valid package");
    let files = [file("_statistics", BinaryKind::Other), package_file()];
    for (build_target, names) in [
        (&target, &["a.rpm", "B.rpm"][..]),
        (&other_target, &["other.rpm"][..]),
    ] {
        let mut tx = pool.begin().await.expect("begin import");
        let generation = PgBinaries
            .replace_package_results(&mut tx, build_target, &package, &files, Some(0))
            .await
            .expect("index package files");
        let binaries = PgBinaries
            .list_package(&mut tx, build_target, &package)
            .await
            .expect("read indexed files");
        let entries: Vec<_> = names
            .iter()
            .zip(&binaries)
            .map(|(name, binary)| full_entry(name, binary.id))
            .collect();
        PgBinaries
            .set_full_entries(&mut tx, build_target, &entries, generation)
            .await
            .expect("select target entries");
        tx.commit().await.expect("commit target entries");
    }

    let listed = PgBinaries
        .list_full(&mut reader, &target)
        .await
        .expect("list selected entries");
    assert!(
        listed
            .iter()
            .map(|entry| entry.name.as_str())
            .eq(["B.rpm", "a.rpm"])
    );
    let names = ["a.rpm", "B.rpm", "other.rpm"].map(|name| name.parse().expect("valid full name"));
    assert_eq!(
        listed,
        PgBinaries
            .resolve_full(&mut reader, &target, &names)
            .await
            .expect("resolve names against the same target")
    );
    drop(reader);
    db.close().await;
}

#[tokio::test]
async fn list_by_names_matches_package_headers_across_source_packages() {
    let (db, target, other_repo) = fixture().await;
    let pool = db.db().pool();
    let valid: bool = sqlx::query_scalar(
        "SELECT indisvalid FROM pg_index
         WHERE indexrelid = 'binaries_package_name_idx'::regclass AND indrelid = 'binaries'::regclass",
    )
    .fetch_one(pool)
    .await
    .expect("find package-name lookup index");
    assert!(valid, "package-name lookup index must be valid");

    let alpha = "alpha".parse().expect("valid package");
    let zeta = "zeta:flavor".parse().expect("valid multibuild name");
    let mut tx = pool.begin().await.expect("begin target import");
    PgBinaries
        .replace_package_results(
            &mut tx,
            &target,
            &zeta,
            &[named_package_file("a.rpm", "example")],
            None,
        )
        .await
        .expect("index a flavor producing the requested header name");
    PgBinaries
        .replace_package_results(
            &mut tx,
            &target,
            &alpha,
            &[
                named_package_file("z.rpm", "example"),
                file("example", BinaryKind::Other),
                named_package_file("a.rpm", "second"),
                named_package_file("unrelated.rpm", "unrelated"),
            ],
            None,
        )
        .await
        .expect("index a package producing matching and unrelated files");
    tx.commit().await.expect("commit target results");

    for other_target in [
        Target {
            repository_id: other_repo,
            arch: target.arch.clone(),
        },
        Target {
            repository_id: target.repository_id,
            arch: "aarch64".parse().expect("valid arch"),
        },
    ] {
        let mut tx = pool.begin().await.expect("begin another target import");
        PgBinaries
            .replace_package_results(&mut tx, &other_target, &alpha, &[package_file()], None)
            .await
            .expect("index the same header name on another target");
        tx.commit().await.expect("commit other target results");
    }

    let mut tx = pool.begin().await.expect("begin lookup");
    let matches = PgBinaries
        .list_by_names(&mut tx, &target, &["example", "second", "example", ""])
        .await
        .expect("read matching packages without duplicating repeated names");
    assert!(
        matches
            .iter()
            .map(|binary| (binary.package.as_str(), binary.file.filename.as_str()))
            .eq([
                ("alpha", "a.rpm"),
                ("alpha", "z.rpm"),
                ("zeta:flavor", "a.rpm")
            ]),
        "unexpected matching files: {matches:?}"
    );
    assert!(
        PgBinaries
            .list_by_names(&mut tx, &target, &["missing"])
            .await
            .expect("missing header name is not an error")
            .is_empty()
    );

    sqlx::query("SELECT 1 / 0")
        .execute(&mut *tx)
        .await
        .expect_err("abort the transaction to detect unexpected queries");
    assert!(
        PgBinaries
            .list_by_names(&mut tx, &target, &[])
            .await
            .expect("an empty request must not query PostgreSQL")
            .is_empty()
    );
    assert!(matches!(
        PgBinaries
            .list_by_names(&mut tx, &target, &["example", "bad\0name"])
            .await,
        Err(BuildError::InvalidInput)
    ));
    tx.rollback().await.expect("finish aborted transaction");
    db.close().await;
}

#[tokio::test]
async fn resolve_full_by_package_name_returns_only_the_selected_binary() {
    const NAME: &str = "compat-alt-b";
    const SELECTED_FILE: &str = "compat-alt-b-1.0-2.x86_64.rpm";

    let (db, target, _) = fixture().await;
    let mut tx = db.db().pool().begin().await.expect("begin import");
    let producer = "source".parse().expect("valid producer");
    let builds = index_files(
        &mut tx,
        &target,
        &producer,
        &[
            package_file_with_header("compat-alt-b-1.0-2.src.rpm", NAME, "1.0", "src"),
            package_file_with_header("compat-alt-b-0.9-2.x86_64.rpm", NAME, "0.9", "x86_64"),
            package_file_with_header(SELECTED_FILE, NAME, "1.0", "x86_64"),
        ],
    )
    .await;
    let other_producer = "other-source".parse().expect("valid producer");
    index_files(
        &mut tx,
        &target,
        &other_producer,
        &[named_package_file("compat-alt-b-1.0-2.noarch.rpm", NAME)],
    )
    .await;
    let mut upload =
        package_file_with_header("compat-alt-b-3.0-2.noarch.rpm", NAME, "3.0", "noarch");
    upload.origin = BinaryOrigin::Upload;
    index_files(&mut tx, &target, &Producer::Volatile, &[upload]).await;

    let winner = builds
        .iter()
        .find(|build| build.file.filename.as_str() == SELECTED_FILE)
        .expect("find the binary chosen for :full");
    PgBinaries
        .set_full_entries(
            &mut tx,
            &target,
            &[full_entry("compat-alt-b.rpm", winner.id)],
            3,
        )
        .await
        .expect("select one of the same-name binaries");

    let resolved = PgBinaries
        .resolve_full_by_package_name(&mut tx, &target, NAME)
        .await
        .expect("look up the selected binary by its header name")
        .expect("return the single selection");
    assert_eq!(&resolved.binary, winner);
    assert_eq!(resolved.name.as_str(), "compat-alt-b.rpm");
    assert_eq!(resolved.listed_name().as_str(), "compat-alt-b.rpm");

    tx.rollback().await.expect("finish lookup transaction");
    db.close().await;
}

#[tokio::test]
async fn resolve_full_by_package_name_lists_selected_upload_under_its_original_filename() {
    const UPLOAD_FILENAME: &str = "compat-alt-b-1.0-2.noarch.rpm";

    let (db, target, _) = fixture().await;
    let mut tx = db.db().pool().begin().await.expect("begin import");
    let mut upload = named_package_file(UPLOAD_FILENAME, "compat-alt-b");
    upload.origin = BinaryOrigin::Upload;
    let uploads = index_files(&mut tx, &target, &Producer::Volatile, &[upload]).await;
    PgBinaries
        .set_full_entries(
            &mut tx,
            &target,
            &[full_entry("compat-alt-b.rpm", uploads[0].id)],
            1,
        )
        .await
        .expect("select the upload");

    let resolved = PgBinaries
        .resolve_full_by_package_name(&mut tx, &target, "compat-alt-b")
        .await
        .expect("look up the selected upload by its header name")
        .expect("return the upload selection");
    assert_eq!(resolved.binary, uploads[0]);
    assert_eq!(resolved.name.as_str(), "compat-alt-b.rpm");
    assert_eq!(resolved.listed_name().as_str(), UPLOAD_FILENAME);

    tx.rollback().await.expect("finish lookup transaction");
    db.close().await;
}

#[tokio::test]
async fn resolve_full_by_package_name_uses_a_separate_namespace_from_exact_lookup() {
    let (db, target, _) = fixture().await;
    let mut tx = db.db().pool().begin().await.expect("begin import");
    let producer = "source".parse().expect("valid producer");
    let builds = index_files(
        &mut tx,
        &target,
        &producer,
        &[
            named_package_file("compat-alt-b-1.0-2.noarch.rpm", "compat-alt-b"),
            named_package_file("other-1.0-2.noarch.rpm", "other"),
            named_package_file("other.rpm-1.0-2.noarch.rpm", "other.rpm"),
        ],
    )
    .await;
    PgBinaries
        .set_full_entries(
            &mut tx,
            &target,
            &[
                full_entry("compat-alt-b.rpm", builds[0].id),
                full_entry("other.rpm", builds[1].id),
                full_entry("other.rpm.rpm", builds[2].id),
            ],
            1,
        )
        .await
        .expect("select distinct aliases, one of which is another package's header name");

    for (name, exact_match, header_match) in [
        ("compat-alt-b.rpm", &builds[0], None),
        ("other.rpm", &builds[1], Some(&builds[2])),
    ] {
        let full_name = name.parse().expect("valid full name");
        let exact = PgBinaries
            .resolve_full(&mut tx, &target, &[full_name])
            .await
            .expect("look up the exact :full name");
        let [exact] = exact.as_slice() else {
            panic!("expected one exact match for {name}, got {exact:?}");
        };
        assert_eq!(&exact.binary, exact_match, "exact lookup of {name}");

        let by_header = PgBinaries
            .resolve_full_by_package_name(&mut tx, &target, name)
            .await
            .expect("look up by package header name");
        assert_eq!(
            by_header.as_ref().map(|resolved| &resolved.binary),
            header_match,
            "header lookup of {name}"
        );
    }

    tx.rollback().await.expect("finish lookup transaction");
    db.close().await;
}

#[tokio::test]
async fn resolve_full_by_package_name_ignores_files_outside_the_target_package_selections() {
    let (db, target, other_repo) = fixture().await;
    let mut tx = db.db().pool().begin().await.expect("begin import");
    let producer = "source".parse().expect("valid producer");
    let local = index_files(
        &mut tx,
        &target,
        &producer,
        &[
            file("build.log", BinaryKind::Other),
            package_file_with_header("source-only-1.0-2.src.rpm", "source-only", "1.0", "src"),
            named_package_file("unselected-1.0-2.noarch.rpm", "unselected"),
        ],
    )
    .await;
    PgBinaries
        .set_full_entries(&mut tx, &target, &[full_entry("build.log", local[0].id)], 1)
        .await
        .expect("select only the non-package file on the requested target");

    for (other_target, name, filename) in [
        (
            Target {
                repository_id: other_repo,
                arch: target.arch.clone(),
            },
            "other-repository",
            "other-repository.rpm",
        ),
        (
            Target {
                repository_id: target.repository_id,
                arch: "aarch64".parse().expect("valid arch"),
            },
            "other-arch",
            "other-arch.rpm",
        ),
    ] {
        let files = index_files(
            &mut tx,
            &other_target,
            &producer,
            &[named_package_file(filename, name)],
        )
        .await;
        PgBinaries
            .set_full_entries(
                &mut tx,
                &other_target,
                &[full_entry(filename, files[0].id)],
                1,
            )
            .await
            .expect("select the matching package outside the requested target");
    }

    for name in [
        "unknown",
        "source-only",
        "unselected",
        "build.log",
        "other-repository",
        "other-arch",
    ] {
        let resolved = PgBinaries
            .resolve_full_by_package_name(&mut tx, &target, name)
            .await
            .expect("an absent package selection is not an error");
        assert_eq!(resolved, None, "unexpected selection for {name}");
    }

    tx.rollback().await.expect("finish lookup transaction");
    db.close().await;
}

#[tokio::test]
async fn resolve_full_by_package_name_rejects_ambiguous_selections_and_nul() {
    let (db, target, _) = fixture().await;
    let mut tx = db.db().pool().begin().await.expect("begin import");
    let producer = "source".parse().expect("valid producer");
    let builds = index_files(
        &mut tx,
        &target,
        &producer,
        &[
            package_file(),
            package_file_with_header("example-1.0-2.x86_64.rpm", "example", "1.0", "x86_64"),
        ],
    )
    .await;
    PgBinaries
        .set_full_entries(
            &mut tx,
            &target,
            &[
                full_entry("example.rpm", builds[0].id),
                full_entry("example-alt.rpm", builds[1].id),
            ],
            1,
        )
        .await
        .expect("create two selections with the same header name");

    let ambiguous = PgBinaries
        .resolve_full_by_package_name(&mut tx, &target, "example")
        .await;
    assert!(
        matches!(ambiguous, Err(BuildError::InvalidInput)),
        "expected ambiguous selections to be rejected, got {ambiguous:?}"
    );

    sqlx::query("SELECT 1 / 0")
        .execute(&mut *tx)
        .await
        .expect_err("abort the transaction to detect unexpected queries");
    assert_eq!(
        PgBinaries
            .resolve_full_by_package_name(&mut tx, &target, "")
            .await
            .expect("an empty name must not query PostgreSQL"),
        None
    );
    let nul = PgBinaries
        .resolve_full_by_package_name(&mut tx, &target, "example\0other")
        .await;
    assert!(
        matches!(nul, Err(BuildError::InvalidInput)),
        "expected NUL to be rejected before querying PostgreSQL, got {nul:?}"
    );

    tx.rollback().await.expect("finish aborted transaction");
    db.close().await;
}

#[tokio::test]
async fn full_entries_for_another_repository_or_architecture_are_conflicts() {
    let (db, target, other_repo) = fixture().await;
    let pool = db.db().pool();
    let package = "example".parse().expect("valid package");
    let mut tx = pool.begin().await.expect("begin import");
    PgBinaries
        .replace_package_results(&mut tx, &target, &package, &[package_file()], None)
        .await
        .expect("index package");
    let binary_id = PgBinaries
        .list_package(&mut tx, &target, &package)
        .await
        .expect("read indexed package")[0]
        .id;
    tx.commit().await.expect("commit package");

    for wrong_target in [
        Target {
            repository_id: other_repo,
            arch: target.arch.clone(),
        },
        Target {
            repository_id: target.repository_id,
            arch: "aarch64".parse().expect("valid arch"),
        },
    ] {
        let mut tx = pool.begin().await.expect("begin cross-target write");
        let entry = FullEntry {
            name: "selected.rpm".parse().expect("valid full name"),
            binary_id,
        };
        let result = PgBinaries
            .set_full_entries(&mut tx, &wrong_target, &[entry], 0)
            .await;
        assert!(
            matches!(result, Err(BuildError::Conflict)),
            "cross-target IDs and stale IDs violate the same foreign key: {result:?}"
        );
        tx.rollback().await.expect("undo rejected write");
        let mut reader = pool.acquire().await.expect("open reader");
        assert_eq!(
            PgBinaries
                .full_generation(&mut reader, &wrong_target)
                .await
                .expect("read after FK rollback"),
            0
        );
    }
}

#[tokio::test]
async fn package_header_and_safe_filename_are_required_by_the_index() {
    let (db, target, _) = fixture().await;
    let pool = db.db().pool();
    let package = "example".parse().expect("valid package");
    let mut tx = pool.begin().await.expect("begin import");
    PgBinaries
        .replace_package_results(
            &mut tx,
            &target,
            &package,
            &[file("rpmlint.log", BinaryKind::Other)],
            Some(0),
        )
        .await
        .expect("record supplementary file");
    assert!(matches!(
        PgBinaries
            .replace_package_results(
                &mut tx,
                &target,
                &package,
                &[file("sub\\escape", BinaryKind::Other)],
                Some(1),
            )
            .await,
        Err(BuildError::InvalidInput)
    ));
    assert!(matches!(
        PgBinaries
            .update_full_entries(
                &mut tx,
                &target,
                &[FullChange::Remove(
                    "sub\\escape".parse().expect("model accepts backslash"),
                )],
                1,
            )
            .await,
        Err(BuildError::InvalidInput)
    ));
    assert_eq!(
        PgBinaries
            .full_generation(&mut tx, &target)
            .await
            .expect("read generation after validation error"),
        1
    );
    tx.commit().await.expect("commit original import");

    for (sql, expected) in [
        (
            "UPDATE binaries SET kind = 'package'",
            "binaries_kind_check",
        ),
        (
            "UPDATE binaries SET filename = '../escape'",
            "binaries_filename_check",
        ),
    ] {
        let error = sqlx::query(sql)
            .execute(pool)
            .await
            .expect_err("schema rejects invalid binary");
        assert_eq!(
            error.as_database_error().and_then(|e| e.constraint()),
            Some(expected)
        );
    }
}

#[tokio::test]
async fn nul_in_package_metadata_is_rejected_before_mutating_results() {
    let (db, target, _) = fixture().await;
    let pool = db.db().pool();
    let package = "example".parse().expect("valid package");
    let original = file("rpmlint.log", BinaryKind::Other);
    let mut tx = pool.begin().await.expect("begin import");
    let generation = PgBinaries
        .replace_package_results(
            &mut tx,
            &target,
            &package,
            std::slice::from_ref(&original),
            None,
        )
        .await
        .expect("index original result");

    type SetField = fn(&mut BinaryPackage, String);
    let cases: [(&str, SetField); 12] = [
        ("name", |p, nul| p.name = nul),
        ("version", |p, nul| p.version = nul),
        ("release", |p, nul| p.release = nul),
        ("provides", |p, nul| p.deps.provides.push(nul)),
        ("requires", |p, nul| p.deps.requires.push(nul)),
        ("conflicts", |p, nul| p.deps.conflicts.push(nul)),
        ("obsoletes", |p, nul| p.deps.obsoletes.push(nul)),
        ("recommends", |p, nul| p.deps.recommends.push(nul)),
        ("suggests", |p, nul| p.deps.suggests.push(nul)),
        ("supplements", |p, nul| p.deps.supplements.push(nul)),
        ("enhances", |p, nul| p.deps.enhances.push(nul)),
        ("source", |p, nul| p.deps.source = Some(nul)),
    ];
    for (field, insert_nul) in cases {
        let mut candidate = package_file();
        let BinaryKind::Package(header) = &mut candidate.kind else {
            panic!("package fixture must include a package header");
        };
        insert_nul(header, "before\0after".to_owned());
        let result = PgBinaries
            .replace_package_results(&mut tx, &target, &package, &[candidate], Some(generation))
            .await;
        assert!(
            matches!(result, Err(BuildError::InvalidInput)),
            "embedded NUL in {field} must be rejected as invalid input: {result:?}"
        );
    }

    assert_eq!(
        PgBinaries
            .full_generation(&mut tx, &target)
            .await
            .expect("read generation in transaction after rejected replacements"),
        generation
    );
    let indexed = PgBinaries
        .list_package(&mut tx, &target, &package)
        .await
        .expect("read original result in transaction after rejected replacements");
    assert!(indexed.iter().map(|row| &row.file).eq([&original]));
    tx.commit().await.expect("commit original result");
}

#[tokio::test]
async fn concurrent_replacements_do_not_merge_two_results_for_the_same_package() {
    let (db, target, _) = fixture().await;
    let pool = db.db().pool();
    let package: Producer = "example".parse().expect("valid package");
    let mut first = pool.begin().await.expect("begin first importer");
    PgBinaries
        .replace_package_results(
            &mut first,
            &target,
            &package,
            &[file("first.log", BinaryKind::Other)],
            None,
        )
        .await
        .expect("write first result");
    let mut second = pool.begin().await.expect("begin second importer");
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *second)
        .await
        .expect("identify competing session");
    let mut observer = pool.acquire().await.expect("open lock observer");

    let second_result = [file("second.log", BinaryKind::Other)];
    let write_second =
        PgBinaries.replace_package_results(&mut second, &target, &package, &second_result, None);
    let release_first = async {
        wait_until_blocked(&mut observer, pid).await;
        first.commit().await.expect("commit first result");
    };
    let (generation, ()) = tokio::join!(write_second, release_first);
    assert_eq!(generation.expect("write second result"), 2);
    second.commit().await.expect("commit second result");
    let indexed = PgBinaries
        .list_package(&mut observer, &target, &package)
        .await
        .expect("read final result");
    assert!(indexed.iter().map(|row| &row.file).eq(second_result.iter()));
}

#[tokio::test]
async fn full_update_rewrites_only_changed_names() {
    let (db, target, _) = fixture().await;
    let pool = db.db().pool();
    let package = "example".parse().expect("valid package");
    let files = [
        file("a.log", BinaryKind::Other),
        file("b.log", BinaryKind::Other),
        package_file(),
    ];
    let mut tx = pool.begin().await.expect("begin index setup");
    let generation = PgBinaries
        .replace_package_results(&mut tx, &target, &package, &files, Some(0))
        .await
        .expect("index result files");
    let indexed = PgBinaries
        .list_package(&mut tx, &target, &package)
        .await
        .expect("read binary IDs");
    let [a, b, c] = [indexed[0].id, indexed[1].id, indexed[2].id];
    let initial = [
        full_entry("a-untouched.rpm", a),
        full_entry("b-same.rpm", b),
        full_entry("c-changed.rpm", a),
        full_entry("d-removed.rpm", c),
    ];
    let generation = PgBinaries
        .set_full_entries(&mut tx, &target, &initial, generation)
        .await
        .expect("seed full membership");
    let before = full_rows(&mut tx, &target).await;
    tx.commit().await.expect("commit setup so xmin can change");

    let changes = [
        FullChange::Select(initial[1].clone()),
        FullChange::Select(full_entry("c-changed.rpm", c)),
        FullChange::Remove(initial[3].name.clone()),
        FullChange::Select(full_entry("e-added.rpm", a)),
        FullChange::Remove("f-absent.rpm".parse().expect("valid full name")),
    ];
    let mut tx = pool.begin().await.expect("begin partial update");
    let updated = PgBinaries
        .update_full_entries(&mut tx, &target, &changes, generation)
        .await
        .expect("apply name-level changes");
    assert_eq!(updated, generation + 1);
    let after = full_rows(&mut tx, &target).await;
    let selected: Vec<_> = after
        .iter()
        .map(|(name, id, _)| (name.as_str(), *id))
        .collect();
    assert_eq!(
        selected,
        [
            ("a-untouched.rpm", a),
            ("b-same.rpm", b),
            ("c-changed.rpm", c),
            ("e-added.rpm", a),
        ]
    );
    assert_eq!(after[..2], before[..2], "unchanged rows must keep xmin");
    tx.commit().await.expect("commit partial update");

    let mut tx = pool.begin().await.expect("begin empty update");
    assert_eq!(
        PgBinaries
            .update_full_entries(&mut tx, &target, &[], updated)
            .await
            .expect("empty update still advances generation"),
        updated + 1
    );
    assert_eq!(full_rows(&mut tx, &target).await, after);
    tx.commit().await.expect("commit empty update");
}

#[tokio::test]
async fn set_full_entries_reconciles_without_rewriting_unchanged_rows() {
    let (db, target, _) = fixture().await;
    let pool = db.db().pool();
    let package = "example".parse().expect("valid package");
    let files = [file("a.log", BinaryKind::Other), package_file()];
    let mut tx = pool.begin().await.expect("begin index setup");
    let generation = PgBinaries
        .replace_package_results(&mut tx, &target, &package, &files, Some(0))
        .await
        .expect("index result files");
    let indexed = PgBinaries
        .list_package(&mut tx, &target, &package)
        .await
        .expect("read binary IDs");
    let [a, b] = [indexed[0].id, indexed[1].id];
    let keep = full_entry("a-keep.rpm", a);
    let generation = PgBinaries
        .set_full_entries(
            &mut tx,
            &target,
            &[
                keep.clone(),
                full_entry("b-switch.rpm", a),
                full_entry("c-drop.rpm", b),
            ],
            generation,
        )
        .await
        .expect("seed full membership");
    let before = full_rows(&mut tx, &target).await;
    tx.commit().await.expect("commit setup so xmin can change");

    let mut tx = pool.begin().await.expect("begin reconciliation");
    assert_eq!(
        PgBinaries
            .set_full_entries(
                &mut tx,
                &target,
                &[
                    keep,
                    full_entry("b-switch.rpm", b),
                    full_entry("d-add.rpm", a),
                ],
                generation,
            )
            .await
            .expect("reconcile full membership"),
        generation + 1
    );
    let after = full_rows(&mut tx, &target).await;
    let selected: Vec<_> = after
        .iter()
        .map(|(name, id, _)| (name.as_str(), *id))
        .collect();
    assert_eq!(
        selected,
        [("a-keep.rpm", a), ("b-switch.rpm", b), ("d-add.rpm", a)]
    );
    assert_eq!(after[0], before[0], "unchanged row must keep xmin");
    tx.commit().await.expect("commit reconciliation");
}

#[tokio::test]
async fn stale_generation_is_conflict_without_writes() {
    let (db, target, _) = fixture().await;
    let pool = db.db().pool();
    let package = "example".parse().expect("valid package");
    let mut tx = pool.begin().await.expect("begin index setup");
    let stale = PgBinaries
        .replace_package_results(&mut tx, &target, &package, &[package_file()], Some(0))
        .await
        .expect("index original result");
    let files = PgBinaries
        .list_package(&mut tx, &target, &package)
        .await
        .expect("read original result");
    let entry = full_entry("selected.rpm", files[0].id);
    let current = PgBinaries
        .set_full_entries(&mut tx, &target, std::slice::from_ref(&entry), stale)
        .await
        .expect("seed full membership");
    let before = full_rows(&mut tx, &target).await;
    tx.commit().await.expect("commit setup");

    let mut tx = pool.begin().await.expect("begin stale writes");
    let replace = PgBinaries
        .replace_package_results(&mut tx, &target, &package, &[], Some(stale))
        .await;
    assert!(matches!(replace, Err(BuildError::Conflict)), "{replace:?}");
    let set = PgBinaries
        .set_full_entries(&mut tx, &target, &[], stale)
        .await;
    assert!(matches!(set, Err(BuildError::Conflict)), "{set:?}");
    let update = PgBinaries
        .update_full_entries(&mut tx, &target, &[FullChange::Remove(entry.name)], stale)
        .await;
    assert!(matches!(update, Err(BuildError::Conflict)), "{update:?}");
    assert_eq!(
        PgBinaries
            .full_generation(&mut tx, &target)
            .await
            .expect("transaction remains usable after CAS conflicts"),
        current
    );
    assert_eq!(
        PgBinaries
            .list_package(&mut tx, &target, &package)
            .await
            .expect("read package after stale writes"),
        files
    );
    assert_eq!(full_rows(&mut tx, &target).await, before);
    tx.commit().await.expect("commit after rejected writes");
}

#[tokio::test]
async fn concurrent_writers_holding_the_same_generation() {
    let (db, target, _) = fixture().await;
    let pool = db.db().pool();
    let package = "example".parse().expect("valid package");
    let mut observer = pool.acquire().await.expect("open lock observer");

    for (expected, filename) in [(0, "first.log"), (1, "newer.log")] {
        let mut first = pool.begin().await.expect("begin first CAS writer");
        let mut second = pool.begin().await.expect("begin second CAS writer");
        let first_read = PgBinaries
            .full_generation(&mut first, &target)
            .await
            .expect("read generation for first writer");
        let second_read = PgBinaries
            .full_generation(&mut second, &target)
            .await
            .expect("read generation for second writer");
        assert_eq!(first_read, expected);
        assert_eq!(second_read, first_read);
        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *second)
            .await
            .expect("identify competing session");

        let winner = [file(filename, BinaryKind::Other)];
        let loser = [file("loser.log", BinaryKind::Other)];
        assert_eq!(
            PgBinaries
                .replace_package_results(&mut first, &target, &package, &winner, Some(first_read))
                .await
                .expect("first writer advances the generation"),
            expected + 1
        );
        let write_second = PgBinaries.replace_package_results(
            &mut second,
            &target,
            &package,
            &loser,
            Some(second_read),
        );
        let release_first = async {
            wait_until_blocked(&mut observer, pid).await;
            first.commit().await.expect("commit winning result");
        };
        let (result, ()) = tokio::join!(write_second, release_first);
        assert!(
            matches!(result, Err(BuildError::Conflict)),
            "CAS at generation {expected} must reject the second writer: {result:?}"
        );
        assert_eq!(
            PgBinaries
                .full_generation(&mut second, &target)
                .await
                .expect("read winning generation after conflict"),
            expected + 1
        );
        let indexed = PgBinaries
            .list_package(&mut second, &target, &package)
            .await
            .expect("read winning result after conflict");
        assert!(indexed.iter().map(|row| &row.file).eq(winner.iter()));
        second.commit().await.expect("commit after CAS conflict");
    }
}

#[tokio::test]
async fn expected_generation_on_new_target() {
    let (db, target, _) = fixture().await;
    let package = "example".parse().expect("valid package");
    let files = [package_file()];
    let mut tx = db.db().pool().begin().await.expect("begin first writes");
    let replace = PgBinaries
        .replace_package_results(&mut tx, &target, &package, &files, Some(5))
        .await;
    assert!(matches!(replace, Err(BuildError::Conflict)), "{replace:?}");
    let set = PgBinaries.set_full_entries(&mut tx, &target, &[], 5).await;
    assert!(matches!(set, Err(BuildError::Conflict)), "{set:?}");
    let update = PgBinaries
        .update_full_entries(&mut tx, &target, &[], 5)
        .await;
    assert!(matches!(update, Err(BuildError::Conflict)), "{update:?}");
    let stored_generation: Option<i64> = sqlx::query_scalar(
        "SELECT generation FROM prpa_full_state WHERE repository_id = $1 AND arch = $2",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .fetch_optional(&mut *tx)
    .await
    .expect("read state after rejecting nonzero expectations");
    assert_eq!(stored_generation, None);
    assert!(
        PgBinaries
            .list_package(&mut tx, &target, &package)
            .await
            .expect("read package after rejected first write")
            .is_empty()
    );

    assert_eq!(
        PgBinaries
            .replace_package_results(&mut tx, &target, &package, &files, Some(0))
            .await
            .expect("zero matches a new target"),
        1
    );
    let indexed = PgBinaries
        .list_package(&mut tx, &target, &package)
        .await
        .expect("read first successful result");
    assert!(indexed.iter().map(|row| &row.file).eq(files.iter()));
    tx.commit().await.expect("commit the first result");
}

#[tokio::test]
async fn replacing_identical_results_keeps_ids_and_full_entries() {
    let (db, target, _) = fixture().await;
    let pool = db.db().pool();
    let package = "example".parse().expect("valid package");
    let mut files = [file("a.log", BinaryKind::Other), package_file()];
    files[1].mtime = files[1]
        .mtime
        .replace_nanosecond(123_456_789)
        .expect("valid submicrosecond mtime");
    let mut tx = pool.begin().await.expect("begin original import");
    let generation = PgBinaries
        .replace_package_results(&mut tx, &target, &package, &files, Some(0))
        .await
        .expect("index result files");
    let original = PgBinaries
        .list_package(&mut tx, &target, &package)
        .await
        .expect("read original stored binaries");
    let full = [
        full_entry("a-selected.log", original[0].id),
        full_entry("b-selected.rpm", original[1].id),
    ];
    let names = [full[0].name.clone(), full[1].name.clone()];
    let generation = PgBinaries
        .set_full_entries(&mut tx, &target, &full, generation)
        .await
        .expect("select both binaries");
    let selected = PgBinaries
        .resolve_full(&mut tx, &target, &names)
        .await
        .expect("read selected binaries");
    tx.commit().await.expect("commit original import");

    let mut tx = pool.begin().await.expect("begin import replay");
    let replayed = PgBinaries
        .replace_package_results(&mut tx, &target, &package, &files, Some(generation))
        .await
        .expect("replay original results");
    assert_eq!(replayed, generation + 1);
    assert_eq!(
        PgBinaries
            .list_package(&mut tx, &target, &package)
            .await
            .expect("read binaries after exact replay"),
        original
    );
    assert_eq!(
        PgBinaries
            .resolve_full(&mut tx, &target, &names)
            .await
            .expect("read selections after exact replay"),
        selected
    );

    files[1].sha256 = "1234123412341234123412341234123412341234123412341234123412341234"
        .parse()
        .expect("valid changed sha256");
    let changed = PgBinaries
        .replace_package_results(&mut tx, &target, &package, &files, Some(replayed))
        .await
        .expect("replace results with one checksum changed");
    assert_eq!(changed, replayed + 1);
    let after_checksum = PgBinaries
        .list_package(&mut tx, &target, &package)
        .await
        .expect("read binaries after checksum change");
    assert_eq!(after_checksum[0], original[0]);
    assert_ne!(after_checksum[1].id, original[1].id);
    assert_eq!(after_checksum[1].file.sha256, files[1].sha256);
    let after_cascade = PgBinaries
        .resolve_full(&mut tx, &target, &names)
        .await
        .expect("read selections after checksum change");
    assert_eq!(after_cascade.as_slice(), &selected[..1]);

    files[1].origin = BinaryOrigin::Job {
        id: JobId::new(12),
        attempt: Attempt::new(2),
    };
    assert_eq!(
        PgBinaries
            .replace_package_results(&mut tx, &target, &package, &files, Some(changed))
            .await
            .expect("replace results with only the originating job changed"),
        changed + 1
    );
    let after_origin = PgBinaries
        .list_package(&mut tx, &target, &package)
        .await
        .expect("read binaries after job ID change");
    assert_eq!(after_origin[0], original[0]);
    assert_ne!(after_origin[1].id, after_checksum[1].id);
    assert_eq!(after_origin[1].file.origin, files[1].origin);
    tx.commit().await.expect("commit updated results");
}

#[tokio::test]
async fn uploads_round_trip_and_keep_their_full_selection_on_exact_replay() {
    let (db, target, _) = fixture().await;
    let pool = db.db().pool();
    let producer = Producer::Volatile;
    let mut upload = package_file();
    upload.origin = BinaryOrigin::Upload;
    let mut tx = pool.begin().await.expect("begin upload");
    let generation = PgBinaries
        .replace_package_results(
            &mut tx,
            &target,
            &producer,
            std::slice::from_ref(&upload),
            Some(0),
        )
        .await
        .expect("index upload");
    let original = PgBinaries
        .list_package(&mut tx, &target, &producer)
        .await
        .expect("list uploaded files");
    let [uploaded] = original.as_slice() else {
        panic!("expected one uploaded file, got {original:?}");
    };
    assert_eq!(uploaded.package, Producer::Volatile);
    assert_eq!(uploaded.file, upload);

    let entry = full_entry("selected.rpm", uploaded.id);
    let names = [entry.name.clone()];
    let generation = PgBinaries
        .update_full_entries(&mut tx, &target, &[FullChange::Select(entry)], generation)
        .await
        .expect("select upload in :full");
    tx.commit().await.expect("commit upload and selection");

    let mut tx = pool.begin().await.expect("begin upload replay");
    assert_eq!(
        PgBinaries
            .list_by_names(&mut tx, &target, &["example"])
            .await
            .expect("find upload by its package header"),
        original
    );
    let selected = PgBinaries
        .list_full(&mut tx, &target)
        .await
        .expect("list upload in :full");
    let [selection] = selected.as_slice() else {
        panic!("expected one :full selection, got {selected:?}");
    };
    assert_eq!(selection.name, names[0]);
    assert_eq!(&selection.binary, uploaded);
    assert_eq!(
        PgBinaries
            .resolve_full(&mut tx, &target, &names)
            .await
            .expect("resolve selected upload"),
        selected
    );

    let replayed = PgBinaries
        .replace_package_results(
            &mut tx,
            &target,
            &producer,
            std::slice::from_ref(&upload),
            Some(generation),
        )
        .await
        .expect("replay identical upload");
    assert_eq!(replayed, generation + 1);
    assert_eq!(
        PgBinaries
            .list_package(&mut tx, &target, &producer)
            .await
            .expect("read upload after replay"),
        original
    );
    assert_eq!(
        PgBinaries
            .list_full(&mut tx, &target)
            .await
            .expect("read selection after replay"),
        selected
    );

    upload.sha256 = "1234123412341234123412341234123412341234123412341234123412341234"
        .parse()
        .expect("valid changed sha256");
    let changed = PgBinaries
        .replace_package_results(
            &mut tx,
            &target,
            &producer,
            std::slice::from_ref(&upload),
            Some(replayed),
        )
        .await
        .expect("replace upload contents");
    assert_eq!(changed, replayed + 1);
    let replaced = PgBinaries
        .list_package(&mut tx, &target, &producer)
        .await
        .expect("read changed upload");
    let [replacement] = replaced.as_slice() else {
        panic!("expected one replacement upload, got {replaced:?}");
    };
    assert_ne!(replacement.id, uploaded.id);
    assert_eq!(replacement.file, upload);
    assert!(
        PgBinaries
            .resolve_full(&mut tx, &target, &names)
            .await
            .expect("read selection after upload contents changed")
            .is_empty()
    );
    tx.commit().await.expect("commit changed upload");
    db.close().await;
}

#[tokio::test]
async fn mismatched_and_mixed_origins_are_invalid_before_replacing_results() {
    let (db, target, _) = fixture().await;
    let pool = db.db().pool();
    let package: Producer = "example:flavor".parse().expect("valid multibuild name");
    let volatile = Producer::Volatile;
    let mut files = [
        file("build.log", BinaryKind::Other),
        file("upload.log", BinaryKind::Other),
    ];
    files[1].origin = BinaryOrigin::Upload;

    let mut tx = pool.begin().await.expect("begin setup");
    let mut generation = 0;
    for (producer, file) in [(&package, &files[0]), (&volatile, &files[1])] {
        generation = PgBinaries
            .replace_package_results(
                &mut tx,
                &target,
                producer,
                std::slice::from_ref(file),
                Some(generation),
            )
            .await
            .expect("index a valid producer and origin pair");
    }
    let before_package = PgBinaries
        .list_package(&mut tx, &target, &package)
        .await
        .expect("read package results before rejected replacements");
    let before_volatile = PgBinaries
        .list_package(&mut tx, &target, &volatile)
        .await
        .expect("read uploads before rejected replacements");
    tx.commit().await.expect("commit both kinds of results");

    let mut tx = pool.begin().await.expect("begin invalid replacements");
    for (producer, candidates) in [
        (&package, &files[1..]),
        (&volatile, &files[..1]),
        (&package, &files[..]),
    ] {
        let result = PgBinaries
            .replace_package_results(&mut tx, &target, producer, candidates, Some(generation))
            .await;
        assert!(
            matches!(result, Err(BuildError::InvalidInput)),
            "invalid origins for {producer}: {candidates:?}, got {result:?}"
        );
    }
    files.swap(0, 1);
    let result = PgBinaries
        .replace_package_results(&mut tx, &target, &volatile, &files, Some(generation))
        .await;
    assert!(
        matches!(result, Err(BuildError::InvalidInput)),
        "mixed origins for {volatile}: {files:?}, got {result:?}"
    );

    assert_eq!(
        PgBinaries
            .full_generation(&mut tx, &target)
            .await
            .expect("read generation after rejecting origins"),
        generation
    );
    assert_eq!(
        PgBinaries
            .list_package(&mut tx, &target, &package)
            .await
            .expect("read package results after rejecting origins"),
        before_package
    );
    assert_eq!(
        PgBinaries
            .list_package(&mut tx, &target, &volatile)
            .await
            .expect("read uploads after rejecting origins"),
        before_volatile
    );
    tx.commit()
        .await
        .expect("invalid input did not abort the transaction");
    db.close().await;
}

#[tokio::test]
async fn database_rejects_inconsistent_binary_origins() {
    let (db, target, _) = fixture().await;
    let pool = db.db().pool();
    for (producer, job_id, attempt) in [
        ("_volatile", Some(11_i64), Some(2_i32)),
        ("_volatile", Some(11), None),
        ("_volatile", None, Some(2)),
        ("example", None, None),
        ("example", Some(11), None),
        ("example", None, Some(2)),
        ("example", Some(0), Some(2)),
        ("example", Some(-1), Some(2)),
        ("example", Some(11), Some(0)),
        ("example", Some(11), Some(-1)),
    ] {
        let error = sqlx::query(
            "INSERT INTO binaries (
                 repository_id, arch, package_name, filename, kind, sha256, size, mtime,
                 job_id, job_attempt
             ) VALUES ($1, $2, $3, 'result.log', 'other', repeat('a', 64), 1, now(), $4, $5)",
        )
        .bind(target.repository_id)
        .bind(target.arch.as_str())
        .bind(producer)
        .bind(job_id)
        .bind(attempt)
        .execute(pool)
        .await
        .expect_err("schema rejects an invalid producer and job origin pair");
        assert_eq!(
            error.as_database_error().and_then(|e| e.constraint()),
            Some("binaries_origin_check"),
            "producer={producer}, job ID={job_id:?}, attempt={attempt:?}: {error}"
        );
    }
    db.close().await;
}

#[tokio::test]
async fn duplicate_inputs_are_invalid_before_writes() {
    let (db, target, _) = fixture().await;
    let pool = db.db().pool();
    let package = "example".parse().expect("valid package");
    let mut tx = pool.begin().await.expect("begin index setup");
    let generation = PgBinaries
        .replace_package_results(&mut tx, &target, &package, &[package_file()], Some(0))
        .await
        .expect("index original result");
    let files = PgBinaries
        .list_package(&mut tx, &target, &package)
        .await
        .expect("read original result");
    let original = full_entry("original.rpm", files[0].id);
    let generation = PgBinaries
        .set_full_entries(&mut tx, &target, &[original], generation)
        .await
        .expect("seed full membership");
    let before = full_rows(&mut tx, &target).await;
    tx.commit().await.expect("commit setup");

    let mut tx = pool.begin().await.expect("begin invalid writes");
    let replace = PgBinaries
        .replace_package_results(
            &mut tx,
            &target,
            &package,
            &[
                file("duplicate.log", BinaryKind::Other),
                file("duplicate.log", BinaryKind::Other),
            ],
            Some(generation),
        )
        .await;
    assert!(
        matches!(replace, Err(BuildError::InvalidInput)),
        "{replace:?}"
    );
    let duplicate = full_entry("duplicate.rpm", files[0].id);
    let set = PgBinaries
        .set_full_entries(
            &mut tx,
            &target,
            &[duplicate.clone(), duplicate.clone()],
            generation,
        )
        .await;
    assert!(matches!(set, Err(BuildError::InvalidInput)), "{set:?}");
    let remove = FullChange::Remove(duplicate.name.clone());
    let update = PgBinaries
        .update_full_entries(
            &mut tx,
            &target,
            &[FullChange::Select(duplicate), remove],
            generation,
        )
        .await;
    assert!(
        matches!(update, Err(BuildError::InvalidInput)),
        "{update:?}"
    );
    assert_eq!(
        PgBinaries
            .full_generation(&mut tx, &target)
            .await
            .expect("read generation after rejected input"),
        generation
    );
    assert_eq!(
        PgBinaries
            .list_package(&mut tx, &target, &package)
            .await
            .expect("read package after rejected input"),
        files
    );
    assert_eq!(full_rows(&mut tx, &target).await, before);
    tx.commit().await.expect("commit after rejected input");
}
