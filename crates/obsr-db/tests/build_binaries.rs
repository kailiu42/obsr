#![cfg(feature = "testing")]

use std::time::Duration;

use obsr_db::build::binaries::{
    BinaryDeps, BinaryFile, BinaryKind, BinaryPackage, BinaryRepository, FullEntry, PgBinaries,
};
use obsr_db::build::{BuildError, Target};
use obsr_db::testing::TestDb;
use obsr_model::types::{Attempt, FileName, JobId, MultibuildName};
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
        job_id: JobId::new(11),
        job_attempt: Attempt::new(2),
    }
}

fn package_file() -> BinaryFile {
    file(
        "example-1.0-2.noarch.rpm",
        BinaryKind::Package(Box::new(BinaryPackage {
            name: "example".to_owned(),
            epoch: 4,
            version: "1.0".to_owned(),
            release: "2".to_owned(),
            arch: "noarch".parse().expect("valid binary arch"),
            hdrmd5: "ab00ab00ab00ab00ab00ab00ab00ab00"
                .parse()
                .expect("valid hdrmd5"),
            deps: BinaryDeps {
                provides: vec!["example = 4:1.0-2".to_owned()],
                requires: vec!["/bin/sh".to_owned()],
                source: Some("example-1.0-2.src.rpm".to_owned()),
                ..BinaryDeps::default()
            },
        })),
    )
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
            .replace_package_results(&mut writer, &target, &package, &files)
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
            .replace_package_results(&mut writer, &target, &package, &[])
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

    let mut writer = pool.begin().await.expect("begin stale selection");
    let stale_entry = FullEntry {
        name: chosen,
        binary_id: indexed[1].id,
    };
    let result = PgBinaries
        .set_full_entries(&mut writer, &target, &[stale_entry])
        .await;
    assert!(
        matches!(result, Err(BuildError::Conflict)),
        "selecting a replaced binary ID must conflict: {result:?}"
    );
    writer.rollback().await.expect("undo rejected selection");
    assert_eq!(
        PgBinaries
            .full_generation(&mut reader, &target)
            .await
            .expect("read committed removal generation"),
        3
    );
}

#[tokio::test]
async fn full_entries_for_another_repository_or_architecture_are_conflicts() {
    let (db, target, other_repo) = fixture().await;
    let pool = db.db().pool();
    let package = "example".parse().expect("valid package");
    let mut tx = pool.begin().await.expect("begin import");
    PgBinaries
        .replace_package_results(&mut tx, &target, &package, &[package_file()])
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
            .set_full_entries(&mut tx, &wrong_target, &[entry])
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
        .replace_package_results(&mut tx, &target, &package, std::slice::from_ref(&original))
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
            .replace_package_results(&mut tx, &target, &package, &[candidate])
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
    let package: MultibuildName = "example".parse().expect("valid package");
    let mut first = pool.begin().await.expect("begin first importer");
    PgBinaries
        .replace_package_results(
            &mut first,
            &target,
            &package,
            &[file("first.log", BinaryKind::Other)],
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
        PgBinaries.replace_package_results(&mut second, &target, &package, &second_result);
    let release_first = async {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let blocked: bool =
                    sqlx::query_scalar("SELECT cardinality(pg_blocking_pids($1)) > 0")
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
