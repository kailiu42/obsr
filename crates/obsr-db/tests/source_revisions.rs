#![cfg(feature = "testing")]

use std::sync::Arc;

use obsr_db::source::prjconf::{
    NewProjectConfig, PgProjectConfigs, ProjectConfigError, ProjectConfigRepository,
};
use obsr_db::source::revisions::{
    NewRevision, PgSources, PseudoEntry, RevisionSelector, SourceError, SourceRepository, TreeEntry,
};
use obsr_db::testing::TestDb;
use obsr_model::types::{Login, Md5, Rev, Sha256, SrcMd5, VRev};
use sqlx::PgPool;
use tokio::sync::Barrier;
use tokio::task::JoinSet;

const FILE_MD5: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const PSEUDO_MD5: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const SHA256: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const OTHER_SHA256: &str = "2222222222222222222222222222222222222222222222222222222222222222";

#[tokio::test]
async fn concurrent_commits_have_consecutive_revisions() {
    const WRITERS: usize = 16;

    let test = TestDb::start().await;
    let pool = test.db().pool();
    let (_, package) = fixture(pool).await;
    let tree = tree_id(1);
    let mut tx = pool.begin().await.expect("begin tree registration");
    PgSources
        .put_tree(&mut tx, package, &tree, &[])
        .await
        .expect("register empty source tree");
    tx.commit().await.expect("commit tree");

    let start = Arc::new(Barrier::new(WRITERS));
    let mut jobs = JoinSet::new();
    for _ in 0..WRITERS {
        let (pool, start, tree) = (pool.clone(), Arc::clone(&start), tree.clone());
        jobs.spawn(async move {
            start.wait().await;
            let mut tx = pool.begin().await.expect("begin source commit");
            let head = PgSources
                .lock_for_commit(&mut tx, package)
                .await
                .expect("lock package");
            let next = head.map_or(1, |row| row.rev.get() + 1);
            let author = author();
            let committed = PgSources
                .insert_revision(&mut tx, package, revision(next, &tree, &author), None)
                .await
                .expect("commit after reading locked head");
            tx.commit().await.expect("finish source commit");
            committed.rev.get()
        });
    }

    let mut committed = Vec::new();
    while let Some(result) = jobs.join_next().await {
        committed.push(result.expect("source writer finished"));
    }
    committed.sort_unstable();
    assert_eq!(committed, (1..=16).collect::<Vec<_>>());

    let mut conn = pool.acquire().await.expect("acquire history reader");
    let history = PgSources
        .history(&mut conn, package)
        .await
        .expect("load committed history");
    assert!(history.iter().map(|row| row.rev.get()).eq(1..=16));
    drop(conn);
    test.close().await;
}

#[tokio::test]
async fn revision_selectors_and_stale_commits_preserve_upload_state() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let (_, package) = fixture(pool).await;
    let tree = tree_id(1);
    let staged_tree = tree_id(2);
    let author = author();
    let vrev = VRev::from("1.02");
    let mut tx = pool.begin().await.expect("begin source commits");
    for tree in [&tree, &staged_tree] {
        PgSources
            .put_tree(&mut tx, package, tree, &[])
            .await
            .expect("register tree");
    }

    for tree in [&tree, &staged_tree] {
        PgSources
            .set_upload(&mut tx, package, tree)
            .await
            .expect("stage an existing tree");
    }
    assert_eq!(
        PgSources
            .get_upload(&mut tx, package)
            .await
            .expect("read upload"),
        Some(staged_tree.clone())
    );
    PgSources
        .clear_upload(&mut tx, package)
        .await
        .expect("clear upload");
    assert_eq!(
        PgSources
            .get_upload(&mut tx, package)
            .await
            .expect("read upload"),
        None
    );
    PgSources
        .set_upload(&mut tx, package, &staged_tree)
        .await
        .expect("stage upload");

    let first = PgSources
        .insert_revision(
            &mut tx,
            package,
            NewRevision {
                version: Some("Version"),
                vrev: Some(&vrev),
                comment: Some("first commit"),
                request_id: Some(42),
                ..revision(1, &tree, &author)
            },
            Some(Rev::new(0)),
        )
        .await
        .expect("insert first revision");
    assert_eq!(first.vrev.as_ref(), Some(&vrev));
    assert_eq!(first.user_login, author);
    assert_eq!(first.comment.as_deref(), Some("first commit"));
    assert_eq!(first.request_id, Some(42));
    assert_eq!(first.time.nanosecond(), 0);
    assert_eq!(
        PgSources
            .get_upload(&mut tx, package)
            .await
            .expect("read upload"),
        None
    );

    PgSources
        .set_upload(&mut tx, package, &staged_tree)
        .await
        .expect("restage upload");
    assert!(matches!(
        PgSources
            .insert_revision(&mut tx, package, revision(2, &staged_tree, &author), Some(Rev::new(0)))
            .await,
        Err(SourceError::StaleRevision { expected, actual })
            if expected == Rev::new(0) && actual == Rev::new(1)
    ));
    assert_eq!(
        PgSources
            .get_upload(&mut tx, package)
            .await
            .expect("read after rejection"),
        Some(staged_tree.clone())
    );

    let second = PgSources
        .insert_revision(
            &mut tx,
            package,
            NewRevision {
                version: Some("version"),
                ..revision(2, &staged_tree, &author)
            },
            Some(first.rev),
        )
        .await
        .expect("insert revision with current precondition");
    let third = PgSources
        .insert_revision(
            &mut tx,
            package,
            NewRevision {
                version: Some("Version"),
                ..revision(3, &tree, &author)
            },
            Some(second.rev),
        )
        .await
        .expect("commit a second revision using the first tree");
    tx.commit().await.expect("commit source history");

    let mut conn = pool.acquire().await.expect("acquire source reader");
    for (selector, expected) in [
        (RevisionSelector::Number(first.rev), &first),
        (RevisionSelector::Latest, &third),
        (RevisionSelector::SrcMd5(&tree), &third),
        (RevisionSelector::SrcMd5(&staged_tree), &second),
    ] {
        assert_eq!(
            PgSources
                .get_revision(&mut conn, package, selector)
                .await
                .expect("read selected revision")
                .as_ref(),
            Some(expected),
            "selector {selector:?}"
        );
    }
    for (version, expected) in [("Version", &third), ("version", &second)] {
        assert_eq!(
            PgSources
                .last_revision_with_version(&mut conn, package, version)
                .await
                .expect("read exact version")
                .as_ref(),
            Some(expected),
        );
    }
    assert_eq!(
        PgSources
            .get_upload(&mut conn, package)
            .await
            .expect("read committed upload"),
        None
    );
    assert!(matches!(
        PgSources
            .get_revision(
                &mut conn,
                package,
                RevisionSelector::Number(Rev::new(u64::MAX))
            )
            .await,
        Err(SourceError::NumberOutOfRange(_))
    ));
    drop(conn);

    let mut duplicate = pool.begin().await.expect("begin duplicate commit");
    assert!(matches!(
        PgSources
            .insert_revision(&mut duplicate, package, revision(3, &tree, &author), None)
            .await,
        Err(SourceError::RevisionConflict)
    ));
    duplicate
        .rollback()
        .await
        .expect("roll back rejected commit");

    let missing_tree = tree_id(3);
    let mut missing = pool.begin().await.expect("begin commit of unknown tree");
    assert!(matches!(
        PgSources
            .insert_revision(
                &mut missing,
                package,
                revision(4, &missing_tree, &author),
                None
            )
            .await,
        Err(SourceError::TreeNotFound)
    ));
    missing
        .rollback()
        .await
        .expect("roll back commit of unknown tree");
    test.close().await;
}

#[tokio::test]
async fn tree_registration_is_idempotent_and_rejects_conflicting_metadata() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let (project, package) = fixture(pool).await;
    let other_package = sqlx::query_scalar::<_, i64>(
        "INSERT INTO packages (project_id, name) VALUES ($1, 'other') RETURNING id",
    )
    .bind(project)
    .fetch_one(pool)
    .await
    .expect("create another package");
    let original = tree_id(1);
    let unused =
        SrcMd5::try_from("0000000000000000000000000000000000000002").expect("Git tree identity");
    let pseudo_md5 = Md5::try_from(PSEUDO_MD5).expect("pseudo-entry checksum");
    let mut entries = vec![file("a", SHA256, 7), file("B", SHA256, 7)];
    for kind in [
        PseudoEntry::Service,
        PseudoEntry::LxService,
        PseudoEntry::Link,
        PseudoEntry::Local,
        PseudoEntry::LService,
    ] {
        entries.push(TreeEntry::Pseudo {
            kind,
            md5: pseudo_md5.clone(),
        });
    }

    let mut tx = pool.begin().await.expect("begin tree registration");
    PgSources
        .put_tree(&mut tx, package, &original, &entries)
        .await
        .expect("store tree");
    entries.reverse();
    PgSources
        .put_tree(&mut tx, package, &original, &entries)
        .await
        .expect("resubmit reordered tree");
    let stored = PgSources
        .get_tree(&mut tx, package, &original)
        .await
        .expect("read tree")
        .expect("stored tree");
    assert!(stored.iter().map(TreeEntry::name).eq([
        "/LINK",
        "/LOCAL",
        "/LSERVICE",
        "/LXSERVICE",
        "/SERVICE",
        "B",
        "a"
    ]));
    assert!(stored.iter().all(|entry| entries.contains(entry)));

    assert!(matches!(
        PgSources.put_tree(&mut tx, package, &original, &[]).await,
        Err(SourceError::TreeMismatch)
    ));
    assert!(matches!(
        PgSources
            .put_tree(&mut tx, package, &original, &[file("a", OTHER_SHA256, 7)])
            .await,
        Err(SourceError::Md5Collision)
    ));
    assert!(matches!(
        PgSources
            .put_tree(&mut tx, package, &unused, &[file("a", SHA256, 8)])
            .await,
        Err(SourceError::BlobSizeMismatch)
    ));
    assert_eq!(
        PgSources
            .get_tree(&mut tx, package, &unused)
            .await
            .expect("read rejected tree"),
        None
    );
    assert!(matches!(
        PgSources
            .put_tree(
                &mut tx,
                package,
                &unused,
                &[file("B", SHA256, 7), file("B", SHA256, 7)]
            )
            .await,
        Err(SourceError::DuplicateEntry)
    ));
    assert!(matches!(
        PgSources
            .put_tree(
                &mut tx,
                other_package,
                &unused,
                &[file("a", SHA256, 7), file("B", SHA256, 8)]
            )
            .await,
        Err(SourceError::BlobSizeMismatch)
    ));
    PgSources
        .put_tree(
            &mut tx,
            other_package,
            &original,
            &[file("a", OTHER_SHA256, 8)],
        )
        .await
        .expect("MD5 and tree identity are package-scoped");
    PgSources
        .put_tree(&mut tx, package, &unused, &[])
        .await
        .expect("register empty tree after rejected entries");
    assert_eq!(
        PgSources
            .get_tree(&mut tx, package, &unused)
            .await
            .expect("read empty tree"),
        Some(vec![])
    );
    tx.commit().await.expect("commit registered trees");

    let blob_md5s = sqlx::query_scalar::<_, String>(
        "SELECT md5 FROM source_blobs WHERE package_id = $1 ORDER BY md5",
    )
    .bind(package)
    .fetch_all(pool)
    .await
    .expect("read the package's blob registry");
    assert_eq!(blob_md5s, [FILE_MD5]);

    for (name, sha256, size, constraint) in [
        (
            "missing-size",
            Some(SHA256),
            None,
            "source_tree_entries_kind_ck",
        ),
        (
            "missing-digest",
            None,
            Some(7),
            "source_tree_entries_kind_ck",
        ),
        (
            "/LINK",
            Some(SHA256),
            Some(7),
            "source_tree_entries_kind_ck",
        ),
        (
            "/LOCAL",
            Some(SHA256),
            Some(7),
            "source_tree_entries_kind_ck",
        ),
        ("/LOCALX", None, None, "source_tree_entries_kind_ck"),
        ("/local", None, None, "source_tree_entries_kind_ck"),
        ("/UNKNOWN", None, None, "source_tree_entries_kind_ck"),
        (
            "wrong-size",
            Some(SHA256),
            Some(8),
            "source_tree_entries_blob_fk",
        ),
    ] {
        let error = sqlx::query(
            "INSERT INTO source_tree_entries (package_id, srcmd5, name, md5, sha256, size)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(package)
        .bind(unused.as_str())
        .bind(name)
        .bind(FILE_MD5)
        .bind(sha256)
        .bind(size.map(i64::from))
        .execute(pool)
        .await
        .expect_err("database rejects malformed tree metadata");
        assert_eq!(
            error
                .as_database_error()
                .and_then(|error| error.constraint()),
            Some(constraint),
            "entry {name} must fail for the intended reason",
        );
    }
    test.close().await;
}

#[tokio::test]
async fn expanded_link_tree_round_trips_link_and_local() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let (_, package) = fixture(pool).await;
    let srcmd5 = tree_id(1);
    let link_md5 = Md5::try_from("cccccccccccccccccccccccccccccccc").expect("linked tree checksum");
    let local_md5 = Md5::try_from(PSEUDO_MD5).expect("unexpanded link tree checksum");
    let expected = [
        TreeEntry::Pseudo {
            kind: PseudoEntry::Link,
            md5: link_md5.clone(),
        },
        TreeEntry::Pseudo {
            kind: PseudoEntry::Local,
            md5: local_md5.clone(),
        },
        file("B", SHA256, 7),
        file("a", SHA256, 7),
    ];
    let mut entries = expected.clone();
    entries.reverse();

    let mut tx = pool.begin().await.expect("begin expanded tree write");
    PgSources
        .put_tree(&mut tx, package, &srcmd5, &entries)
        .await
        .expect("store expanded tree");
    tx.commit().await.expect("commit expanded tree");

    let mut tx = pool.begin().await.expect("begin expanded tree retry");
    PgSources
        .put_tree(&mut tx, package, &srcmd5, &expected)
        .await
        .expect("resubmit reordered expanded tree");
    entries[2] = TreeEntry::Pseudo {
        kind: PseudoEntry::Local,
        md5: link_md5,
    };
    entries[3] = TreeEntry::Pseudo {
        kind: PseudoEntry::Link,
        md5: local_md5,
    };
    assert!(matches!(
        PgSources
            .put_tree(&mut tx, package, &srcmd5, &entries)
            .await,
        Err(SourceError::TreeMismatch)
    ));
    let stored = PgSources
        .get_tree(&mut tx, package, &srcmd5)
        .await
        .expect("read expanded tree");
    assert_eq!(stored.as_deref(), Some(expected.as_slice()));
    tx.commit().await.expect("finish expanded tree retry");
    test.close().await;
}

#[tokio::test]
async fn unknown_stored_pseudo_entry_is_reported() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let (_, package) = fixture(pool).await;
    let srcmd5 = tree_id(1);
    let mut tx = pool
        .begin()
        .await
        .expect("begin unknown pseudo-entry fixture");
    PgSources
        .put_tree(&mut tx, package, &srcmd5, &[])
        .await
        .expect("register fixture tree");
    sqlx::query("ALTER TABLE source_tree_entries DROP CONSTRAINT source_tree_entries_kind_ck")
        .execute(&mut *tx)
        .await
        .expect("allow an unknown entry in the isolated test database");
    sqlx::query(
        "INSERT INTO source_tree_entries (package_id, srcmd5, name, md5)
         VALUES ($1, $2, '/UNKNOWN', $3)",
    )
    .bind(package)
    .bind(srcmd5.as_str())
    .bind(PSEUDO_MD5)
    .execute(&mut *tx)
    .await
    .expect("insert unknown pseudo-entry");

    assert!(matches!(
        PgSources.get_tree(&mut tx, package, &srcmd5).await,
        Err(SourceError::UnknownPseudoEntry(name)) if name == "/UNKNOWN"
    ));
    tx.rollback()
        .await
        .expect("discard unknown entry and schema change");
    test.close().await;
}

#[tokio::test]
async fn source_operations_require_both_project_and_package_to_be_live() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let (project, package) = fixture(pool).await;
    let tree = tree_id(1);
    let author = author();
    let mut tx = pool.begin().await.expect("begin initial commit");
    PgSources
        .put_tree(&mut tx, package, &tree, &[])
        .await
        .expect("register tree");
    PgSources
        .insert_revision(&mut tx, package, revision(1, &tree, &author), None)
        .await
        .expect("create source history");
    PgSources
        .set_upload(&mut tx, package, &tree)
        .await
        .expect("stage upload");
    tx.commit().await.expect("commit fixture source state");

    for (label, query, id) in [
        (
            "deleted package",
            "UPDATE packages SET deleted_at = now() WHERE id = $1",
            package,
        ),
        (
            "deleted project",
            "UPDATE projects SET deleted_at = now() WHERE id = $1",
            project,
        ),
    ] {
        let mut tx = pool.begin().await.expect("begin soft-delete scenario");
        sqlx::query(query)
            .bind(id)
            .execute(&mut *tx)
            .await
            .expect("soft-delete live row");
        assert!(
            matches!(
                PgSources.lock_for_commit(&mut tx, package).await,
                Err(SourceError::NotFound)
            ),
            "{label}"
        );
        assert!(
            matches!(
                PgSources
                    .insert_revision(&mut tx, package, revision(2, &tree, &author), None)
                    .await,
                Err(SourceError::NotFound)
            ),
            "{label}"
        );
        assert!(
            matches!(
                PgSources.put_tree(&mut tx, package, &tree, &[]).await,
                Err(SourceError::NotFound)
            ),
            "{label}"
        );
        assert!(
            matches!(
                PgSources.set_upload(&mut tx, package, &tree).await,
                Err(SourceError::NotFound)
            ),
            "{label}"
        );
        assert!(
            matches!(
                PgSources.clear_upload(&mut tx, package).await,
                Err(SourceError::NotFound)
            ),
            "{label}"
        );
        assert_eq!(
            PgSources
                .get_tree(&mut tx, package, &tree)
                .await
                .expect("read tree"),
            None,
            "{label}"
        );
        assert_eq!(
            PgSources
                .get_upload(&mut tx, package)
                .await
                .expect("read upload"),
            None,
            "{label}"
        );
        assert_eq!(
            PgSources
                .get_revision(&mut tx, package, RevisionSelector::Latest)
                .await
                .expect("read head"),
            None,
            "{label}"
        );
        assert!(
            PgSources
                .history(&mut tx, package)
                .await
                .expect("read history")
                .is_empty(),
            "{label}"
        );
        tx.rollback()
            .await
            .expect("restore all rows for next scenario");
    }
    test.close().await;
}

#[tokio::test]
async fn project_config_keeps_old_revisions_and_records_deletion() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let (project, _) = fixture(pool).await;
    let author = author();
    let mut tx = pool.begin().await.expect("begin prjconf update");
    let write = NewProjectConfig {
        content: "Prefer: pkg\n",
        user_login: &author,
        comment: Some("enable preference"),
        request_id: Some(42),
    };
    let first = PgProjectConfigs
        .commit(&mut tx, project, write)
        .await
        .expect("write prjconf");
    let deleted = PgProjectConfigs
        .commit(
            &mut tx,
            project,
            NewProjectConfig {
                content: "",
                comment: Some("remove preference"),
                ..write
            },
        )
        .await
        .expect("delete prjconf");
    tx.commit().await.expect("commit prjconf history");

    let mut conn = pool.acquire().await.expect("acquire prjconf reader");
    assert_eq!(first.rev, Rev::new(1));
    assert_eq!(first.content, write.content);
    assert_eq!(first.user_login, author);
    assert_eq!(first.comment.as_deref(), Some("enable preference"));
    assert_eq!(first.request_id, Some(42));
    assert_eq!(first.time.nanosecond(), 0);
    assert_eq!(deleted.rev, Rev::new(2));
    assert!(deleted.content.is_empty());
    assert_eq!(deleted.md5.as_str(), "d41d8cd98f00b204e9800998ecf8427e");
    assert_eq!(
        PgProjectConfigs
            .get(&mut conn, project, Some(first.rev))
            .await
            .expect("load old config")
            .as_ref(),
        Some(&first)
    );
    assert_eq!(
        PgProjectConfigs
            .get(&mut conn, project, None)
            .await
            .expect("load latest config")
            .as_ref(),
        Some(&deleted)
    );
    assert_eq!(
        PgProjectConfigs
            .history(&mut conn, project)
            .await
            .expect("read prjconf history"),
        [first, deleted],
    );
    drop(conn);

    let mut tx = pool.begin().await.expect("begin project deletion");
    sqlx::query("UPDATE projects SET deleted_at = now() WHERE id = $1")
        .bind(project)
        .execute(&mut *tx)
        .await
        .expect("soft-delete project");
    assert!(matches!(
        PgProjectConfigs.commit(&mut tx, project, write).await,
        Err(ProjectConfigError::NotFound)
    ));
    assert_eq!(
        PgProjectConfigs
            .get(&mut tx, project, None)
            .await
            .expect("read config of deleted project"),
        None
    );
    assert!(
        PgProjectConfigs
            .history(&mut tx, project)
            .await
            .expect("read deleted project history")
            .is_empty()
    );
    tx.rollback().await.expect("finish deletion scenario");
    test.close().await;
}

async fn fixture(pool: &PgPool) -> (i64, i64) {
    let mut tx = pool.begin().await.expect("begin source fixture");
    sqlx::query(
        "INSERT INTO storage_shards (kind, name, internal_url, external_url) VALUES
            ('src', 'source', 'https://src.invalid', 'https://src.invalid'),
            ('repo', 'repo', 'https://repo.invalid', 'https://repo.invalid')",
    )
    .execute(&mut *tx)
    .await
    .expect("create fixture shards");
    let project = sqlx::query_scalar::<_, i64>(
        "INSERT INTO projects (name, src_shard_id, repo_shard_id)
         VALUES ('SourceTest', (SELECT id FROM storage_shards WHERE kind = 'src'),
                 (SELECT id FROM storage_shards WHERE kind = 'repo'))
         RETURNING id",
    )
    .fetch_one(&mut *tx)
    .await
    .expect("create source project");
    let package = sqlx::query_scalar::<_, i64>(
        "INSERT INTO packages (project_id, name) VALUES ($1, 'pkg') RETURNING id",
    )
    .bind(project)
    .fetch_one(&mut *tx)
    .await
    .expect("create source package");
    tx.commit().await.expect("commit source fixture");
    (project, package)
}

fn author() -> Login {
    Login::try_from("unknown").expect("historical author without a users row")
}

fn tree_id(value: u8) -> SrcMd5 {
    SrcMd5::try_from(format!("{value:032x}")).expect("test tree checksum")
}

fn revision<'a>(rev: u64, srcmd5: &'a SrcMd5, user_login: &'a Login) -> NewRevision<'a> {
    NewRevision {
        rev: Rev::new(rev),
        vrev: None,
        srcmd5,
        version: None,
        user_login,
        comment: None,
        request_id: None,
    }
}

fn file(name: &str, sha256: &str, size: u64) -> TreeEntry {
    TreeEntry::File {
        name: name.parse().expect("test filename"),
        md5: FILE_MD5.parse().expect("test file MD5"),
        sha256: Sha256::try_from(sha256).expect("test file SHA-256"),
        size,
    }
}
