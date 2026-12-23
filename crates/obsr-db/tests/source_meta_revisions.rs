#![cfg(feature = "testing")]

use std::sync::Arc;
use std::time::Duration;

use obsr_db::source::attributes::PgAttributes;
use obsr_db::source::meta_revisions::{
    MetaFile, MetaFileName, MetaOwner, MetaRevisionError, MetaRevisionRepository, MetaTree,
    NewMetaRevision, PgMetaRevisions,
};
use obsr_db::source::packages::{PackageFields, PackageMetaSpec, PackageRepository, PgPackages};
use obsr_db::source::prjconf::{NewProjectConfig, PgProjectConfigs, ProjectConfigRepository};
use obsr_db::source::projects::{PgProjects, ProjectMetaSpec, ProjectRepository};
use obsr_db::source::revisions::{NewRevision, PgSources, RevisionSelector, SourceRepository};
use obsr_db::testing::TestDb;
use obsr_db::wakeup::{self, PgWakeupBus, Subscription, Topic, Wakeup, WakeupBus};
use obsr_model::scm::ScmUrl;
use obsr_model::types::{Login, Rev, SrcMd5};
use obsr_model::xml::{attribute::Namespace, from_str_strict};
use sqlx::{PgConnection, PgTransaction};
use time::OffsetDateTime;
use tokio::sync::Barrier;
use tokio::task::JoinSet;

const PROJECT: &str = "osctest";
const PACKAGE: &str = "metamode";
// Upstream osc's testUpdateMetaMode__meta fixture, including the trailing space.
const OSC_META: &[u8] = b"<package project=\"osctest\" name=\"metamode\">\n  \
<title>foo</title>\n  <description /> \n</package>\n";
const UPDATED_META: &str = "<package project=\"osctest\" name=\"metamode\">\r\n  \
    <title>München 雪</title>\r\n</package>\r\n";

#[tokio::test]
async fn snapshots_preserve_bytes_audit_fields_and_mtime() {
    let (db, project, package) = fixture().await;
    let pool = db.db().pool();
    let owner = MetaOwner::Package(package);
    let author = author();
    let mut tx = pool.begin().await.expect("begin first metadata write");
    let first = PgMetaRevisions
        .commit(
            &mut tx,
            owner,
            NewMetaRevision {
                meta: OSC_META,
                user_login: &author,
                comment: Some("initial metadata"),
                request_id: Some(42),
            },
        )
        .await
        .expect("commit osc fixture bytes");
    tx.commit().await.expect("persist first metadata revision");

    assert_eq!(first.revision.project_id, project);
    assert_eq!(first.revision.package_id, Some(package));
    assert_eq!(first.revision.rev, Rev::new(1));
    assert_eq!(first.revision.user_login, author);
    assert_eq!(first.revision.comment.as_deref(), Some("initial metadata"));
    assert_eq!(first.revision.request_id, Some(42));
    assert_eq!(first.revision.time.nanosecond(), 0);
    let [osc_file] = first.files.as_slice() else {
        panic!("expected a single _meta entry, got {:?}", first.files);
    };
    assert_eq!(osc_file.name, MetaFileName::Meta);
    assert_eq!(osc_file.size, 95);
    assert_eq!(osc_file.md5.as_str(), "b995ef5586bdb37154bdeac0bda18c51");
    assert_eq!(osc_file.mtime, first.revision.time);
    assert_eq!(
        first.revision.srcmd5.as_str(),
        "b0774d4411758d54385d50e2bae534ad"
    );

    // Use a distinct timestamp without depending on the wall clock advancing.
    let backdated: OffsetDateTime = sqlx::query_scalar(
        "UPDATE meta_revision_files SET mtime = mtime - interval '1 day'
         WHERE meta_revision_id = $1 RETURNING mtime",
    )
    .bind(first.revision.id)
    .fetch_one(pool)
    .await
    .expect("backdate the first file");

    let mut tx = pool.begin().await.expect("begin later metadata writes");
    let repeated = snapshot(&mut tx, owner, OSC_META).await;
    let updated = snapshot(&mut tx, owner, UPDATED_META.as_bytes()).await;
    tx.commit().await.expect("persist later metadata revisions");

    assert_eq!(repeated.revision.rev, Rev::new(2));
    assert_eq!(repeated.revision.srcmd5, first.revision.srcmd5);
    assert_eq!(repeated.files[0].mtime, backdated);
    assert_eq!(updated.revision.rev, Rev::new(3));
    assert_ne!(updated.revision.srcmd5, first.revision.srcmd5);
    assert_eq!(updated.revision.comment, None);
    assert_eq!(updated.revision.request_id, None);
    assert_eq!(updated.files[0].mtime, updated.revision.time);
    assert_ne!(updated.files[0].mtime, backdated);

    let mut conn = pool.acquire().await.expect("acquire metadata reader");
    for (selector, revision, mtime, content) in [
        (
            RevisionSelector::Number(first.revision.rev),
            &first.revision,
            backdated,
            OSC_META,
        ),
        (
            RevisionSelector::SrcMd5(&first.revision.srcmd5),
            &repeated.revision,
            backdated,
            OSC_META,
        ),
        (
            RevisionSelector::SrcMd5(&updated.revision.srcmd5),
            &updated.revision,
            updated.revision.time,
            UPDATED_META.as_bytes(),
        ),
        (
            RevisionSelector::Latest,
            &updated.revision,
            updated.revision.time,
            UPDATED_META.as_bytes(),
        ),
    ] {
        let tree = PgMetaRevisions
            .get_tree(&mut conn, owner, selector)
            .await
            .expect("look up metadata snapshot")
            .expect("selected snapshot exists");
        assert_eq!(&tree.revision, revision, "selector {selector:?}");
        let file = read_snapshot(&mut conn, owner, selector).await;
        assert_eq!(file.content.as_slice(), content, "selector {selector:?}");
        assert_eq!(file.info.mtime, mtime, "selector {selector:?}");
        if content == OSC_META {
            assert_eq!(file.info.md5, osc_file.md5, "selector {selector:?}");
        }
        assert_eq!(tree.files, [file.info], "selector {selector:?}");
    }
    let manifest = format!("{}  _meta\n", updated.files[0].md5.as_str());
    let computed: String = sqlx::query_scalar("SELECT md5($1::text)")
        .bind(manifest)
        .fetch_one(&mut *conn)
        .await
        .expect("recompute the checksum of the OBS manifest");
    assert_eq!(updated.revision.srcmd5.as_str(), computed);
    assert_eq!(
        PgMetaRevisions
            .history(&mut conn, owner)
            .await
            .expect("read metadata history"),
        [first.revision, repeated.revision, updated.revision]
    );
    drop(conn);
    db.close().await;
}

#[tokio::test]
async fn metadata_manifest_covers_both_files_in_obs_name_order() {
    let (db, _, package) = fixture().await;
    let owner = MetaOwner::Package(package);
    let mut tx = db.db().pool().begin().await.expect("begin tree");
    PgAttributes
        .put_namespace(
            &mut tx,
            &Namespace {
                name: "OBS".into(),
                modifiable_by: vec![],
            },
        )
        .await
        .expect("create namespace");
    let definition =
        from_str_strict(r#"<definition namespace="OBS" name="Flag"/>"#).expect("definition");
    PgAttributes
        .put_definition(&mut tx, &definition)
        .await
        .expect("create flag");
    let batch =
        from_str_strict(r#"<attributes><attribute namespace="OBS" name="Flag"/></attributes>"#)
            .expect("flag instance");
    let first = PgAttributes
        .replace(&mut tx, owner, &batch, &author())
        .await
        .expect("store flag");
    let tree = snapshot(&mut tx, owner, OSC_META).await;
    let [attributes, meta] = tree.files.as_slice() else {
        panic!("expected both files")
    };
    assert_eq!(attributes.name, MetaFileName::Attribute);
    assert_eq!(first.files, std::slice::from_ref(attributes));
    assert_eq!(meta.name, MetaFileName::Meta);
    let manifest = format!(
        "{}  _attribute\n{}  _meta\n",
        attributes.md5.as_str(),
        meta.md5.as_str()
    );
    let digest: String = sqlx::query_scalar("SELECT md5($1::text)")
        .bind(manifest)
        .fetch_one(&mut *tx)
        .await
        .expect("hash complete manifest");
    assert_eq!(tree.revision.srcmd5.as_str(), digest);
    tx.rollback().await.expect("release tree");
    db.close().await;
}

#[tokio::test]
async fn metadata_histories_are_independent_of_other_owners_config_and_sources() {
    let (db, project, package) = fixture().await;
    let pool = db.db().pool();
    let author = author();
    let source_id = "11111111111111111111111111111111"
        .parse::<SrcMd5>()
        .expect("valid committed tree checksum");
    let upload_id = "22222222222222222222222222222222"
        .parse::<SrcMd5>()
        .expect("valid uploaded tree checksum");
    let mut tx = pool.begin().await.expect("begin source setup");
    let source_less = create_package(&mut tx, project, "source-less").await;
    for tree in [&source_id, &upload_id] {
        PgSources
            .put_tree(&mut tx, package, tree, &[])
            .await
            .expect("register a regular source tree");
    }
    let source = PgSources
        .insert_revision(
            &mut tx,
            package,
            NewRevision {
                rev: Rev::new(1),
                vrev: None,
                srcmd5: &source_id,
                version: None,
                user_login: &author,
                comment: Some("regular source commit"),
                request_id: None,
            },
            None,
        )
        .await
        .expect("commit a regular source revision");
    PgSources
        .set_upload(&mut tx, package, &upload_id)
        .await
        .expect("stage an upload distinct from the committed tree");
    let config = NewProjectConfig {
        content: "Prefer: metamode\n",
        user_login: &author,
        comment: None,
        request_id: None,
    };
    let first_config = PgProjectConfigs
        .commit(&mut tx, project, config)
        .await
        .expect("commit initial project config");
    tx.commit().await.expect("persist source setup");

    let project_owner = MetaOwner::Project(project);
    let package_owner = MetaOwner::Package(package);
    let source_less_owner = MetaOwner::Package(source_less);
    let mut conn = pool.acquire().await.expect("acquire empty history reader");
    for owner in [project_owner, package_owner, source_less_owner] {
        assert_no_snapshots(&mut conn, owner).await;
    }
    drop(conn);

    let project_xml = b"<project name=\"osctest\"/>\n";
    let new_project_xml = b"<project name=\"osctest\"><title>new</title></project>\n";
    let source_less_xml = b"<package project=\"osctest\" name=\"source-less\"/>\n";
    let mut tx = pool
        .begin()
        .await
        .expect("begin owner-specific metadata writes");
    let first_project = snapshot(&mut tx, project_owner, project_xml).await;
    let first_package = snapshot(&mut tx, package_owner, OSC_META).await;
    let second_project = snapshot(&mut tx, project_owner, new_project_xml).await;
    let second_package = snapshot(&mut tx, package_owner, UPDATED_META.as_bytes()).await;
    let first_source_less = snapshot(&mut tx, source_less_owner, source_less_xml).await;
    let second_config = PgProjectConfigs
        .commit(
            &mut tx,
            project,
            NewProjectConfig {
                content: "Prefer: source-less\n",
                ..config
            },
        )
        .await
        .expect("commit project config independently of metadata");
    tx.commit().await.expect("persist all owner histories");

    assert_eq!(first_project.revision.rev, Rev::new(1));
    assert_eq!(second_project.revision.rev, Rev::new(2));
    assert_eq!(second_project.revision.project_id, project);
    assert_eq!(second_project.revision.package_id, None);
    assert_eq!(first_package.revision.rev, Rev::new(1));
    assert_eq!(second_package.revision.rev, Rev::new(2));
    assert_eq!(first_source_less.revision.rev, Rev::new(1));
    assert_eq!(second_config.rev, Rev::new(2));

    let mut conn = pool
        .acquire()
        .await
        .expect("acquire isolated history reader");
    assert!(
        PgMetaRevisions
            .get_tree(
                &mut conn,
                source_less_owner,
                RevisionSelector::SrcMd5(&first_package.revision.srcmd5),
            )
            .await
            .expect("look up a checksum belonging to another package")
            .is_none()
    );
    for (owner, content, revisions) in [
        (
            project_owner,
            new_project_xml.as_slice(),
            vec![first_project.revision, second_project.revision],
        ),
        (
            package_owner,
            UPDATED_META.as_bytes(),
            vec![first_package.revision, second_package.revision],
        ),
        (
            source_less_owner,
            source_less_xml.as_slice(),
            vec![first_source_less.revision],
        ),
    ] {
        assert_eq!(
            PgMetaRevisions
                .history(&mut conn, owner)
                .await
                .expect("read owner-specific history"),
            revisions,
            "owner {owner:?}"
        );
        assert_eq!(
            read_snapshot(&mut conn, owner, RevisionSelector::Latest)
                .await
                .content
                .as_slice(),
            content,
            "owner {owner:?}"
        );
    }
    assert_eq!(
        PgProjectConfigs
            .history(&mut conn, project)
            .await
            .expect("read project config history"),
        [first_config, second_config]
    );
    assert_eq!(
        PgSources
            .history(&mut conn, package)
            .await
            .expect("read original source history"),
        std::slice::from_ref(&source)
    );
    assert_eq!(
        PgSources
            .get_upload(&mut conn, package)
            .await
            .expect("read staged upload"),
        Some(upload_id)
    );
    assert!(
        PgSources
            .history(&mut conn, source_less)
            .await
            .expect("read source-less package history")
            .is_empty()
    );
    assert_eq!(
        PgSources
            .get_upload(&mut conn, source_less)
            .await
            .expect("read source-less package upload"),
        None
    );
    drop(conn);
    let mut tx = pool.begin().await.expect("begin source head inspection");
    assert_eq!(
        PgSources
            .lock_for_commit(&mut tx, package)
            .await
            .expect("lock package with a source revision")
            .as_ref(),
        Some(&source)
    );
    assert!(
        PgSources
            .lock_for_commit(&mut tx, source_less)
            .await
            .expect("lock metadata-only package")
            .is_none()
    );
    tx.rollback().await.expect("release source locks");
    db.close().await;
}

#[tokio::test]
async fn rollback_restores_normalized_metadata_and_snapshot() {
    let (db, _, package) = fixture().await;
    let pool = db.db().pool();
    let owner = MetaOwner::Package(package);
    let mut tx = pool.begin().await.expect("begin original metadata write");
    let original = replace_and_snapshot(&mut tx, package, "original").await;
    tx.commit().await.expect("persist original metadata");

    let mut tx = pool.begin().await.expect("begin discarded metadata write");
    let discarded = replace_and_snapshot(&mut tx, package, "discarded").await;
    assert_eq!(discarded.revision.rev, Rev::new(2));
    assert_eq!(
        PgPackages
            .load_meta(&mut tx, package)
            .await
            .expect("read uncommitted normalized metadata")
            .fields
            .title,
        "discarded"
    );
    assert_eq!(
        read_snapshot(&mut tx, owner, RevisionSelector::Latest)
            .await
            .content,
        package_xml("discarded").into_bytes()
    );
    tx.rollback()
        .await
        .expect("discard normalized and raw writes");

    let mut conn = pool
        .acquire()
        .await
        .expect("acquire metadata after rollback");
    assert_eq!(
        PgPackages
            .load_meta(&mut conn, package)
            .await
            .expect("read normalized metadata after rollback")
            .fields
            .title,
        "original"
    );
    assert_eq!(
        read_snapshot(&mut conn, owner, RevisionSelector::Latest)
            .await
            .content,
        package_xml("original").into_bytes()
    );
    assert_eq!(
        PgMetaRevisions
            .history(&mut conn, owner)
            .await
            .expect("read snapshot history after rollback"),
        [original.revision]
    );
    drop(conn);
    db.close().await;
}

#[tokio::test]
async fn failed_project_history_write_rolls_back_scm_registration_and_wakeup() {
    let (db, project, _) = fixture().await;
    let pool = db.db().pool();
    let owner = MetaOwner::Project(project);
    let mut tx = pool.begin().await.expect("begin original project write");
    let original = snapshot(&mut tx, owner, b"<project/>").await;
    tx.commit().await.expect("persist original project history");

    let bus = PgWakeupBus::connect(db.db())
        .await
        .expect("connect wakeup bus");
    let mut subscription = bus
        .subscribe(&[Topic::Tasks])
        .await
        .expect("listen for SCM work");
    let mut spec = ProjectMetaSpec {
        scmsync: Some(ScmUrl::parse("https://example.invalid/repo#main").expect("valid SCM URL")),
        ..Default::default()
    };
    spec.fields.title = "Discarded".into();
    let mut tx = pool.begin().await.expect("begin project metadata write");
    PgProjects
        .replace_meta(&mut tx, project, &spec)
        .await
        .expect("register SCM source in the metadata transaction");
    assert!(matches!(
        PgMetaRevisions
            .commit(
                &mut tx,
                owner,
                NewMetaRevision {
                    meta: b"<project><title>Discarded</title></project>",
                    user_login: &author(),
                    comment: None,
                    request_id: Some(u64::MAX),
                },
            )
            .await,
        Err(MetaRevisionError::NumberOutOfRange(_))
    ));
    tx.rollback().await.expect("discard failed metadata edit");

    let mut barrier = pool.begin().await.expect("begin wakeup barrier");
    wakeup::notify(&mut barrier, Topic::Tasks, "barrier")
        .await
        .expect("send wakeup barrier");
    barrier.commit().await.expect("commit wakeup barrier");
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), subscription.recv())
            .await
            .expect("receive committed wakeup barrier"),
        Some(Wakeup::Hint {
            topic: Topic::Tasks,
            hint: "barrier".to_owned(),
        })
    );
    let mut conn = pool.acquire().await.expect("read after rollback");
    assert_eq!(
        PgProjects
            .load_meta(&mut conn, project)
            .await
            .expect("read project metadata"),
        ProjectMetaSpec::default()
    );
    assert_eq!(
        PgMetaRevisions
            .history(&mut conn, owner)
            .await
            .expect("read project history"),
        [original.revision]
    );
    drop(conn);
    drop(bus);
    db.close().await;
}

#[tokio::test]
async fn concurrent_normalized_metadata_and_snapshot_writers_agree_on_the_head() {
    const WRITERS: usize = 8;

    let (db, _, package) = fixture().await;
    let pool = db.db().pool();
    let start = Arc::new(Barrier::new(WRITERS));
    let mut jobs = JoinSet::new();
    for writer in 0..WRITERS {
        let (pool, start) = (pool.clone(), Arc::clone(&start));
        jobs.spawn(async move {
            let title = format!("writer {writer}");
            start.wait().await;
            let mut tx = pool.begin().await.expect("begin concurrent metadata write");
            let tree = replace_and_snapshot(&mut tx, package, &title).await;
            tx.commit()
                .await
                .expect("persist concurrent metadata write");
            (tree.revision.rev.get(), title)
        });
    }
    let mut writes = Vec::with_capacity(WRITERS);
    while let Some(result) = jobs.join_next().await {
        writes.push(result.expect("metadata writer finished"));
    }
    writes.sort_unstable_by_key(|(rev, _)| *rev);
    assert!(writes.iter().map(|(rev, _)| *rev).eq(1..=WRITERS as u64));

    let owner = MetaOwner::Package(package);
    let mut conn = pool
        .acquire()
        .await
        .expect("acquire concurrent history reader");
    let history = PgMetaRevisions
        .history(&mut conn, owner)
        .await
        .expect("read concurrent metadata history");
    assert!(
        history
            .iter()
            .map(|row| row.rev.get())
            .eq(1..=WRITERS as u64)
    );
    let normalized = PgPackages
        .load_meta(&mut conn, package)
        .await
        .expect("read the final normalized metadata");
    let (_, latest_title) = writes.last().expect("at least one writer committed");
    assert_eq!(&normalized.fields.title, latest_title);
    assert_eq!(
        read_snapshot(&mut conn, owner, RevisionSelector::Latest)
            .await
            .content,
        package_xml(latest_title).into_bytes()
    );
    drop(conn);
    db.close().await;
}

#[tokio::test]
async fn archived_ids_hide_snapshots_without_transferring_them_to_recreated_names() {
    let (db, project, package) = fixture().await;
    let pool = db.db().pool();
    let project_owner = MetaOwner::Project(project);
    let package_owner = MetaOwner::Package(package);
    let project_xml = b"<project name=\"osctest\"/>\n";
    let mut tx = pool.begin().await.expect("begin original snapshots");
    let original_project = snapshot(&mut tx, project_owner, project_xml).await;
    let original_package = snapshot(&mut tx, package_owner, OSC_META).await;
    tx.commit().await.expect("persist original snapshots");

    let mut tx = pool.begin().await.expect("begin package recreation");
    PgPackages
        .soft_delete(&mut tx, package)
        .await
        .expect("archive original package");
    assert_archived(&mut tx, package_owner).await;
    let replacement = create_package(&mut tx, project, PACKAGE).await;
    assert_ne!(replacement, package);
    let replacement_owner = MetaOwner::Package(replacement);
    assert_no_snapshots(&mut tx, replacement_owner).await;
    assert_eq!(
        snapshot(&mut tx, replacement_owner, UPDATED_META.as_bytes())
            .await
            .revision
            .rev,
        Rev::new(1)
    );
    PgPackages
        .soft_delete(&mut tx, replacement)
        .await
        .expect("archive replacement package");
    PgPackages
        .undelete(&mut tx, package)
        .await
        .expect("restore original package");
    assert_eq!(
        read_snapshot(&mut tx, package_owner, RevisionSelector::Latest)
            .await
            .content
            .as_slice(),
        OSC_META
    );
    tx.commit().await.expect("persist package restore");

    let mut tx = pool.begin().await.expect("begin project recreation");
    PgProjects
        .soft_delete(&mut tx, project)
        .await
        .expect("archive original project and its live packages");
    for owner in [project_owner, package_owner] {
        assert_archived(&mut tx, owner).await;
    }
    let replacement_project = create_project(&mut tx).await;
    let replacement_package = create_package(&mut tx, replacement_project, PACKAGE).await;
    assert_ne!(replacement_project, project);
    assert_ne!(replacement_package, package);
    for owner in [
        MetaOwner::Project(replacement_project),
        MetaOwner::Package(replacement_package),
    ] {
        assert_no_snapshots(&mut tx, owner).await;
    }
    PgProjects
        .soft_delete(&mut tx, replacement_project)
        .await
        .expect("archive the replacement project");
    PgProjects
        .undelete(&mut tx, project)
        .await
        .expect("restore original project and its live packages");
    tx.commit().await.expect("persist project restore");

    let mut conn = pool
        .acquire()
        .await
        .expect("acquire restored history reader");
    for (owner, content, original) in [
        (project_owner, project_xml.as_slice(), original_project),
        (package_owner, OSC_META, original_package),
    ] {
        assert_eq!(
            PgMetaRevisions
                .history(&mut conn, owner)
                .await
                .expect("read restored history"),
            [original.revision],
            "owner {owner:?}"
        );
        assert_eq!(
            read_snapshot(&mut conn, owner, RevisionSelector::Latest)
                .await
                .content
                .as_slice(),
            content,
            "owner {owner:?}"
        );
    }
    drop(conn);
    db.close().await;
}

#[tokio::test]
async fn database_enforces_owner_revision_uniqueness_and_metadata_file_constraints() {
    let (db, project, package) = fixture().await;
    let pool = db.db().pool();
    let mut tx = pool.begin().await.expect("begin constraint fixture");
    let project_tree = snapshot(&mut tx, MetaOwner::Project(project), b"<project/>\n").await;
    let tree = snapshot(&mut tx, MetaOwner::Package(package), OSC_META).await;
    tx.commit().await.expect("persist constraint fixture");

    for revision in [&project_tree.revision, &tree.revision] {
        let duplicate = sqlx::query(
            "INSERT INTO meta_revisions (project_id, package_id, rev, srcmd5, user_login)
             VALUES ($1, $2, 1, $3, $4)",
        )
        .bind(revision.project_id)
        .bind(revision.package_id)
        .bind(revision.srcmd5.as_str())
        .bind(revision.user_login.as_str())
        .execute(pool)
        .await
        .expect_err("cannot insert a duplicate revision for the same owner");
        let error = MetaRevisionError::from(duplicate);
        assert!(
            matches!(error, MetaRevisionError::RevisionConflict),
            "owner package ID {:?}: {error:?}",
            revision.package_id
        );
    }

    let bad_name = sqlx::query(
        "INSERT INTO meta_revision_files (meta_revision_id, name, content, mtime)
         VALUES ($1, '_signkey', $2, date_trunc('second', now()))",
    )
    .bind(tree.revision.id)
    .bind(OSC_META)
    .execute(pool)
    .await
    .expect_err("_signkey is not allowed in a metadata snapshot");
    assert_eq!(
        bad_name.as_database_error().and_then(|db| db.constraint()),
        Some("meta_revision_files_name_ck")
    );

    let supplied_md5 = sqlx::query(
        "INSERT INTO meta_revision_files (meta_revision_id, name, content, md5, mtime)
         VALUES ($1, '_meta', $2, '00000000000000000000000000000000', date_trunc('second', now()))",
    )
    .bind(tree.revision.id)
    .bind(OSC_META)
    .execute(pool)
    .await
    .expect_err("the file MD5 must be generated from the stored bytes");
    assert_eq!(
        supplied_md5
            .as_database_error()
            .and_then(|db| db.code())
            .as_deref(),
        Some("428C9"),
        "{supplied_md5}"
    );
    db.close().await;
}

async fn fixture() -> (TestDb, i64, i64) {
    let db = TestDb::start().await;
    let mut tx = db
        .db()
        .pool()
        .begin()
        .await
        .expect("begin metadata fixture");
    sqlx::query(
        "INSERT INTO storage_shards (kind, name, internal_url, external_url, is_default)
         VALUES ('src', 'default', 'http://src.test', 'https://src.test', true),
                ('repo', 'default', 'http://repo.test', 'https://repo.test', true)",
    )
    .execute(&mut *tx)
    .await
    .expect("seed default shards");
    let project = create_project(&mut tx).await;
    let package = create_package(&mut tx, project, PACKAGE).await;
    tx.commit().await.expect("commit metadata fixture");
    (db, project, package)
}

async fn create_project(tx: &mut PgTransaction<'_>) -> i64 {
    PgProjects
        .create(tx, &PROJECT.parse().expect("valid project name"))
        .await
        .expect("create project")
        .id
}

async fn create_package(tx: &mut PgTransaction<'_>, project: i64, name: &str) -> i64 {
    PgPackages
        .create(tx, project, &name.parse().expect("valid package name"))
        .await
        .expect("create package")
        .id
}

fn author() -> Login {
    "historian".parse().expect("valid historical author")
}

async fn snapshot(tx: &mut PgTransaction<'_>, owner: MetaOwner, meta: &[u8]) -> MetaTree {
    let author = author();
    PgMetaRevisions
        .commit(
            tx,
            owner,
            NewMetaRevision {
                meta,
                user_login: &author,
                comment: None,
                request_id: None,
            },
        )
        .await
        .expect("write metadata snapshot")
}

async fn read_snapshot(
    conn: &mut PgConnection,
    owner: MetaOwner,
    selector: RevisionSelector<'_>,
) -> MetaFile {
    PgMetaRevisions
        .read_file(conn, owner, selector, MetaFileName::Meta)
        .await
        .expect("read selected _meta file")
        .expect("selected _meta file exists")
}

async fn assert_no_snapshots(conn: &mut PgConnection, owner: MetaOwner) {
    assert!(
        PgMetaRevisions
            .history(conn, owner)
            .await
            .expect("read empty history")
            .is_empty(),
        "history should be empty for {owner:?}"
    );
    assert!(
        PgMetaRevisions
            .get_tree(conn, owner, RevisionSelector::Latest)
            .await
            .expect("query for absent metadata tree")
            .is_none(),
        "head tree should not exist for {owner:?}"
    );
    assert!(
        PgMetaRevisions
            .read_file(conn, owner, RevisionSelector::Latest, MetaFileName::Meta)
            .await
            .expect("query for absent metadata file")
            .is_none(),
        "head file should not exist for {owner:?}"
    );
}

async fn assert_archived(tx: &mut PgTransaction<'_>, owner: MetaOwner) {
    assert_no_snapshots(tx, owner).await;
    let author = author();
    let result = PgMetaRevisions
        .commit(
            tx,
            owner,
            NewMetaRevision {
                meta: OSC_META,
                user_login: &author,
                comment: None,
                request_id: None,
            },
        )
        .await;
    assert!(
        matches!(result, Err(MetaRevisionError::NotFound)),
        "cannot commit a snapshot for archived {owner:?}: {result:?}"
    );
}

fn package_xml(title: &str) -> String {
    format!("<package project=\"{PROJECT}\" name=\"{PACKAGE}\"><title>{title}</title></package>\n")
}

async fn replace_and_snapshot(tx: &mut PgTransaction<'_>, package: i64, title: &str) -> MetaTree {
    let spec = PackageMetaSpec {
        fields: PackageFields {
            title: title.into(),
            ..PackageFields::default()
        },
        ..PackageMetaSpec::default()
    };
    PgPackages
        .replace_meta(tx, package, &spec)
        .await
        .expect("replace normalized package metadata");
    snapshot(
        tx,
        MetaOwner::Package(package),
        package_xml(title).as_bytes(),
    )
    .await
}
